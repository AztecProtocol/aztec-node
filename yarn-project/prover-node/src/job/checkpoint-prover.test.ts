import { ARCHIVE_HEIGHT, MAX_L1_TO_L2_MSGS_PER_BLOCK } from '@aztec-labs/constants';
import { makeTuple } from '@aztec-labs/foundation/array';
import { CheckpointNumber, EpochNumber, TreeLeafIndex } from '@aztec-labs/foundation/branded-types';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { sleep } from '@aztec-labs/foundation/sleep';
import { DateProvider } from '@aztec-labs/foundation/timer';
import type { EpochProverFactory } from '@aztec-labs/prover-client';
import { CommitteeAttestationsAndSigners } from '@aztec-labs/stdlib/block';
import { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { ITxProvider } from '@aztec-labs/stdlib/interfaces/server';
import { BlockHeader, Tx } from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { mock } from 'jest-mock-extended';

import { ProverNodeJobMetrics } from '../metrics.js';
import { SessionManager } from '../session-manager.js';
import { CheckpointProver, type CheckpointProverArgs, type CheckpointProverDeps } from './checkpoint-prover.js';

describe('CheckpointProver', () => {
  let checkpoint: Checkpoint;
  let deps: CheckpointProverDeps;
  let txProvider: ReturnType<typeof mock<ITxProvider>>;
  let proverFactory: ReturnType<typeof mock<EpochProverFactory>>;
  let feeder: FakeFeeder;
  let onFailed: jest.Mock<(prover: CheckpointProver) => void>;
  let log: Logger;

  beforeEach(async () => {
    checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2 });

    txProvider = mock<ITxProvider>();
    proverFactory = mock<EpochProverFactory>();
    feeder = new FakeFeeder();
    onFailed = jest.fn<(prover: CheckpointProver) => void>();
    log = createLogger('test:checkpoint-prover');

    // Default: gather rejects fast so the eager pipeline unwinds without hanging. A mock that
    // ignores the abort signal and never resolves would leave runPromise pending forever even
    // after cancel, which would in turn hang whenDone(). Per-test overrides reconfigure the mock
    // when a specific failure mode is under test.
    txProvider.getTxsForBlock.mockRejectedValue(new Error('test default: gather not configured'));

    deps = {
      proverFactory,
      txProvider,
      dateProvider: new DateProvider(),
      metrics: new ProverNodeJobMetrics(
        {
          createHistogram: noopMetric,
          createGauge: noopMetric,
          createCounter: noopMetric,
          createUpDownCounter: noopMetric,
        } as any,
        { startActiveSpan: (_n: string, fn: any) => fn({ end: () => {} }) } as any,
      ),
      txGatheringTimeoutMs: 30_000,
      onFailed,
      log,
    };
  });

  // ---------------- identity ----------------

  describe('idFor', () => {
    it('formats id as `${checkpointNumber}:${slot}:${archiveRoot}`', () => {
      const id = CheckpointProver.idFor(checkpoint);
      expect(id).toBe(`${checkpoint.number}:${checkpoint.header.slotNumber}:${checkpoint.archive.root.toString()}`);
    });

    it('two checkpoints with the same content key produce the same id', async () => {
      // Same archive root + slot + number ⇒ same id, even if other fields differ.
      const a = checkpoint;
      const b = await Checkpoint.random(a.number, {
        numBlocks: 1,
        slotNumber: a.header.slotNumber,
        archive: a.archive,
      });
      expect(CheckpointProver.idFor(a)).toBe(CheckpointProver.idFor(b));
    });
  });

  // ---------------- construction ----------------

  describe('construction', () => {
    it('initializes readonly fields from args', async () => {
      const prover = makeProver();
      expect(prover.id).toBe(CheckpointProver.idFor(checkpoint));
      expect(prover.checkpoint).toBe(checkpoint);
      expect(prover.epochNumber).toEqual(EpochNumber(5));
      expect(prover.slotNumber).toEqual(checkpoint.header.slotNumber);
      expect(prover.l1ToL2Messages).toEqual([]);
      expect(prover.isCancelled()).toBe(false);
      expect(prover.isFailed()).toBe(false);
      await cleanup(prover);
    });

    it('eagerly starts tx gathering on construction', async () => {
      const prover = makeProver();
      // The constructor kicks off gatherTxs which calls getTxsForBlock for every block.
      expect(txProvider.getTxsForBlock).toHaveBeenCalledTimes(checkpoint.blocks.length);
      await cleanup(prover);
    });
  });

  // ---------------- cancellation ----------------

  describe('cancel', () => {
    it('flips isCancelled() and fires the abort signal', async () => {
      const prover = makeProver();
      expect(prover.isCancelled()).toBe(false);
      expect(prover.getAbortSignal().aborted).toBe(false);

      prover.cancel();
      expect(prover.isCancelled()).toBe(true);
      expect(prover.getAbortSignal().aborted).toBe(true);
      await prover.whenDone();
    });

    it('is idempotent', async () => {
      const prover = makeProver();
      prover.cancel();
      // Second call is a no-op — no throws, no extra side effects.
      prover.cancel();
      expect(prover.isCancelled()).toBe(true);
      await prover.whenDone();
    });

    it('rejects whenExecuted() but does not mark the prover failed or fire onFailed', async () => {
      // A cancel (reorg/prune/shutdown) is not a proving failure: isFailed() must stay false and the
      // onFailed callback must not fire (no post-mortem upload for a cancelled prover).
      const prover = makeProver();
      const executed = prover.whenExecuted();
      prover.cancel();
      await expect(executed).rejects.toThrow(/cancelled/);
      expect(prover.isFailed()).toBe(false);
      expect(onFailed).not.toHaveBeenCalled();
      await prover.whenDone();
    });

    it('whenDone resolves after cancel unwinds even when gather is still in flight', async () => {
      // Hold gather pending until after cancel fires — gatherAndExecute's `cancelled`
      // guard must swallow the resulting rejection so runPromise still resolves cleanly.
      const gate = promiseWithResolvers<{ txs: Tx[]; missingTxs: never[] }>();
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockReturnValue(gate.promise);

      const prover = makeProver();
      prover.cancel();
      gate.reject(new Error('gather aborted by test'));
      await expect(prover.whenDone()).resolves.toBeUndefined();
    });

    it('cancel interrupts a gather that would otherwise wait for its deadline', async () => {
      // The gather settles only when its signal aborts, standing in for a tx collection that would otherwise wait for
      // the full gathering timeout. Cancelling must abort it so whenDone resolves instead of waiting for the deadline.
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockImplementation(
        (block, opts) =>
          new Promise(resolve => {
            const resolveMissing = () =>
              resolve({ txs: [], missingTxs: block.body.txEffects.map(txEffect => txEffect.txHash) });
            if (opts.signal?.aborted) {
              resolveMissing();
            }
            opts.signal?.addEventListener('abort', resolveMissing);
          }),
      );

      const prover = makeProver();
      prover.cancel();
      await expect(prover.whenDone()).resolves.toBeUndefined();
    });

    it('routine cancel still aborts and rejects whenExecuted (only log level differs)', async () => {
      const prover = makeProver();
      const executed = prover.whenExecuted();
      prover.cancel({ routine: true });
      expect(prover.isCancelled()).toBe(true);
      expect(prover.getAbortSignal().aborted).toBe(true);
      await expect(executed).rejects.toThrow(/cancelled/);
      await prover.whenDone();
    });
  });

  // ---------------- epoch input builder ----------------

  describe('epoch input builder', () => {
    function useFeeder() {
      deps = { ...deps, epochInputFeeder: feeder };
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });
    }

    it('without a feeder, resolves whenExecuted once the txs are gathered', async () => {
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });

      const prover = makeProver();
      await expect(prover.whenExecuted()).resolves.toBeUndefined();
      expect(feeder.fed).toEqual([]);
      expect(prover.isFailed()).toBe(false);

      await cleanup(prover);
    });

    it('hands the gathered txs and the checkpoint to the feeder and resolves when it accepted the checkpoint', async () => {
      useFeeder();
      const txs = [Tx.random(), Tx.random()];
      txProvider.getTxsForBlock.mockImplementation(block =>
        Promise.resolve({ txs: block === checkpoint.blocks[0] ? txs : [], missingTxs: [] }),
      );
      const accepted = promiseWithResolvers<void>();
      feeder.addCheckpointResult = accepted.promise;

      const prover = makeProver();
      let resolved = false;
      void prover.whenExecuted().then(() => (resolved = true));
      await sleep(10);
      expect(resolved).toBe(false);
      expect(feeder.fed).toHaveLength(1);
      expect(feeder.fed[0].checkpoint).toBe(checkpoint);
      expect(feeder.fed[0].epochNumber).toEqual(EpochNumber(5));
      expect(feeder.fed[0].txHashes).toEqual(txs.map(tx => tx.getTxHash().toString()));

      accepted.resolve();
      await expect(prover.whenExecuted()).resolves.toBeUndefined();
      expect(prover.isFailed()).toBe(false);

      await cleanup(prover);
    });

    it('fails the prover when the feeder rejects the checkpoint', async () => {
      useFeeder();
      const rejected = Promise.reject(new Error('header mismatch'));
      rejected.catch(() => {});
      feeder.addCheckpointResult = rejected;
      const causes = recordLoggedCauses();

      const prover = makeProver();
      await expect(prover.whenExecuted()).rejects.toThrow();
      expect(causes()).toContainEqual(expect.stringMatching(/header mismatch/));
      expect(prover.isFailed()).toBe(true);
      expect(onFailed).toHaveBeenCalledTimes(1);
      expect(onFailed).toHaveBeenCalledWith(prover);

      await cleanup(prover);
    });

    it('a cancel while the feeder holds the checkpoint rejects whenExecuted without failing the prover', async () => {
      useFeeder();
      const held = promiseWithResolvers<void>();
      feeder.addCheckpointResult = held.promise;

      const prover = makeProver();
      await sleep(10);
      prover.cancel();
      await expect(prover.whenExecuted()).rejects.toThrow(/cancelled/);

      held.reject(new Error('epoch aborted'));
      await prover.whenDone();
      expect(prover.isFailed()).toBe(false);
      expect(onFailed).not.toHaveBeenCalled();
    });
  });

  // ---------------- gather failure ----------------

  describe('gather failures', () => {
    it('rejects whenExecuted when txProvider returns missing txs', async () => {
      const missingHash = checkpoint.blocks[0].body.txEffects[0]?.txHash;
      // Without a real missing hash the per-block payload would be empty and the prover
      // would happily proceed; only checkpoints with txs can exercise this branch.
      if (!missingHash) {
        return;
      }
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [missingHash] });

      const prover = makeProver();
      await expect(prover.whenExecuted()).rejects.toThrow(/Txs not found/);
      await prover.whenDone();
    });

    it('does not surface an error when cancel races ahead of gather', async () => {
      // Hold gather pending until after cancel — the cancelled guard in gatherAndExecute
      // swallows the abort-induced rejection silently; no unhandled rejection should
      // escape whenDone().
      const gate = promiseWithResolvers<{ txs: Tx[]; missingTxs: never[] }>();
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockReturnValue(gate.promise);

      const prover = makeProver();
      const executed = prover.whenExecuted();
      prover.cancel();
      gate.reject(new Error('gather aborted by test'));
      await expect(executed).rejects.toThrow(/cancelled/);
      await expect(prover.whenDone()).resolves.toBeUndefined();
    });

    it('lets a second whenExecuted caller observe the same rejection', async () => {
      // Two callers awaiting the same promise both see the rejection — neither leaks an
      // unhandled rejection (the constructor pre-attaches a noop catch handler).
      const prover = makeProver();
      const a = prover.whenExecuted();
      const b = prover.whenExecuted();
      prover.cancel();
      await Promise.all([expect(a).rejects.toThrow(/cancelled/), expect(b).rejects.toThrow(/cancelled/)]);
      await prover.whenDone();
    });

    it('cancel after a gather-failure rejection is still idempotent', async () => {
      const missingHash = checkpoint.blocks[0].body.txEffects[0]?.txHash;
      if (!missingHash) {
        return;
      }
      const failure = promiseWithResolvers<{ txs: Tx[]; missingTxs: (typeof missingHash)[] }>();
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockReturnValue(failure.promise);

      const prover = makeProver();
      failure.resolve({ txs: [], missingTxs: [missingHash] });
      await expect(prover.whenExecuted()).rejects.toThrow(/Txs not found/);
      // Subsequent cancel is a no-op; no throws.
      prover.cancel();
      expect(prover.isCancelled()).toBe(true);
      await prover.whenDone();
    });
  });

  // ---------------- message span validation ----------------

  describe('message span validation', () => {
    function useFeeder() {
      deps = { ...deps, epochInputFeeder: feeder };
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });
    }

    it('fails the prover when the message list does not cover the blocks leaf count range', async () => {
      useFeeder();
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      pinConsumedMessageCounts(checkpoint, [12, 13]);
      const causes = recordLoggedCauses();

      // The parent consumed 10, the blocks reach 13, but only two messages are supplied.
      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(10),
        l1ToL2Messages: [Fr.random(), Fr.random()],
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      expect(feeder.fed).toEqual([]);
      expect(causes()).toContainEqual(expect.stringMatching(/consumed 3 L1 to L2 messages .* but 2 were supplied/));
      expect(prover.isFailed()).toBe(true);
      expect(onFailed).toHaveBeenCalledWith(prover);

      await cleanup(prover);
    });

    it('fails the prover when a block leaf count falls below its parent', async () => {
      useFeeder();
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      pinConsumedMessageCounts(checkpoint, [13, 12]);
      const causes = recordLoggedCauses();

      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(10),
        l1ToL2Messages: [Fr.random(), Fr.random()],
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      expect(feeder.fed).toEqual([]);
      expect(causes()).toContainEqual(expect.stringMatching(/leaf count 12 is below its parent's 13/));
      expect(prover.isFailed()).toBe(true);

      await cleanup(prover);
    });

    it('fails the prover when a block consumes more than the per-block message cap', async () => {
      useFeeder();
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      // First block consumes one over the per-block cap; the Ethereum-ingest path must reject it here.
      pinConsumedMessageCounts(checkpoint, [MAX_L1_TO_L2_MSGS_PER_BLOCK + 1, MAX_L1_TO_L2_MSGS_PER_BLOCK + 2]);

      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(0),
        l1ToL2Messages: times(MAX_L1_TO_L2_MSGS_PER_BLOCK + 2, () => Fr.random()),
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      expect(feeder.fed).toEqual([]);
      expect(prover.isFailed()).toBe(true);

      await cleanup(prover);
    });
  });

  // ---------------- tx re-fetch for failure upload ----------------

  describe('getTxsForUpload', () => {
    // A minimal Tx stand-in: getTxsForUpload only keys the map by getTxHash().toString().
    const fakeTx = (hash: string) => ({ getTxHash: () => ({ toString: () => hash }) }) as unknown as Tx;

    it('re-fetches txs from the pool on demand (the prover caches nothing)', async () => {
      // The prover holds no tx map — the pool is the source of truth. Let the eager gather fail so the
      // pipeline unwinds, then reconfigure the pool and re-fetch, mirroring a post-failure upload.
      const prover = makeProver();
      await prover.whenExecuted().catch(() => {});

      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [fakeTx('0xaa'), fakeTx('0xbb')], missingTxs: [] });

      const uploaded = await prover.getTxsForUpload();
      // One fetch per block; returns the pool's txs keyed by hash.
      expect(txProvider.getTxsForBlock).toHaveBeenCalledTimes(checkpoint.blocks.length);
      expect(uploaded.get('0xaa')).toBeDefined();
      expect(uploaded.get('0xbb')).toBeDefined();

      await cleanup(prover);
    });

    it('re-fetches every tx for the upload even after the prover is cancelled', async () => {
      // A provider that honours the abort signal like the real one: an aborted fetch reports every tx as missing.
      // Cancelling the prover stops its own gather, but must not truncate a later failure-upload re-fetch.
      const prover = makeProver();
      prover.cancel();
      await prover.whenDone();

      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockImplementation((block, opts) => {
        const hashes = block.body.txEffects.map(txEffect => txEffect.txHash);
        return Promise.resolve(
          opts.signal?.aborted
            ? { txs: [], missingTxs: hashes }
            : { txs: hashes.map(hash => fakeTx(hash.toString())), missingTxs: [] },
        );
      });

      const uploaded = await prover.getTxsForUpload();
      const expectedHashes = checkpoint.blocks.flatMap(block =>
        block.body.txEffects.map(txEffect => txEffect.txHash.toString()),
      );
      expect(checkpoint.blocks.length).toBeGreaterThan(1);
      expect(expectedHashes.length).toBeGreaterThan(checkpoint.blocks[0].body.txEffects.length);
      expect([...uploaded.keys()].sort()).toEqual(expectedHashes.sort());
    });

    it('failure-upload re-fetches from the pool and builds complete EpochProvingJobData', async () => {
      const prover = makeProver();
      await prover.whenExecuted().catch(() => {});

      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [fakeTx('0xaa')], missingTxs: [] });

      const data = await SessionManager.buildProvingData([prover]);
      expect(data.txs.get('0xaa')).toBeDefined();
      expect(data.checkpoints).toEqual([checkpoint]);
      expect(data.epochNumber).toEqual(prover.epochNumber);

      await cleanup(prover);
    });
  });

  // ---------------- helpers ----------------

  /**
   * Pins the L1-to-L2 leaf counts of a checkpoint's blocks: the prover slices its message list by the deltas between
   * consecutive headers, and `Checkpoint.random` gives every header a random count. Each entry is the cumulative count
   * consumed through the block at that index; defaults to every block consuming nothing.
   */
  function pinConsumedMessageCounts(target: Checkpoint, counts: number[] = target.blocks.map(() => 0)) {
    target.blocks.forEach((block, i) => {
      block.header.state.l1ToL2MessageTree.nextAvailableLeafIndex = TreeLeafIndex(counts[i]);
    });
  }

  /**
   * Captures the error the prover logs as the cause of a failed run. `whenExecuted()` rejects with the
   * generic not-completed error rather than the cause, so the logged error is where the diagnostic is observable.
   */
  function recordLoggedCauses(): () => string[] {
    const causes: string[] = [];
    jest.spyOn(log, 'error').mockImplementation((_msg: string, err?: unknown) => {
      causes.push(err instanceof Error ? err.message : String(err));
    });
    return () => causes;
  }

  /** A previous block header whose L1-to-L2 leaf count is `consumedMessageCount`. */
  function makePreviousBlockHeader(consumedMessageCount = 0): BlockHeader {
    const header = BlockHeader.empty();
    header.state.l1ToL2MessageTree.nextAvailableLeafIndex = TreeLeafIndex(consumedMessageCount);
    return header;
  }

  function makeProver(overrides: Partial<CheckpointProverArgs> = {}): CheckpointProver {
    const target = overrides.checkpoint ?? checkpoint;
    if (overrides.l1ToL2Messages === undefined && overrides.previousBlockHeader === undefined) {
      pinConsumedMessageCounts(target);
    }
    const args: CheckpointProverArgs = {
      checkpoint: target,
      epochNumber: EpochNumber(5),
      verbatimAttestations: CommitteeAttestationsAndSigners.packAttestations([]),
      previousBlockHeader: makePreviousBlockHeader(),
      l1ToL2Messages: [],
      previousInboxRollingHash: Fr.ZERO,
      previousArchiveSiblingPath: makeTuple(ARCHIVE_HEIGHT, () => Fr.ZERO),
      ...overrides,
    };
    return new CheckpointProver(args, deps);
  }

  async function cleanup(prover: CheckpointProver): Promise<void> {
    if (!prover.isCancelled()) {
      prover.cancel({ routine: true });
    }
    await prover.whenDone();
  }
});

/** Records what the prover feeds; each checkpoint is accepted with `addCheckpointResult`. */
class FakeFeeder {
  fed: { checkpoint: Checkpoint; epochNumber: EpochNumber; txHashes: string[] }[] = [];
  addCheckpointResult: Promise<void> = Promise.resolve();

  addTxs() {
    return Promise.resolve();
  }

  addCheckpoint(input: { checkpoint: Checkpoint; epochNumber: EpochNumber }, txs: Iterable<Tx>) {
    this.fed.push({
      checkpoint: input.checkpoint,
      epochNumber: input.epochNumber,
      txHashes: [...txs].map(tx => tx.getTxHash().toString()),
    });
    return this.addCheckpointResult;
  }
}

/** Minimal Histogram/Gauge/Counter stub: only the methods ProverNodeJobMetrics records into. */
function noopMetric() {
  return { record: () => {}, add: () => {} };
}
