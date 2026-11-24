import { ARCHIVE_HEIGHT, MAX_L1_TO_L2_MSGS_PER_BLOCK } from '@aztec-labs/constants';
import { makeTuple } from '@aztec-labs/foundation/array';
import { CheckpointNumber, EpochNumber, TreeLeafIndex } from '@aztec-labs/foundation/branded-types';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { sleep } from '@aztec-labs/foundation/sleep';
import { DateProvider } from '@aztec-labs/foundation/timer';
import type { EpochProverFactory } from '@aztec-labs/prover-client';
import type { PublicProcessor, PublicProcessorFactory } from '@aztec-labs/simulator/server';
import { CommitteeAttestationsAndSigners, type L2Block } from '@aztec-labs/stdlib/block';
import { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { ForkMerkleTreeOperations, ITxProvider } from '@aztec-labs/stdlib/interfaces/server';
import { BlockHeader, type Tx } from '@aztec-labs/stdlib/tx';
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
  let publicProcessorFactory: ReturnType<typeof mock<PublicProcessorFactory>>;
  let dbProvider: ReturnType<typeof mock<Pick<ForkMerkleTreeOperations, 'fork'>>>;
  let onFailed: jest.Mock<(prover: CheckpointProver) => void>;
  let log: Logger;

  beforeEach(async () => {
    checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2 });

    txProvider = mock<ITxProvider>();
    proverFactory = mock<EpochProverFactory>();
    publicProcessorFactory = mock<PublicProcessorFactory>();
    dbProvider = mock<Pick<ForkMerkleTreeOperations, 'fork'>>();
    onFailed = jest.fn<(prover: CheckpointProver) => void>();
    log = createLogger('test:checkpoint-prover');

    // Default: gather rejects fast so the eager pipeline unwinds without hanging. A mock that
    // ignores the abort signal and never resolves would leave runPromise pending forever even
    // after cancel, which would in turn hang whenDone(). Per-test overrides reconfigure the mock
    // when a specific failure mode is under test.
    txProvider.getTxsForBlock.mockRejectedValue(new Error('test default: gather not configured'));

    deps = {
      proverFactory,
      publicProcessorFactory,
      dbProvider,
      txProvider,
      dateProvider: new DateProvider(),
      proverId: EthAddress.ZERO,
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
      deadline: undefined,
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

  // ---------------- cancellation short-circuits execution ----------------

  describe('cancellation short-circuits execution', () => {
    it('threads its abort signal into public execution so a cancel stops the current block', async () => {
      // Drive execution into the block loop: gather resolves, the forks are stubbed,
      // and public processing parks until its signal aborts. The captured signal must be the
      // prover's own abort signal, so cancelling the prover interrupts the in-flight block rather
      // than letting it run to completion before the next `signal.aborted` check.
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });

      dbProvider.fork.mockResolvedValue({
        appendLeaves: () => Promise.resolve(),
        close: () => Promise.resolve(),
      } as any);

      const processReached = promiseWithResolvers<AbortSignal>();
      const publicProcessor = {
        process: (_txs: unknown, limits: { signal?: AbortSignal }) => {
          processReached.resolve(limits.signal!);
          // Park until the signal aborts, mirroring PublicProcessor's per-tx abort check.
          return new Promise(resolve => {
            limits.signal?.addEventListener('abort', () => resolve([[], [], [], [], []]));
          });
        },
      };
      publicProcessorFactory.create.mockReturnValue(publicProcessor as any);

      const prover = makeProver();
      const signal = await processReached.promise;
      expect(signal.aborted).toBe(false);

      prover.cancel();
      expect(signal.aborted).toBe(true);
      await expect(prover.whenDone()).resolves.toBeUndefined();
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

  // ---------------- streaming message slicing ----------------

  describe('streaming message slicing', () => {
    /** Stubs the forks and public processor so the execute loop runs with empty-tx blocks, recording per-block messages. */
    function stubExecution() {
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });
      const appendLeaves = jest.fn((..._args: unknown[]) => Promise.resolve());
      dbProvider.fork.mockResolvedValue({ appendLeaves, close: () => Promise.resolve() } as any);
      publicProcessorFactory.create.mockReturnValue({ process: () => Promise.resolve([[], []]) } as any);
      return { fork: dbProvider.fork, appendLeaves };
    }

    it('slices the checkpoint messages per block by the headers leaf counts', async () => {
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 3, txsPerBlock: 0 });
      // The parent consumed 10 messages; the blocks consume 2, 0 and 1 more.
      pinConsumedMessageCounts(checkpoint, [12, 12, 13]);
      const messages = [Fr.random(), Fr.random(), Fr.random()];
      const { appendLeaves } = stubExecution();

      const prover = makeProver({ previousBlockHeader: makePreviousBlockHeader(10), l1ToL2Messages: messages });
      await (prover as any).runPromise;

      expect(appendLeaves.mock.calls.map(call => call[1])).toEqual([messages.slice(0, 2), [], messages.slice(2)]);
      expect(prover.isFailed()).toBe(false);

      await cleanup(prover);
    });

    it('resolves whenExecuted once every block was executed', async () => {
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      pinConsumedMessageCounts(checkpoint);
      const { fork } = stubExecution();

      const prover = makeProver({ previousBlockHeader: makePreviousBlockHeader(0) });
      await expect(prover.whenExecuted()).resolves.toBeUndefined();
      expect(fork).toHaveBeenCalledTimes(checkpoint.blocks.length);
      expect(prover.isFailed()).toBe(false);
      expect(onFailed).not.toHaveBeenCalled();

      await cleanup(prover);
    });

    it('fails the prover when the message list does not cover the blocks leaf count range', async () => {
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      pinConsumedMessageCounts(checkpoint, [12, 13]);
      const { fork } = stubExecution();
      const causes = recordLoggedCauses();

      // The parent consumed 10, the blocks reach 13, but only two messages are supplied.
      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(10),
        l1ToL2Messages: [Fr.random(), Fr.random()],
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      // The span is checked before any block is enqueued, so nothing was re-executed against a wrong slice.
      expect(fork).not.toHaveBeenCalled();
      expect(causes()).toContainEqual(expect.stringMatching(/consumed 3 L1 to L2 messages .* but 2 were supplied/));
      expect(prover.isFailed()).toBe(true);
      expect(onFailed).toHaveBeenCalledWith(prover);

      await cleanup(prover);
    });

    it('fails the prover when a block leaf count falls below its parent', async () => {
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      pinConsumedMessageCounts(checkpoint, [13, 12]);
      const { fork } = stubExecution();
      const causes = recordLoggedCauses();

      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(10),
        l1ToL2Messages: [Fr.random(), Fr.random()],
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      // Every block's count is checked before any block is enqueued, so a rewind later in the checkpoint still
      // leaves no block re-executing against a slice derived from it.
      expect(fork).not.toHaveBeenCalled();
      expect(causes()).toContainEqual(expect.stringMatching(/leaf count 12 is below its parent's 13/));
      expect(prover.isFailed()).toBe(true);

      await cleanup(prover);
    });

    it('fails the prover when a block consumes more than the per-block message cap', async () => {
      checkpoint = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 2, txsPerBlock: 0 });
      // First block consumes one over the per-block cap; the Ethereum-ingest path must reject it here.
      pinConsumedMessageCounts(checkpoint, [MAX_L1_TO_L2_MSGS_PER_BLOCK + 1, MAX_L1_TO_L2_MSGS_PER_BLOCK + 2]);
      const { fork } = stubExecution();

      const prover = makeProver({
        previousBlockHeader: makePreviousBlockHeader(0),
        l1ToL2Messages: times(MAX_L1_TO_L2_MSGS_PER_BLOCK + 2, () => Fr.random()),
      });

      await expect(prover.whenExecuted()).rejects.toThrow();
      // Rejected before any block is enqueued; the span matches, so the per-block cap is the only failure path.
      expect(fork).not.toHaveBeenCalled();
      expect(prover.isFailed()).toBe(true);

      await cleanup(prover);
    });
  });

  // ---------------- data-plane reorg fork fault ----------------

  describe('data-plane reorg fault', () => {
    it('rejects whenExecuted when a world-state fork faults mid-proof', async () => {
      // Models the data-plane prune race: gather succeeds, but the
      // world-state synchronizer has already unwound the base block, so forking it faults inside
      // executeCheckpoint. The fault must reject whenExecuted() AND mark the prover failed, so
      // the SessionManager won't build (or rebuild) an EpochSession over it until a re-add replaces it.
      txProvider.getTxsForBlock.mockReset();
      txProvider.getTxsForBlock.mockResolvedValue({ txs: [], missingTxs: [] });

      // The prune-induced fault: the base block was unwound, so forking it rejects. This is the
      // production signal — `Unable to get meta data for block N` out of world-state.
      dbProvider.fork.mockRejectedValue(new Error('Unable to get meta data for block 0'));

      const prover = makeProver();

      // The fork error aborts the block loop before completion. (The raw fork error is logged; the promise settles
      // as not-completed.)
      await expect(prover.whenExecuted()).rejects.toThrow(/did not complete block processing/);
      expect(dbProvider.fork).toHaveBeenCalled();
      expect(prover.isFailed()).toBe(true);
      // The owner is notified exactly once, with this prover, so it can upload a checkpoint post-mortem.
      expect(onFailed).toHaveBeenCalledTimes(1);
      expect(onFailed).toHaveBeenCalledWith(prover);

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

/** Minimal Histogram/Gauge/Counter stub: only the methods ProverNodeJobMetrics records into. */
function noopMetric() {
  return { record: () => {}, add: () => {} };
}
