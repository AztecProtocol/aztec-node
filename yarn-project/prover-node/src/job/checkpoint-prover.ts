import type { ARCHIVE_HEIGHT } from '@aztec-labs/constants';
import type { ViemCommitteeAttestations } from '@aztec-labs/ethereum/contracts';
import type { EpochNumber, SlotNumber } from '@aztec-labs/foundation/branded-types';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { Logger } from '@aztec-labs/foundation/log';
import { type PromiseWithResolvers, promiseWithResolvers } from '@aztec-labs/foundation/promise';
import type { Tuple } from '@aztec-labs/foundation/serialize';
import { type DateProvider, Timer } from '@aztec-labs/foundation/timer';
import type { EpochProverFactory } from '@aztec-labs/prover-client';
import type { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { ITxProvider } from '@aztec-labs/stdlib/interfaces/server';
import type { BlockHeader, Tx, TxHash } from '@aztec-labs/stdlib/tx';

import type { EpochInputFeeder } from '../epoch-builder/feeder.js';
import type { LeanVmAggregator } from '../leanvm-agg/aggregator.js';
import type { ProverNodeJobMetrics } from '../metrics.js';
import { sliceMessagesPerBlock } from './slice-messages.js';

/** Dependencies a `CheckpointProver` needs at construction. */
export type CheckpointProverDeps = {
  proverFactory: EpochProverFactory;
  txProvider: ITxProvider;
  /** Clock the prover-node operates against — e2e fixtures inject a cheat-controlled one. */
  dateProvider: DateProvider;
  metrics: ProverNodeJobMetrics;
  /** Tx gathering deadline. */
  txGatheringTimeoutMs: number;
  /**
   * Hands each gathered checkpoint to the epoch input builder. Without it, a checkpoint counts as executed once its
   * transactions are gathered.
   */
  epochInputFeeder?: Pick<EpochInputFeeder, 'addTxs' | 'addCheckpoint'>;
  /** Merges the epoch's leanVM client proofs as its checkpoints are accepted (the aggregate route). */
  leanVmAggregator?: Pick<LeanVmAggregator, 'addCheckpoint'>;
  /**
   * Fired once when the prover's execution rejects for a genuine (non-cancel) reason — a gather or
   * epoch input builder fault. Useful for performing post mortem on failures.
   */
  onFailed?: (prover: CheckpointProver) => void;
  /**
   * Test-only hook: if set, invoked at the start of checkpoint execution instead of proving. Lets e2e
   * tests force an execution failure (it should throw) to exercise the checkpoint failure/upload path.
   */
  checkpointProveOverride?: () => Promise<never>;
  log: Logger;
};

/** Test-only hooks the store injects into every `CheckpointProver` it constructs. */
export type CheckpointProverTestHooks = {
  /** If set, invoked at the start of checkpoint execution instead of proving; should throw to fail. */
  checkpointProveOverride?: () => Promise<never>;
};

/** Inputs that fully describe a checkpoint at register time. */
export type CheckpointProverArgs = {
  checkpoint: Checkpoint;
  /** Epoch the checkpoint belongs to (derivable from slot + L1 constants; cached at register time). */
  epochNumber: EpochNumber;
  /** The packed attestations tuple exactly as posted to L1; what an epoch proof submission has to reproduce. */
  verbatimAttestations: ViemCommitteeAttestations;
  previousBlockHeader: BlockHeader;
  l1ToL2Messages: Fr[];
  /** Inbox rolling hash of the previous checkpoint (this checkpoint's chain start); genesis is zero. */
  previousInboxRollingHash: Fr;
  previousArchiveSiblingPath: Tuple<Fr, typeof ARCHIVE_HEIGHT>;
};

/**
 * Self-contained per-checkpoint prover, content-addressed by
 * `(checkpoint number, slot number, checkpoint archive root)`.
 *
 * The store creates a CheckpointProver once per content-key. Keying on the checkpoint's
 * own archive root (its post-state) means two checkpoints are "the same" iff they
 * produce the same archive — so a reorg branch, or a replacement built on the same
 * predecessor but with different content, keys to a distinct prover.
 *
 * The prover eagerly starts its own tx gather and feed in the constructor, so callers only need to call
 * `whenExecuted()`. With an epoch input feeder it resolves once the builder accepted the checkpoint; without one, once
 * the checkpoint's transactions are gathered.
 *
 * A CheckpointProver does not survive a prune: the builder's epoch is rolled back past the pruned checkpoint. The
 * store therefore cancels and discards a prover when its checkpoint is pruned, and a re-add (even of identical
 * content) constructs a fresh prover.
 *
 * `cancel()` is idempotent. It aborts the gather + execution, rejects the execution
 * promise, and exposes a `whenDone()` that resolves once teardown has unwound.
 */
export class CheckpointProver {
  readonly id: string;
  readonly checkpoint: Checkpoint;
  readonly epochNumber: EpochNumber;
  readonly slotNumber: SlotNumber;
  readonly verbatimAttestations: ViemCommitteeAttestations;
  readonly previousBlockHeader: BlockHeader;
  readonly l1ToL2Messages: Fr[];
  readonly previousInboxRollingHash: Fr;
  readonly previousArchiveSiblingPath: Tuple<Fr, typeof ARCHIVE_HEIGHT>;

  /** Resolved once the checkpoint was executed, rejected on cancel/failure. */
  private readonly executed: PromiseWithResolvers<void> = promiseWithResolvers();

  // Three independent lifecycle facts — deliberately not collapsed into one status enum, because several
  // combinations are legal and relied on: a prover can be `completed` and then `cancelled` (routine
  // teardown of an already-executed checkpoint), or `completed` and then `failed`. Only `failed` + `cancelled`
  // is excluded — a cancel is not a failure (enforced in `failExecution`).
  /** The checkpoint was executed. */
  private completed = false;
  /** Execution rejected for a genuine (non-cancel) reason. */
  private failed = false;
  /** The prover was torn down (prune / reap / shutdown). */
  private cancelled = false;
  private readonly abortController = new AbortController();

  /** Tracks the eager gather+execute task so `cancel()` and `whenDone()` can await its unwind. */
  private readonly runPromise: Promise<void>;
  /** Tracks the cancel-driven teardown so `whenDone()` can await it. */
  private cancelPromise?: Promise<void>;

  constructor(
    args: CheckpointProverArgs,
    private readonly deps: CheckpointProverDeps,
  ) {
    this.checkpoint = args.checkpoint;
    this.epochNumber = args.epochNumber;
    this.slotNumber = args.checkpoint.header.slotNumber;
    this.verbatimAttestations = args.verbatimAttestations;
    this.previousBlockHeader = args.previousBlockHeader;
    this.l1ToL2Messages = args.l1ToL2Messages;
    this.previousInboxRollingHash = args.previousInboxRollingHash;
    this.previousArchiveSiblingPath = args.previousArchiveSiblingPath;
    this.id = CheckpointProver.idFor(args.checkpoint);
    // Mark executed as observed so a cancel that lands before any consumer awaits
    // does not surface as an unhandled rejection.
    this.executed.promise.catch(() => {});
    deps.log.info(`Created CheckpointProver ${this.id}`, {
      checkpointNumber: this.checkpoint.number,
      epochNumber: this.epochNumber,
      slotNumber: this.slotNumber,
      blockCount: this.checkpoint.blocks.length,
      l1ToL2MessageCount: this.l1ToL2Messages.length,
      archiveRoot: this.checkpoint.archive.root.toString(),
    });
    // Kick off the eager gather + execution pipeline.
    this.runPromise = this.gatherAndExecute();
  }

  /**
   * Stable content-addressed identifier: `${checkpoint number}:${slot}:${archive root}`.
   * The archive root is the checkpoint's post-state, so it distinguishes any two
   * checkpoints that differ in history or content while collapsing identical re-adds.
   */
  public static idFor(checkpoint: Checkpoint): string {
    return `${checkpoint.number}:${checkpoint.header.slotNumber}:${checkpoint.archive.root.toString()}`;
  }

  public isCancelled(): boolean {
    return this.cancelled;
  }

  /**
   * True once this prover's execution has rejected for a genuine (non-cancel) reason. A failed prover cannot be proven, so the reconciler must not build (or rebuild) an EpochSession over it; it is cleared only by
   * a prune/re-add replacing it with a fresh prover, or by expiry reaping it.
   */
  public isFailed(): boolean {
    return this.failed;
  }

  /** AbortSignal that fires on cancel — for callers that want to wire their own tasks. */
  public getAbortSignal(): AbortSignal {
    return this.abortController.signal;
  }

  /** Promise that resolves once this checkpoint was executed (or rejects). */
  public whenExecuted(): Promise<void> {
    return this.executed.promise;
  }

  /** Resolves when all in-flight work for this prover has fully unwound. */
  public async whenDone(): Promise<void> {
    await this.runPromise.catch(() => {});
    if (this.cancelPromise) {
      await this.cancelPromise;
    }
  }

  private async gatherAndExecute(): Promise<void> {
    try {
      const txs = await this.gatherTxs();
      if (this.cancelled) {
        return;
      }
      await this.executeCheckpoint(txs);
    } catch (err) {
      if (this.cancelled) {
        this.deps.log.debug(`CheckpointProver ${this.id} cancelled during gather/execute`, {
          checkpointNumber: this.checkpoint.number,
        });
        return;
      }
      this.deps.log.error(`Error in CheckpointProver ${this.id}`, err, {
        checkpointNumber: this.checkpoint.number,
      });
      this.failExecution(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /**
   * Rejects the execution promise and, unless this is a cancellation, records the prover as failed so
   * the reconciler won't build an EpochSession over it. First rejection wins, so a later duplicate reject
   * (e.g. the executeCheckpoint `finally`) is a harmless no-op.
   */
  private failExecution(err: Error): void {
    if (!this.cancelled && !this.failed) {
      this.failed = true;
      // Notify the owner so it can upload a post-mortem for this checkpoint. Fire-and-forget: the
      // callback must not block the prover's teardown, and a throw in it must not mask the rejection.
      try {
        this.deps.onFailed?.(this);
      } catch (err) {
        this.deps.log.error(`Error in CheckpointProver onFailed callback for ${this.id}`, err);
      }
    }
    this.executed.reject(err);
  }

  /**
   * Fetches every tx in this checkpoint from the tx pool (by hash, via the block tx effects). Aborting `signal` stops
   * the fetch's retries early; txs not found by then are reported as missing.
   */
  private async fetchTxs(signal?: AbortSignal): Promise<{ txs: Map<string, Tx>; missingTxs: TxHash[] }> {
    const deadline = new Date(this.deps.dateProvider.now() + this.deps.txGatheringTimeoutMs);
    const txsByBlock = await Promise.all(
      this.checkpoint.blocks.map(block => this.deps.txProvider.getTxsForBlock(block, { deadline, signal })),
    );
    const txs = txsByBlock.flatMap(({ txs }) => txs);
    const missingTxs = txsByBlock.flatMap(({ missingTxs }) => missingTxs);
    return { txs: new Map<string, Tx>(txs.map(tx => [tx.getTxHash().toString(), tx])), missingTxs };
  }

  /**
   * Fetches the txs to prove. Cancelling the prover stops the fetch's retries and the waits between them; a request
   * already sent to a tx source still has to settle.
   */
  private async gatherTxs(): Promise<Map<string, Tx>> {
    const { txs, missingTxs } = await this.fetchTxs(this.abortController.signal);
    if (missingTxs.length > 0) {
      throw new Error(
        `Txs not found for checkpoint ${this.checkpoint.number}: ${missingTxs.map(hash => hash.toString()).join(', ')}`,
      );
    }
    return txs;
  }

  /**
   * Re-fetches this checkpoint's txs from the tx pool for a post-mortem failure upload.
   *
   * The prover does not cache txs on the heap — they are consumed during proving and dropped — so the
   * durable pool (which keeps a mined tx until L1 finality, with A-1274's retention margin covering a
   * lagging prover) is the source of truth, read back by hash here. Best-effort: any tx the pool can
   * no longer supply is logged and omitted rather than failing the upload, since a partial post-mortem
   * snapshot is still useful for diagnosis.
   */
  public async getTxsForUpload(): Promise<Map<string, Tx>> {
    const { txs, missingTxs } = await this.fetchTxs();
    if (missingTxs.length > 0) {
      this.deps.log.warn(
        `Missing ${missingTxs.length} tx(s) re-fetching checkpoint ${this.checkpoint.number} for failure upload`,
        { checkpointNumber: this.checkpoint.number, missingTxCount: missingTxs.length },
      );
    }
    return txs;
  }

  private async executeCheckpoint(txs: Map<string, Tx>): Promise<void> {
    const signal = this.abortController.signal;
    const checkpointTimer = new Timer();

    try {
      // Test hook: force an execution failure to exercise the checkpoint failure/upload path.
      if (this.deps.checkpointProveOverride) {
        await this.deps.checkpointProveOverride();
      }

      // The gathered txs are handed to the feeder and then dropped. They are deliberately not retained on the
      // instance: the tx pool is the durable source and `getTxsForUpload` re-fetches them by hash if a post-mortem
      // upload needs them.

      this.deps.log.info(`Starting processing checkpoint ${this.checkpoint.number}`, {
        checkpointNumber: this.checkpoint.number,
        checkpointHash: this.checkpoint.hash().toString(),
        blockCount: this.checkpoint.blocks.length,
      });

      // Structural validation of the checkpoint's message span runs before anything is fed.
      sliceMessagesPerBlock(this.checkpoint, this.previousBlockHeader, this.l1ToL2Messages);

      const feeder = this.deps.epochInputFeeder;
      if (feeder) {
        await feeder.addTxs(this.epochNumber, txs.values());
        if (signal.aborted) {
          return;
        }
        await feeder.addCheckpoint(this, txs.values());
        if (signal.aborted) {
          return;
        }
      }
      // After the feeder: it accepts checkpoints in chain order only, which is the order the aggregate chains them in.
      this.deps.leanVmAggregator?.addCheckpoint(
        this.epochNumber,
        {
          number: this.checkpoint.number,
          archiveRoot: this.checkpoint.archive.root.toString(),
          lastArchiveRoot: this.checkpoint.header.lastArchiveRoot.toString(),
          lastBlock: this.checkpoint.blocks.at(-1)!.number,
        },
        this.checkpoint.blocks.flatMap(block => block.body.txEffects.map(effect => txs.get(effect.txHash.toString())!)),
      );

      this.completed = true;
      const numTxs = this.checkpoint.blocks.reduce((acc, block) => acc + block.body.txEffects.length, 0);
      this.deps.metrics.recordCheckpointProcessing(checkpointTimer.ms(), this.checkpoint.blocks.length, numTxs);
      this.deps.log.info(`Finished executing checkpoint ${this.checkpoint.number} in ${checkpointTimer.ms()}ms`, {
        checkpointNumber: this.checkpoint.number,
        blockCount: this.checkpoint.blocks.length,
        durationMs: checkpointTimer.ms(),
      });
      this.executed.resolve();
    } finally {
      if (!this.completed) {
        this.failExecution(new Error(`Checkpoint ${this.id} did not complete block processing`));
      }
    }
  }

  /**
   * Mark cancelled. Idempotent. Aborts in-flight work and rejects the execution promise. The teardown promise is
   * exposed via `whenDone()`.
   *
   * `routine` distinguishes a post-finalize teardown (checkpoint already executed, fires
   * once at prover exit) from a real abort (reorg, prune, deadline). Behaviour is
   * identical either way; the flag only adjusts log verbosity.
   */
  public cancel({ routine = false }: { routine?: boolean } = {}): void {
    if (this.cancelled) {
      return;
    }
    this.cancelled = true;
    // A teardown of a completed prover is routine regardless of the caller's flag —
    // we logged the work as done already, so don't relabel it as a mid-flight cancel.
    if (routine || this.completed) {
      this.deps.log.verbose(`Tearing down CheckpointProver ${this.id}`, {
        checkpointNumber: this.checkpoint.number,
        wasCompleted: this.completed,
      });
    } else {
      this.deps.log.info(`Cancelling in-flight CheckpointProver ${this.id}`, {
        checkpointNumber: this.checkpoint.number,
        wasCompleted: this.completed,
      });
    }
    this.abortController.abort();
    this.executed.reject(new Error(`Checkpoint ${this.id} cancelled`));
    this.cancelPromise = this.runPromise.catch(() => {});
  }
}
