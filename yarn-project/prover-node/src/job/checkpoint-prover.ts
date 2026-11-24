import type { ARCHIVE_HEIGHT } from '@aztec-labs/constants';
import { MAX_L1_TO_L2_MSGS_PER_BLOCK } from '@aztec-labs/constants';
import type { ViemCommitteeAttestations } from '@aztec-labs/ethereum/contracts';
import { BlockNumber, type EpochNumber, type SlotNumber } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import type { Logger } from '@aztec-labs/foundation/log';
import { type PromiseWithResolvers, promiseWithResolvers } from '@aztec-labs/foundation/promise';
import type { Tuple } from '@aztec-labs/foundation/serialize';
import { type DateProvider, Timer } from '@aztec-labs/foundation/timer';
import type { EpochProverFactory } from '@aztec-labs/prover-client';
import type { PublicProcessor, PublicProcessorFactory } from '@aztec-labs/simulator/server';
import { PublicSimulatorConfig } from '@aztec-labs/stdlib/avm';
import type { L2Block } from '@aztec-labs/stdlib/block';
import type { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { ForkMerkleTreeOperations, ITxProvider } from '@aztec-labs/stdlib/interfaces/server';
import { MerkleTreeId } from '@aztec-labs/stdlib/trees';
import type { BlockHeader, ProcessedTx, Tx, TxHash } from '@aztec-labs/stdlib/tx';

import type { ProverNodeJobMetrics } from '../metrics.js';

/** Dependencies a `CheckpointProver` needs at construction. */
export type CheckpointProverDeps = {
  proverFactory: EpochProverFactory;
  publicProcessorFactory: PublicProcessorFactory;
  dbProvider: Pick<ForkMerkleTreeOperations, 'fork'>;
  txProvider: ITxProvider;
  /** Clock the prover-node operates against — e2e fixtures inject a cheat-controlled one. */
  dateProvider: DateProvider;
  proverId: EthAddress;
  metrics: ProverNodeJobMetrics;
  /** Tx gathering deadline. */
  txGatheringTimeoutMs: number;
  /** Public processor deadline. */
  deadline: Date | undefined;
  /**
   * Fired once when the prover's execution rejects for a genuine (non-cancel) reason — an execution
   * fault or a prune-induced fork fault. Useful for performing post mortem on failures.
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
 * The prover eagerly starts its own tx gather and execution in the constructor, so
 * callers only need to call `whenExecuted()` to learn that the checkpoint was executed.
 *
 * A CheckpointProver does not survive a prune: its execution forks world-state per
 * block, and an L1 prune of a base block faults those reads. The store therefore cancels and
 * discards a prover when its checkpoint is pruned, and a re-add (even of identical content)
 * constructs a fresh prover.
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

  /** Resolved once every block of the checkpoint was executed, rejected on cancel/failure. */
  private readonly executed: PromiseWithResolvers<void> = promiseWithResolvers();

  // Three independent lifecycle facts — deliberately not collapsed into one status enum, because several
  // combinations are legal and relied on: a prover can be `completed` and then `cancelled` (routine
  // teardown of an already-executed checkpoint), or `completed` and then `failed`. Only `failed` + `cancelled`
  // is excluded — a cancel is not a failure (enforced in `failExecution`).
  /** Every block of the checkpoint was executed. */
  private completed = false;
  /** Execution rejected for a genuine (non-cancel) reason — an execution or prune-induced fork fault. */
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
   * True once this prover's execution has rejected for a genuine (non-cancel) reason — an execution
   * fault or a prune-induced world-state fork fault. A failed prover cannot be proven, so the reconciler must not build (or rebuild) an EpochSession over it; it is cleared only by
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

      // The gathered txs are consumed locally below (public processing) and then dropped.
      // They are deliberately not retained on the instance: the tx pool is the durable source and
      // `getTxsForUpload` re-fetches them by hash if a post-mortem upload needs them.

      this.deps.log.info(`Starting processing checkpoint ${this.checkpoint.number}`, {
        checkpointNumber: this.checkpoint.number,
        checkpointHash: this.checkpoint.hash().toString(),
        blockCount: this.checkpoint.blocks.length,
      });

      // Structural validation of the checkpoint's message span runs before any block is executed.
      const messagesPerBlock = this.sliceMessagesPerBlock();

      for (let blockIndex = 0; blockIndex < this.checkpoint.blocks.length; blockIndex++) {
        const blockTimer = new Timer();
        const block = this.checkpoint.blocks[blockIndex];
        const globalVariables = block.header.globalVariables;
        const blockTxs = this.getTxsForBlock(block, txs);
        const blockMessages = messagesPerBlock[blockIndex];

        const db = await this.createFork(BlockNumber(block.number - 1), blockMessages);
        try {
          if (signal.aborted) {
            return;
          }
          const config = PublicSimulatorConfig.from({
            proverId: this.deps.proverId.toField(),
            skipFeeEnforcement: false,
            collectDebugLogs: false,
            collectHints: true,
            collectPublicInputs: true,
            collectStatistics: false,
          });
          const publicProcessor = this.deps.publicProcessorFactory.create(db, globalVariables, config);
          await this.processTxs(publicProcessor, blockTxs);
        } finally {
          await db.close();
        }
        if (signal.aborted) {
          return;
        }

        this.deps.metrics.recordBlockProcessing(blockTimer.ms());
      }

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
   * Splits the supplied L1-to-L2 messages into the slice each block of the checkpoint consumes, rejecting a span
   * that does not describe this checkpoint.
   *
   * The messages are consumed contiguously across the checkpoint's blocks, so each block's slice runs from its
   * parent block's L1-to-L2 leaf count to its own (compact indices make leaf count equal cumulative message count).
   * The supplied list must cover exactly the range from the previous block to the last one and the per-block counts
   * must not rewind, or the slices would be silently misassigned and only caught by the header mismatch after the
   * block was fully re-executed.
   */
  private sliceMessagesPerBlock(): Fr[][] {
    const l1ToL2LeafCount = (header: BlockHeader) => Number(header.state.l1ToL2MessageTree.nextAvailableLeafIndex);
    const checkpointStartLeafCount = l1ToL2LeafCount(this.previousBlockHeader);
    const checkpointEndLeafCount = l1ToL2LeafCount(this.checkpoint.blocks.at(-1)!.header);
    if (this.l1ToL2Messages.length !== checkpointEndLeafCount - checkpointStartLeafCount) {
      throw new Error(
        `Checkpoint ${this.checkpoint.number} consumed ${checkpointEndLeafCount - checkpointStartLeafCount} L1 to L2 messages ` +
          `(leaf counts ${checkpointStartLeafCount} to ${checkpointEndLeafCount}) but ${this.l1ToL2Messages.length} were supplied`,
      );
    }

    let previousBlockLeafCount = checkpointStartLeafCount;
    return this.checkpoint.blocks.map(block => {
      const blockEndLeafCount = l1ToL2LeafCount(block.header);
      if (blockEndLeafCount < previousBlockLeafCount) {
        throw new Error(
          `Block ${block.number} L1 to L2 leaf count ${blockEndLeafCount} is below its parent's ${previousBlockLeafCount}`,
        );
      }
      // The live p2p path enforces this cap; the Ethereum-ingest path must too, or an over-cap block
      // is accepted here and only fails later in bundle construction.
      if (blockEndLeafCount - previousBlockLeafCount > MAX_L1_TO_L2_MSGS_PER_BLOCK) {
        throw new Error(
          `Block ${block.number} consumes ${blockEndLeafCount - previousBlockLeafCount} L1 to L2 messages, above the per-block cap of ${MAX_L1_TO_L2_MSGS_PER_BLOCK}`,
        );
      }
      const blockMessages = this.l1ToL2Messages.slice(
        previousBlockLeafCount - checkpointStartLeafCount,
        blockEndLeafCount - checkpointStartLeafCount,
      );
      previousBlockLeafCount = blockEndLeafCount;
      return blockMessages;
    });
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

  private getTxsForBlock(block: L2Block, txs: Map<string, Tx>): Tx[] {
    return block.body.txEffects.map(txEffect => txs.get(txEffect.txHash.toString())!);
  }

  private async processTxs(publicProcessor: PublicProcessor, txs: Tx[]): Promise<ProcessedTx[]> {
    // Pass the abort signal so a prune-driven cancel stops the current block's public execution
    // immediately, rather than running it to completion before the next `signal.aborted` check.
    // On abort `process` returns a partial result, the length check below throws, and
    // `gatherAndExecute` swallows it via its `cancelled` guard.
    const [processedTxs, failedTxs] = await publicProcessor.process(txs, {
      deadline: this.deps.deadline,
      signal: this.abortController.signal,
    });

    if (failedTxs.length) {
      const failedTxHashes = await Promise.all(failedTxs.map(({ tx }) => tx.getTxHash()));
      throw new Error(
        `Txs failed processing: ${failedTxs
          .map(({ error }, index) => `${failedTxHashes[index]} (${error})`)
          .join(', ')}`,
      );
    }

    if (processedTxs.length !== txs.length) {
      throw new Error(`Failed to process all txs: processed ${processedTxs.length} out of ${txs.length}`);
    }

    return processedTxs;
  }

  private async createFork(blockNumber: BlockNumber, l1ToL2Messages: Fr[]) {
    const db = await this.deps.dbProvider.fork(blockNumber);
    // Append the block's real message leaves unpadded at compact indices.
    await db.appendLeaves(MerkleTreeId.L1_TO_L2_MESSAGE_TREE, l1ToL2Messages);
    return db;
  }
}
