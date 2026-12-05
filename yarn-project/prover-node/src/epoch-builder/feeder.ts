import type { BlockNumber, CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { type PromiseWithResolvers, promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { SerialQueue } from '@aztec-labs/foundation/queue';
import { Timer } from '@aztec-labs/foundation/timer';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { ProtocolContractsList } from '@aztec-labs/protocol-contracts';
import { CdbIpcServer, PublicContractsDB } from '@aztec-labs/simulator/server';
import type { ContractDataSource } from '@aztec-labs/stdlib/contract';
import { type L1RollupConstants, getEpochAtSlot } from '@aztec-labs/stdlib/epoch-helpers';
import type { WorldStateSynchronizer } from '@aztec-labs/stdlib/interfaces/server';
import type { LeanVmProgramLibrary } from '@aztec-labs/stdlib/proofs';
import type { Tx } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { CheckpointProverArgs } from '../job/checkpoint-prover.js';
import { sliceMessagesPerBlock } from '../job/slice-messages.js';
import type { AsyncApi } from './generated/async.js';
import { blockHeader, checkpointHeader, field, txMessage } from './messages.js';
import { EpochBuilderService } from './service.js';

/** The builder requests the feeder uses. */
export type EpochBuilderApi = Pick<
  AsyncApi,
  'startEpoch' | 'addTx' | 'addBlock' | 'endCheckpoint' | 'rollback' | 'finish' | 'abortEpoch'
>;

/** A running builder process, as the feeder holds it. */
export interface EpochBuilderHandle {
  api: EpochBuilderApi;
  stop(): Promise<void>;
}

/** The contract database server the builder reads contracts from. */
export interface EpochBuilderCdbServer {
  readonly ipcPath: string;
  registerFork(forkId: number, contractsDB: PublicContractsDB, timestamp: bigint): void;
  close(): Promise<void>;
}

export interface EpochInputFeederConfig {
  /** Path of the `aztec-epoch-builder` binary. */
  binary: string;
  /** The fork key the builder's contract reads are registered under. Must not collide with the node's wsdb fork ids. */
  cdbForkId?: number;
  /** The prover id the epoch program commits to. Defaults to the first checkpoint's coinbase. */
  proverId?: EthAddress;
  /**
   * Runs the builder on the leanVM aggregate route (`--route leanvm-agg-v1a`): transactions carry their leanVM
   * statements (`Tx.leanVmProof`) instead of Chonk proofs, and `finish` takes the epoch's aggregate.
   */
  leanVm?: LeanVmBuilderRoute;
}

/** The leanVM aggregate route of the builder. */
export interface LeanVmBuilderRoute {
  /** The client programs of the aggregate's key, in its library order. */
  library: LeanVmProgramLibrary;
  /** The aggregate's verification key directory (`key.txt`, `merge.hdr`). */
  aggKeyDir: string;
  /** The kernels' VK tree root (hex) a v1a statement's kernel id must be; the protocol's by default. */
  vkTreeRoot?: string;
}

/** The builder's arguments for its route. */
export function builderRouteArgs(leanVm: LeanVmBuilderRoute | undefined): string[] {
  return leanVm
    ? [
        '--route',
        'leanvm-agg-v1a',
        '--agg-key',
        leanVm.aggKeyDir,
        '--vk-tree-root',
        leanVm.vkTreeRoot ?? getVKTreeRoot().toString(),
      ]
    : [];
}

export interface EpochInputFeederDeps {
  worldState: Pick<WorldStateSynchronizer, 'getCommitted' | 'syncImmediate'>;
  contractDataSource: ContractDataSource;
  l1Constants: Pick<L1RollupConstants, 'epochDuration'>;
  log?: Logger;
  /** Replaces the builder process and the contract database server, for tests. */
  factories?: {
    startService(
      binary: string,
      socket: string,
      log: (message: string) => void,
      args?: string[],
    ): Promise<EpochBuilderHandle>;
    createCdbServer(): EpochBuilderCdbServer;
  };
}

/** What the feeder needs to know about a checkpoint. */
export type EpochFeederCheckpoint = Pick<
  CheckpointProverArgs,
  'checkpoint' | 'epochNumber' | 'previousBlockHeader' | 'l1ToL2Messages' | 'previousInboxRollingHash'
>;

/** A checkpoint an input is expected to hold: a `Checkpoint` fits. */
export interface ExpectedCheckpoint {
  number: CheckpointNumber;
  archive: { root: Fr };
}

/** The input file the builder wrote. */
export interface EpochInput {
  outPath: string;
  inputBytes: number;
  sha256: Buffer;
  /** The 32-byte digest the epoch program commits to. */
  digest: Buffer;
  txCount: number;
}

/** The checkpoints the builder holds for the epoch are not the ones the session expected, or it holds none. */
export class StaleEpochSessionError extends Error {
  /** The session can be rebuilt from the checkpoint store, so the caller may retry. */
  readonly retryable = true;
  constructor(message: string) {
    super(message);
    this.name = 'StaleEpochSessionError';
  }
}

/** The epoch was aborted (a prune, an expiry, a failed start, a shutdown) before the request could finish. */
export class EpochAbortedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EpochAbortedError';
  }
}

/** The world state database no longer holds the epoch's start block, or does not hold it yet. */
export class StartBlockHistoryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StartBlockHistoryError';
  }
}

/** The builder's contract database did not have a contract the epoch needs. The epoch was aborted. */
export class MissingContractError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MissingContractError';
  }
}

/** A different checkpoint with the same number was already fed to the epoch; prune it first. */
export class CheckpointConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CheckpointConflictError';
  }
}

type FedCheckpoint = { number: CheckpointNumber; archiveRoot: string; lastBlock: number };

type Waiting = {
  input: EpochFeederCheckpoint;
  txs: Map<string, Tx>;
  first: boolean;
  done: PromiseWithResolvers<void>;
};

type Feed = {
  epoch: EpochNumber;
  /** The builder's id for this run of the epoch; a restart gets a new one. */
  id: number;
  queue: SerialQueue;
  waiting: Waiting[];
  fed: FedCheckpoint[];
  inFlight: boolean;
  opened: boolean;
  aborted: boolean;
  apiReleased: boolean;
  /** The number of the block before the epoch's first. */
  startBlock: number;
};

const MAX_OPEN_EPOCHS = 2;

const HISTORY_ERROR = /world state database failed a read|cannot read the world state at the epoch's start block/;
const CONTRACT_ERROR = /contract database was asked for/;

/**
 * Feeds epochs to the epoch input builder, one builder epoch per epoch number.
 *
 * An epoch starts with its first checkpoint (the one whose predecessor is in an earlier epoch), once world state has
 * synced the block before it. Checkpoints are fed in chain order whatever the order they arrive in, each only after
 * its predecessor's `EndCheckpoint`. At most two epochs are open in the builder: starting a third aborts the oldest.
 *
 * A request failing leaves the epoch at its last good checkpoint (a rollback), except a missing contract or a start
 * block whose history is gone, which abort it: registering its checkpoints again starts it over. Nothing is persisted.
 */
export class EpochInputFeeder {
  private readonly log: Logger;
  private readonly feeds = new Map<EpochNumber, Feed>();
  /** Feeds the builder holds an epoch for. */
  private readonly held = new Set<Feed>();
  private readonly starts = new SerialQueue();
  private nextId = 1;
  private service?: EpochBuilderHandle;
  private cdb?: EpochBuilderCdbServer;
  private scratch?: string;
  private wsdbSocket?: string;

  constructor(
    private readonly config: EpochInputFeederConfig,
    private readonly deps: EpochInputFeederDeps,
  ) {
    this.log = deps.log ?? createLogger('prover-node:epoch-input-feeder');
    this.starts.start();
  }

  /** Spawns the builder on a short socket path and hosts the contract database it reads from. */
  public async start(): Promise<void> {
    if (this.service) {
      return;
    }
    const { worldState, contractDataSource, factories } = this.deps;
    this.wsdbSocket = worldState.getCommitted().getIpcPath();
    this.scratch = await mkdtemp(join(tmpdir(), 'eb-'));
    const cdb = factories?.createCdbServer() ?? new CdbIpcServer();
    cdb.registerFork(
      this.config.cdbForkId ?? 1 << 30,
      new PublicContractsDB(contractDataSource),
      BigInt(Math.floor(Date.now() / 1000)),
    );
    this.cdb = cdb;
    try {
      const log = (message: string) => this.log.verbose(message);
      const socket = join(this.scratch, 'b.sock');
      const args = builderRouteArgs(this.config.leanVm);
      this.service = factories
        ? await factories.startService(this.config.binary, socket, log, args)
        : await EpochBuilderService.start(this.config.binary, socket, log, args);
    } catch (err) {
      await this.cleanup();
      throw err;
    }
  }

  /** Aborts every open epoch, stops the builder and the contract database server. */
  public async stop(): Promise<void> {
    await Promise.all([...this.feeds.values()].map(feed => this.release(feed, false)));
    await this.cleanup();
    await this.starts.end();
  }

  private async cleanup(): Promise<void> {
    await this.service?.stop().catch(err => this.log.warn(`Stopping the epoch builder failed`, { err }));
    await this.cdb?.close().catch(err => this.log.warn(`Closing the contract database server failed`, { err }));
    if (this.scratch) {
      await rm(this.scratch, { recursive: true, force: true });
    }
    this.service = undefined;
    this.cdb = undefined;
    this.scratch = undefined;
  }

  /**
   * Sends transactions to the builder ahead of the blocks that hold them, so that adding the block finds their proofs
   * reduced. Best effort: does nothing for an epoch the builder has not opened, and a transaction the builder
   * rejects is left for the block's own request to report.
   */
  public async addTxs(epoch: EpochNumber, txs: Iterable<Tx>): Promise<void> {
    const feed = this.feeds.get(epoch);
    if (!feed?.opened) {
      return;
    }
    const messages = [...txs].map(tx => txMessage(tx, this.config.leanVm?.library));
    await feed.queue.put(async () => {
      for (const tx of messages) {
        if (feed.aborted) {
          return;
        }
        try {
          await this.api().addTx({ epochId: feed.id, tx });
        } catch (err) {
          this.log.warn(`Prefetching a transaction for epoch ${epoch} failed`, { err });
        }
      }
    });
  }

  /**
   * Feeds a checkpoint to its epoch's builder run: each block with its slice of the L1-to-L2 messages, then the
   * checkpoint's end. Resolves when `EndCheckpoint` succeeded, so the builder's block and checkpoint headers matched
   * the ones given. Waits for the checkpoint's predecessor if it has not been fed yet. Rejects with the builder's
   * error if a header does not match, with `EpochAbortedError` if the epoch is aborted first, and with a
   * `MissingContractError` or `StartBlockHistoryError` when the epoch had to be aborted for that reason.
   * Adding a checkpoint that was already fed resolves at once.
   *
   * @param txs - the transactions of the checkpoint's blocks, as many as are known
   */
  public addCheckpoint(input: EpochFeederCheckpoint, txs: Iterable<Tx>): Promise<void> {
    if (!this.service) {
      return Promise.reject(new Error('The epoch input feeder is not started'));
    }
    const { checkpoint, epochNumber: epoch } = input;
    const archiveRoot = checkpoint.archive.root.toString();
    let feed = this.feeds.get(epoch);
    const fed = feed?.fed.find(c => c.number === checkpoint.number);
    if (fed) {
      return fed.archiveRoot === archiveRoot
        ? Promise.resolve()
        : Promise.reject(
            new CheckpointConflictError(
              `Epoch ${epoch} already holds a different checkpoint ${checkpoint.number}; prune it first`,
            ),
          );
    }
    const waiting = feed?.waiting.find(w => w.input.checkpoint.number === checkpoint.number);
    if (waiting) {
      return waiting.input.checkpoint.archive.root.toString() === archiveRoot
        ? waiting.done.promise
        : Promise.reject(
            new CheckpointConflictError(
              `Epoch ${epoch} is already waiting for a different checkpoint ${checkpoint.number}`,
            ),
          );
    }
    if (!feed) {
      feed = this.newFeed(epoch);
    }
    const item: Waiting = {
      input,
      txs: new Map([...txs].map(tx => [tx.getTxHash().toString(), tx])),
      first: this.startsEpoch(input),
      done: promiseWithResolvers<void>(),
    };
    feed.waiting.push(item);
    this.pump(feed);
    return item.done.promise;
  }

  /**
   * The chain was pruned to `lastKeptBlock`. Checkpoints above it are removed from every epoch: waiting ones are
   * rejected, fed ones are rolled back in the builder to the last checkpoint kept. An epoch left with no checkpoint
   * kept, or whose start block is above `lastKeptBlock`, is aborted.
   */
  public async prune(lastKeptBlock: BlockNumber): Promise<void> {
    await Promise.all([...this.feeds.values()].map(feed => this.pruneFeed(feed, lastKeptBlock)));
  }

  /** Aborts the epochs up to and including `expiredEpoch`, whose proof can no longer be submitted. */
  public async expire(expiredEpoch: EpochNumber): Promise<void> {
    await Promise.all(
      [...this.feeds.values()].filter(feed => feed.epoch <= expiredEpoch).map(feed => this.release(feed, false)),
    );
  }

  /** Releases an epoch in the builder without writing anything. Does nothing for an epoch that is not open. */
  public async abort(epoch: EpochNumber): Promise<void> {
    const feed = this.feeds.get(epoch);
    if (feed) {
      await this.release(feed, false);
    }
  }

  /**
   * Writes the input of the epoch's checkpoints, which must be exactly `expected` (numbers and archive roots, in
   * order). Throws `StaleEpochSessionError` if the epoch is not open or holds other checkpoints. The epoch stays open
   * afterwards: release it with `abort`. A builder on the leanVM route takes the epoch's aggregate proof from
   * `aggregatePath`.
   */
  public async finish(
    epoch: EpochNumber,
    expected: readonly ExpectedCheckpoint[],
    outPath: string,
    options: { aggregatePath?: string } = {},
  ): Promise<EpochInput> {
    const feed = this.feeds.get(epoch);
    if (!feed) {
      throw new StaleEpochSessionError(`Epoch ${epoch} is not open in the builder`);
    }
    return await feed.queue.put(async () => {
      if (feed.aborted) {
        throw new StaleEpochSessionError(`Epoch ${epoch} was aborted`);
      }
      const want = expected.map(c => `${c.number}:${c.archive.root}`);
      const have = feed.fed.map(c => `${c.number}:${c.archiveRoot}`);
      if (want.length !== have.length || want.some((w, i) => w !== have[i])) {
        throw new StaleEpochSessionError(
          `Epoch ${epoch} holds checkpoints [${have.join(', ')}], not the expected [${want.join(', ')}]`,
        );
      }
      try {
        const finishTimer = new Timer();
        const response = await this.api().finish({
          epochId: feed.id,
          outPath,
          preflight: null,
          close: null,
          aggregatePath: options.aggregatePath ?? null,
        });
        this.log.verbose(`Finished the builder's epoch ${epoch}`, {
          inputBytes: response.inputBytes,
          txs: response.txs,
          phases: response.phases,
          durationMs: finishTimer.ms(),
        });
        return {
          outPath,
          inputBytes: Number(response.inputBytes),
          sha256: Buffer.from(response.sha256),
          digest: Buffer.from(response.digest),
          txCount: response.txs,
        };
      } catch (err) {
        throw await this.fail(feed, err, true);
      }
    });
  }

  private api(): EpochBuilderApi {
    if (!this.service) {
      throw new Error('The epoch input feeder is not started');
    }
    return this.service.api;
  }

  private newFeed(epoch: EpochNumber): Feed {
    const queue = new SerialQueue();
    queue.start();
    const feed: Feed = {
      epoch,
      id: this.nextId++,
      queue,
      waiting: [],
      fed: [],
      inFlight: false,
      opened: false,
      aborted: false,
      apiReleased: false,
      startBlock: 0,
    };
    this.feeds.set(epoch, feed);
    return feed;
  }

  /** A checkpoint starts its epoch when the block before it is in an earlier epoch, or is the genesis block. */
  private startsEpoch({ checkpoint, previousBlockHeader }: EpochFeederCheckpoint): boolean {
    const previous = previousBlockHeader.globalVariables;
    return (
      previous.blockNumber === 0 ||
      getEpochAtSlot(previous.slotNumber, this.deps.l1Constants) <
        getEpochAtSlot(checkpoint.slot, this.deps.l1Constants)
    );
  }

  private follows(feed: Feed, item: Waiting): boolean {
    const last = feed.fed.at(-1);
    if (!last) {
      return item.first;
    }
    return (
      item.input.checkpoint.number === last.number + 1 &&
      item.input.checkpoint.header.lastArchiveRoot.toString() === last.archiveRoot
    );
  }

  /** Enqueues the next waiting checkpoint that follows the last one fed, if no other is being fed. */
  private pump(feed: Feed): void {
    if (feed.inFlight || feed.aborted) {
      return;
    }
    const next = feed.waiting.find(item => this.follows(feed, item));
    if (!next) {
      return;
    }
    feed.waiting.splice(feed.waiting.indexOf(next), 1);
    feed.inFlight = true;
    void feed.queue
      .put(async () => {
        try {
          if (!this.follows(feed, next)) {
            feed.waiting.push(next);
            return;
          }
          await this.feedCheckpoint(feed, next);
          next.done.resolve();
        } catch (err) {
          next.done.reject(err);
        } finally {
          feed.inFlight = false;
          this.pump(feed);
        }
      })
      .catch(err => {
        feed.inFlight = false;
        next.done.reject(err);
      });
  }

  private async feedCheckpoint(feed: Feed, { input, txs }: Waiting): Promise<void> {
    const { checkpoint } = input;
    if (feed.aborted) {
      throw new EpochAbortedError(`Epoch ${feed.epoch} was aborted`);
    }
    const messagesPerBlock = sliceMessagesPerBlock(checkpoint, input.previousBlockHeader, input.l1ToL2Messages);
    for (const block of checkpoint.blocks) {
      for (const effect of block.body.txEffects) {
        if (!txs.has(effect.txHash.toString())) {
          throw new Error(`Transaction ${effect.txHash} of block ${block.number} was not supplied`);
        }
      }
    }

    if (!feed.opened) {
      await this.open(feed, input);
    }
    try {
      for (const [i, block] of checkpoint.blocks.entries()) {
        if (feed.aborted) {
          throw new EpochAbortedError(`Epoch ${feed.epoch} was aborted`);
        }
        const addBlockTimer = new Timer();
        const added = await this.api().addBlock({
          epochId: feed.id,
          header: blockHeader(block.header),
          l1ToL2Messages: messagesPerBlock[i].map(field),
          txs: block.body.txEffects.map(effect =>
            txMessage(txs.get(effect.txHash.toString())!, this.config.leanVm?.library),
          ),
        });
        this.log.verbose(`Added block ${block.number} to the builder's epoch ${feed.epoch}`, {
          ...added,
          durationMs: addBlockTimer.ms(),
        });
      }
      const endCheckpointTimer = new Timer();
      const ended = await this.api().endCheckpoint({ epochId: feed.id, header: checkpointHeader(checkpoint.header) });
      this.log.verbose(`Ended checkpoint ${checkpoint.number} in the builder's epoch ${feed.epoch}`, {
        ...ended,
        durationMs: endCheckpointTimer.ms(),
      });
    } catch (err) {
      if (err instanceof EpochAbortedError) {
        throw err;
      }
      throw await this.fail(feed, err, false);
    }
    feed.fed.push({
      number: checkpoint.number,
      archiveRoot: checkpoint.archive.root.toString(),
      lastBlock: checkpoint.blocks.at(-1)!.number,
    });
  }

  /** Starts the epoch in the builder from the first checkpoint's start state. */
  private async open(feed: Feed, input: EpochFeederCheckpoint): Promise<void> {
    const { checkpoint, previousBlockHeader: previous } = input;
    const startBlock = previous.globalVariables.blockNumber;
    feed.startBlock = startBlock;
    try {
      await this.deps.worldState.syncImmediate(startBlock);
      await this.starts.put(async () => {
        while (this.held.size >= MAX_OPEN_EPOCHS) {
          const oldest = [...this.held].reduce((a, b) => (b.epoch < a.epoch ? b : a));
          this.log.warn(`Aborting epoch ${oldest.epoch} in the builder to start epoch ${feed.epoch}`);
          await this.release(oldest, false);
        }
        if (feed.aborted) {
          throw new EpochAbortedError(`Epoch ${feed.epoch} was aborted`);
        }
        const first = checkpoint.blocks[0].header.globalVariables;
        await this.api().startEpoch({
          epochId: feed.id,
          constants: {
            chainId: field(first.chainId),
            version: field(first.version),
            vkTreeRoot: field(getVKTreeRoot()),
            protocolContractsHash: field(await ProtocolContractsList.hash()),
            proverId: field((this.config.proverId ?? checkpoint.header.coinbase).toField()),
          },
          protocolContracts: ProtocolContractsList.derivedAddresses.map(a => field(a.toField())),
          previousBlock: blockHeader(previous),
          previousArchiveRoot: field(checkpoint.blocks[0].header.lastArchive.root),
          previousInboxRollingHash: field(input.previousInboxRollingHash),
          sources: {
            wsdbSocket: this.wsdbSocket!,
            cdbSocket: this.cdb!.ipcPath,
            cdbForkId: this.config.cdbForkId ?? 1 << 30,
            seedPath: null,
          },
          snapshots: null,
          workDir: this.scratch!,
          requestLogPath: null,
          recordSeedPath: null,
        });
        feed.opened = true;
        this.held.add(feed);
      });
    } catch (err) {
      const translated = translateError(err);
      this.markAborted(feed);
      throw translated;
    }
  }

  /**
   * Handles a failed request: aborts the epoch when the builder says retrying cannot work, else rolls it back to
   * its last good checkpoint (or aborts it when it has none). Returns the error to throw. Runs on the feed's queue.
   */
  private async fail(feed: Feed, err: unknown, finishing: boolean): Promise<Error> {
    const translated = translateError(err);
    if (translated !== err) {
      await this.release(feed, true);
    } else if (!finishing) {
      const last = feed.fed.at(-1);
      try {
        if (last) {
          await this.api().rollback({ epochId: feed.id, toBlock: last.lastBlock });
        } else {
          await this.release(feed, true);
        }
      } catch (rollbackErr) {
        this.log.warn(`Rolling epoch ${feed.epoch} back after a failed request failed; aborting it`, { rollbackErr });
        await this.release(feed, true);
      }
    }
    return translated;
  }

  private async pruneFeed(feed: Feed, lastKeptBlock: BlockNumber): Promise<void> {
    const pruned = feed.waiting.filter(item => item.input.checkpoint.blocks[0].number > lastKeptBlock);
    feed.waiting = feed.waiting.filter(item => !pruned.includes(item));
    for (const item of pruned) {
      item.done.reject(new EpochAbortedError(`Checkpoint ${item.input.checkpoint.number} was pruned`));
    }
    if (!feed.opened && !feed.inFlight) {
      return;
    }
    await feed.queue.put(async () => {
      if (feed.aborted) {
        return;
      }
      const keep = feed.fed.filter(c => c.lastBlock <= lastKeptBlock);
      if (lastKeptBlock < feed.startBlock || (keep.length === 0 && feed.fed.length > 0)) {
        await this.release(feed, true);
      } else if (keep.length < feed.fed.length) {
        try {
          await this.api().rollback({ epochId: feed.id, toBlock: keep.at(-1)!.lastBlock });
          feed.fed = keep;
        } catch (err) {
          this.log.warn(`Rolling epoch ${feed.epoch} back to block ${lastKeptBlock} failed; aborting it`, { err });
          await this.release(feed, true);
        }
      }
    });
  }

  /** Detaches the feed and rejects what waits on it, so that registering its checkpoints again starts a new run. */
  private markAborted(feed: Feed): void {
    feed.aborted = true;
    if (this.feeds.get(feed.epoch) === feed) {
      this.feeds.delete(feed.epoch);
    }
    for (const item of feed.waiting.splice(0)) {
      item.done.reject(new EpochAbortedError(`Epoch ${feed.epoch} was aborted`));
    }
  }

  private async releaseApi(feed: Feed): Promise<void> {
    if (!feed.opened || feed.apiReleased) {
      return;
    }
    feed.apiReleased = true;
    try {
      await this.api().abortEpoch({ epochId: feed.id });
    } catch (err) {
      this.log.warn(`Aborting epoch ${feed.epoch} in the builder failed`, { err });
    } finally {
      this.held.delete(feed);
    }
  }

  /** Aborts the epoch. `inQueue` is set when called from a task running on the feed's own queue. */
  private async release(feed: Feed, inQueue: boolean): Promise<void> {
    this.markAborted(feed);
    if (inQueue) {
      await this.releaseApi(feed);
    } else {
      await feed.queue.put(() => this.releaseApi(feed));
      void feed.queue.end();
    }
  }
}

/** Names the two failures a retry cannot fix; any other error is returned as it is. */
function translateError(err: unknown): Error {
  const message = err instanceof Error ? err.message : String(err);
  if (CONTRACT_ERROR.test(message)) {
    return new MissingContractError(message);
  }
  if (HISTORY_ERROR.test(message)) {
    return new StartBlockHistoryError(message);
  }
  return err instanceof Error ? err : new Error(message);
}
