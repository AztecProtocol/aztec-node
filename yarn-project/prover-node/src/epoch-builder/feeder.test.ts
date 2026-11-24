/* eslint-disable require-await -- the fakes implement async interfaces */
import {
  BlockNumber,
  CheckpointNumber,
  EpochNumber,
  SlotNumber,
  TreeLeafIndex,
} from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { sleep } from '@aztec-labs/foundation/sleep';
import { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { ContractDataSource } from '@aztec-labs/stdlib/contract';
import { mockTx } from '@aztec-labs/stdlib/testing';
import { AppendOnlyTreeSnapshot } from '@aztec-labs/stdlib/trees';
import { BlockHeader } from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { mock } from 'jest-mock-extended';

import {
  EpochAbortedError,
  type EpochBuilderApi,
  type EpochBuilderCdbServer,
  type EpochFeederCheckpoint,
  EpochInputFeeder,
  MissingContractError,
  StaleEpochSessionError,
  StartBlockHistoryError,
} from './feeder.js';
import type * as wire from './generated/api_types.js';

const EPOCH_DURATION = 4;

type BuilderEpoch = {
  firstBlock: number;
  blocks: number[];
  checkpoints: number[][];
  poisoned?: string;
  txs: number;
};

/** A builder that enforces the schema's request rules and records what it holds. */
class FakeBuilder implements EpochBuilderApi {
  readonly epochs = new Map<number, BuilderEpoch>();
  readonly finished: { epochId: number; checkpoints: number[][]; txs: number }[] = [];
  readonly events: string[] = [];
  readonly prefetched: number[] = [];
  /** Makes the next request of this name fail with the message. */
  failNext?: { request: 'addBlock' | 'endCheckpoint' | 'startEpoch' | 'addTx'; message: string };
  startGate?: Promise<void>;

  private open(epochId: number): BuilderEpoch {
    const epoch = this.epochs.get(epochId);
    if (!epoch) {
      throw new Error(`epoch ${epochId} is not open`);
    }
    return epoch;
  }

  private live(epochId: number): BuilderEpoch {
    const epoch = this.open(epochId);
    if (epoch.poisoned) {
      throw new Error(epoch.poisoned);
    }
    return epoch;
  }

  private maybeFail(request: 'addBlock' | 'endCheckpoint' | 'startEpoch' | 'addTx') {
    if (this.failNext?.request === request) {
      const { message } = this.failNext;
      this.failNext = undefined;
      throw new Error(message);
    }
  }

  async startEpoch(request: Parameters<EpochBuilderApi['startEpoch']>[0]) {
    await this.startGate;
    const id = Number(request.epochId);
    this.events.push(`start ${id}`);
    this.maybeFail('startEpoch');
    if (this.epochs.has(id) || this.epochs.size >= 2) {
      throw new Error(`cannot start epoch ${id}: ${this.epochs.size} epochs are open`);
    }
    const firstBlock = request.previousBlock.globalVariables.blockNumber + 1;
    this.epochs.set(id, { firstBlock, blocks: [], checkpoints: [], txs: 0 });
    return { epochId: id, firstBlock, openEpochs: this.epochs.size };
  }

  async addTx(request: Parameters<EpochBuilderApi['addTx']>[0]) {
    const epoch = this.live(Number(request.epochId));
    this.maybeFail('addTx');
    this.prefetched.push(epoch.firstBlock);
    return { cachedProofs: 1, micros: 0 };
  }

  async addBlock(request: Parameters<EpochBuilderApi['addBlock']>[0]) {
    const epoch = this.live(Number(request.epochId));
    const number = request.header.globalVariables.blockNumber;
    const expected = (epoch.blocks.at(-1) ?? epoch.firstBlock - 1) + 1;
    if (number !== expected) {
      epoch.poisoned = `block ${number} does not follow ${expected - 1}`;
      throw new Error(epoch.poisoned);
    }
    try {
      this.maybeFail('addBlock');
    } catch (err) {
      epoch.poisoned = (err as Error).message;
      throw err;
    }
    epoch.blocks.push(number);
    epoch.txs += request.txs.length;
    this.events.push(`block ${number}`);
    return { number } as wire.EpochBuilderAddBlockResponse;
  }

  async endCheckpoint(request: Parameters<EpochBuilderApi['endCheckpoint']>[0]) {
    const epoch = this.live(Number(request.epochId));
    try {
      this.maybeFail('endCheckpoint');
    } catch (err) {
      epoch.poisoned = (err as Error).message;
      throw err;
    }
    const ended = epoch.checkpoints.flat().length;
    const blocks = epoch.blocks.slice(ended);
    if (blocks.length === 0) {
      epoch.poisoned = 'the checkpoint has no blocks';
      throw new Error(epoch.poisoned);
    }
    epoch.checkpoints.push(blocks);
    this.events.push(`end ${blocks.at(-1)}`);
    return { index: epoch.checkpoints.length - 1 } as wire.EpochBuilderEndCheckpointResponse;
  }

  async rollback(request: Parameters<EpochBuilderApi['rollback']>[0]) {
    const epoch = this.open(Number(request.epochId));
    const to = request.toBlock;
    if (to < epoch.firstBlock) {
      throw new Error('the epoch must restart: abort it and start a new one');
    }
    epoch.blocks = epoch.blocks.filter(b => b <= to);
    epoch.checkpoints = epoch.checkpoints.filter(c => c.at(-1)! <= to);
    epoch.poisoned = undefined;
    this.events.push(`rollback ${to}`);
    return {} as wire.EpochBuilderRollbackResponse;
  }

  async finish(request: Parameters<EpochBuilderApi['finish']>[0]) {
    const id = Number(request.epochId);
    const epoch = this.live(id);
    this.finished.push({ epochId: id, checkpoints: epoch.checkpoints, txs: epoch.txs });
    return {
      inputBytes: 10,
      sha256: new Uint8Array(32).fill(1),
      digest: new Uint8Array(32).fill(2),
      txs: epoch.txs,
      slopes: 0,
      phases: [],
    };
  }

  async abortEpoch(request: Parameters<EpochBuilderApi['abortEpoch']>[0]) {
    this.epochs.delete(Number(request.epochId));
    this.events.push(`abort ${request.epochId}`);
    return { openEpochs: this.epochs.size };
  }
}

/** A chain of checkpoints with consistent archive roots and block numbers. */
class Chain {
  private archive = AppendOnlyTreeSnapshot.random();
  private lastHeader = BlockHeader.empty();
  private nextBlock = 1;
  private nextCheckpoint = 1;
  private inbox = Fr.ZERO;

  constructor(private readonly worldStartBlock = 0) {
    this.lastHeader.globalVariables.blockNumber = BlockNumber(worldStartBlock);
    this.nextBlock = worldStartBlock + 1;
  }

  /** The chain's next checkpoint, with `blocks` blocks, in `slot`. */
  async next(slot: number, blocks = 1, messages: Fr[] = []): Promise<EpochFeederCheckpoint> {
    const checkpoint = await Checkpoint.random(CheckpointNumber(this.nextCheckpoint), {
      numBlocks: blocks,
      startBlockNumber: this.nextBlock,
      previousArchive: this.archive,
      archive: AppendOnlyTreeSnapshot.random(),
      slotNumber: SlotNumber(slot),
      txsPerBlock: 0,
    });
    const previousBlockHeader = this.lastHeader;
    const previousLeaves = Number(previousBlockHeader.state.l1ToL2MessageTree.nextAvailableLeafIndex);
    for (const block of checkpoint.blocks) {
      block.header.state.l1ToL2MessageTree.nextAvailableLeafIndex = TreeLeafIndex(previousLeaves + messages.length);
    }
    const input: EpochFeederCheckpoint = {
      checkpoint,
      epochNumber: EpochNumber(Math.floor(slot / EPOCH_DURATION)),
      previousBlockHeader,
      l1ToL2Messages: messages,
      previousInboxRollingHash: this.inbox,
    };
    this.archive = checkpoint.archive;
    this.lastHeader = checkpoint.blocks.at(-1)!.header;
    this.nextBlock += blocks;
    this.nextCheckpoint++;
    this.inbox = checkpoint.header.inboxRollingHash;
    return input;
  }

  /** A checkpoint on a fork of this chain after `input`, replacing what followed it. */
  rewindTo(input: EpochFeederCheckpoint) {
    const { checkpoint } = input;
    this.archive = checkpoint.archive;
    this.lastHeader = checkpoint.blocks.at(-1)!.header;
    this.nextBlock = checkpoint.blocks.at(-1)!.number + 1;
    this.nextCheckpoint = checkpoint.number + 1;
  }
}

describe('EpochInputFeeder', () => {
  let builder: FakeBuilder;
  let feeder: EpochInputFeeder;
  let syncImmediate: jest.Mock<(block?: BlockNumber) => Promise<BlockNumber>>;

  beforeEach(async () => {
    builder = new FakeBuilder();
    syncImmediate = jest.fn(async (block?: BlockNumber) => block ?? BlockNumber(0));
    const worldState = {
      getCommitted: () => ({ getIpcPath: () => '/tmp/wsdb.sock' }),
      syncImmediate,
    };
    const cdb: EpochBuilderCdbServer = { ipcPath: '/tmp/cdb.sock', registerFork: () => {}, close: async () => {} };
    feeder = new EpochInputFeeder(
      { binary: 'unused' },
      {
        worldState: worldState as never,
        contractDataSource: mock<ContractDataSource>(),
        l1Constants: { epochDuration: EPOCH_DURATION },
        factories: {
          startService: async () => ({ api: builder, stop: async () => {} }),
          createCdbServer: () => cdb,
        },
      },
    );
    await feeder.start();
  });

  afterEach(async () => {
    await feeder.stop();
  });

  const expected = (...inputs: EpochFeederCheckpoint[]) => inputs.map(i => i.checkpoint);
  const blocksOf = (...inputs: EpochFeederCheckpoint[]) => inputs.map(i => i.checkpoint.blocks.map(b => b.number));

  it('feeds an epoch and finishes with exactly its checkpoints', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 2);
    const b = await chain.next(5, 1);
    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);

    const input = await feeder.finish(EpochNumber(1), expected(a, b), '/tmp/out.bin');

    expect(builder.finished).toEqual([{ epochId: 1, checkpoints: blocksOf(a, b), txs: 0 }]);
    expect(input).toEqual({
      outPath: '/tmp/out.bin',
      inputBytes: 10,
      sha256: Buffer.alloc(32, 1),
      digest: Buffer.alloc(32, 2),
      txCount: 0,
    });
  });

  it('waits for the start block to sync before starting the epoch', async () => {
    const chain = new Chain(7);
    const a = await chain.next(8, 1);
    const synced = promiseWithResolvers<BlockNumber>();
    syncImmediate.mockReturnValueOnce(synced.promise);

    const added = feeder.addCheckpoint(a, []);
    await retryFastUntil(() => syncImmediate.mock.calls.length > 0, 'sync requested');
    expect(syncImmediate.mock.calls[0][0]).toBe(7);
    expect(builder.events).toEqual([]);

    synced.resolve(BlockNumber(7));
    await added;
    expect(builder.events[0]).toBe('start 1');
  });

  it('feeds checkpoints in chain order whatever order they arrive in', async () => {
    const chain = new Chain();
    const [a, b, c] = [await chain.next(4, 1), await chain.next(5, 2), await chain.next(6, 1)];
    let resolved = '';
    const later = Promise.all([feeder.addCheckpoint(c, []), feeder.addCheckpoint(b, [])]).then(
      () => (resolved += 'bc'),
    );
    await sleep(20);
    expect(resolved).toBe('');
    expect(builder.events).toEqual([]);

    await feeder.addCheckpoint(a, []);
    await later;
    await feeder.finish(EpochNumber(1), expected(a, b, c), '/tmp/out.bin');
    expect(builder.finished[0].checkpoints).toEqual(blocksOf(a, b, c));
  });

  it('slices the checkpoint messages per block and rejects a count that does not match', async () => {
    const chain = new Chain();
    const messages = [Fr.random(), Fr.random()];
    const a = await chain.next(4, 1, messages);
    a.l1ToL2Messages = messages.slice(0, 1);
    await expect(feeder.addCheckpoint(a, [])).rejects.toThrow('consumed 2 L1 to L2 messages');
    a.l1ToL2Messages = messages;
    await feeder.addCheckpoint(a, []);
    expect(builder.finished).toEqual([]);
    expect([...builder.epochs.values()][0].blocks).toEqual([1]);
  });

  it('rolls back to the last checkpoint kept when the chain is pruned inside the epoch', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 2);
    const b = await chain.next(5, 2);
    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);

    await feeder.prune(BlockNumber(2));
    chain.rewindTo(a);
    const b2 = await chain.next(5, 1);
    await feeder.addCheckpoint(b2, []);

    await expect(feeder.finish(EpochNumber(1), expected(a, b), '/tmp/out.bin')).rejects.toThrow(StaleEpochSessionError);
    await feeder.finish(EpochNumber(1), expected(a, b2), '/tmp/out.bin');
    expect(builder.finished[0].checkpoints).toEqual(blocksOf(a, b2));
  });

  it('aborts the epoch when the prune reaches its start block, and restarts it when registered again', async () => {
    const chain = new Chain(5);
    const a = await chain.next(8, 2);
    const b = await chain.next(9, 1);
    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);

    await feeder.prune(BlockNumber(4));
    expect(builder.epochs.size).toBe(0);
    await expect(feeder.finish(EpochNumber(2), expected(a, b), '/tmp/out.bin')).rejects.toThrow(StaleEpochSessionError);

    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);
    await feeder.finish(EpochNumber(2), expected(a, b), '/tmp/out.bin');
    expect(builder.finished).toEqual([{ epochId: 2, checkpoints: blocksOf(a, b), txs: 0 }]);
  });

  it('aborts the epoch when a prune leaves none of its checkpoints', async () => {
    const chain = new Chain(5);
    const a = await chain.next(8, 2);
    await feeder.addCheckpoint(a, []);
    await feeder.prune(BlockNumber(5));
    expect(builder.epochs.size).toBe(0);
  });

  it('rejects checkpoints waiting on a pruned predecessor', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(5, 1);
    const c = await chain.next(6, 1);
    await feeder.addCheckpoint(a, []);
    const waiting = feeder.addCheckpoint(c, []);
    const rejected = expect(waiting).rejects.toThrow(EpochAbortedError);
    await feeder.prune(BlockNumber(1));
    await rejected;
    await feeder.addCheckpoint(b, []);
    await feeder.finish(EpochNumber(1), expected(a, b), '/tmp/out.bin');
  });

  it('aborts expired epochs', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    await feeder.addCheckpoint(a, []);
    await feeder.expire(EpochNumber(1));
    expect(builder.epochs.size).toBe(0);
    await expect(feeder.finish(EpochNumber(1), expected(a), '/tmp/out.bin')).rejects.toThrow(StaleEpochSessionError);
  });

  it('refuses to finish with checkpoints other than the expected ones', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(5, 1);
    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);
    const error = await feeder.finish(EpochNumber(1), expected(a), '/tmp/out.bin').catch(e => e);
    expect(error).toBeInstanceOf(StaleEpochSessionError);
    expect(error.retryable).toBe(true);
    expect(builder.finished).toEqual([]);
  });

  it('holds two epochs at once and aborts the oldest to start a third', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(8, 1);
    const c = await chain.next(12, 1);
    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);
    expect(builder.epochs.size).toBe(2);

    await feeder.finish(EpochNumber(1), expected(a), '/tmp/a.bin');
    await feeder.finish(EpochNumber(2), expected(b), '/tmp/b.bin');
    expect(builder.finished.map(f => f.checkpoints)).toEqual([blocksOf(a), blocksOf(b)]);

    await feeder.addCheckpoint(c, []);
    expect(builder.epochs.size).toBe(2);
    await expect(feeder.finish(EpochNumber(1), expected(a), '/tmp/a.bin')).rejects.toThrow(StaleEpochSessionError);
    await feeder.finish(EpochNumber(3), expected(c), '/tmp/c.bin');
  });

  it('feeds an epoch while the previous one finishes', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(8, 1);
    await feeder.addCheckpoint(a, []);
    const [input] = await Promise.all([
      feeder.finish(EpochNumber(1), expected(a), '/tmp/a.bin'),
      feeder.addCheckpoint(b, []),
    ]);
    expect(input.txCount).toBe(0);
    await feeder.finish(EpochNumber(2), expected(b), '/tmp/b.bin');
    expect(builder.finished.map(f => f.epochId)).toEqual([1, 2]);
  });

  it('leaves the epoch at its last good checkpoint when a block fails, so the checkpoint can be fed again', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(5, 2);
    await feeder.addCheckpoint(a, []);

    builder.failNext = { request: 'endCheckpoint', message: 'checkpoint header does not match' };
    await expect(feeder.addCheckpoint(b, [])).rejects.toThrow('checkpoint header does not match');
    await feeder.addCheckpoint(b, []);

    await feeder.finish(EpochNumber(1), expected(a, b), '/tmp/out.bin');
    expect(builder.finished[0].checkpoints).toEqual(blocksOf(a, b));
  });

  it('aborts an epoch whose first checkpoint fails, so that it can start over', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 2);
    builder.failNext = { request: 'addBlock', message: 'block header does not match' };
    await expect(feeder.addCheckpoint(a, [])).rejects.toThrow('block header does not match');
    expect(builder.epochs.size).toBe(0);

    await feeder.addCheckpoint(a, []);
    await feeder.finish(EpochNumber(1), expected(a), '/tmp/out.bin');
    expect(builder.finished[0].checkpoints).toEqual(blocksOf(a));
  });

  it('aborts the epoch on a contract the builder does not have, and starts it over on the next registration', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const b = await chain.next(5, 1);
    await feeder.addCheckpoint(a, []);
    builder.failNext = {
      request: 'addBlock',
      message: 'block 2 failed: the contract database was asked for these contract instances and does not have them',
    };
    await expect(feeder.addCheckpoint(b, [])).rejects.toThrow(MissingContractError);
    expect(builder.epochs.size).toBe(0);

    await feeder.addCheckpoint(a, []);
    await feeder.addCheckpoint(b, []);
    await feeder.finish(EpochNumber(1), expected(a, b), '/tmp/out.bin');
    expect(builder.finished[0].checkpoints).toEqual(blocksOf(a, b));
  });

  it('reports a start block whose history is gone', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    builder.failNext = {
      request: 'startEpoch',
      message: `cannot read the world state at the epoch's start block 0 from wsdb at x: history was pruned`,
    };
    await expect(feeder.addCheckpoint(a, [])).rejects.toThrow(StartBlockHistoryError);
    expect(builder.epochs.size).toBe(0);
  });

  it('feeds the transactions of a block and prefetches them', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    const tx = await mockTx(1);
    const block = a.checkpoint.blocks[0];
    block.body.txEffects = [{ txHash: tx.getTxHash() } as (typeof block.body.txEffects)[number]];

    await expect(feeder.addCheckpoint(a, [])).rejects.toThrow('was not supplied');
    expect(builder.epochs.size).toBe(0);

    await feeder.addCheckpoint(a, [tx]);
    await feeder.addTxs(EpochNumber(1), [tx]);
    expect(builder.prefetched).toHaveLength(1);
    await feeder.finish(EpochNumber(1), expected(a), '/tmp/out.bin');
    expect(builder.finished[0].txs).toBe(1);
  });

  it('keeps feeding when a prefetch fails', async () => {
    const chain = new Chain();
    const a = await chain.next(4, 1);
    await feeder.addCheckpoint(a, []);
    builder.failNext = { request: 'addTx', message: 'bad proof' };
    await feeder.addTxs(EpochNumber(1), [await mockTx(1)]);
    await feeder.finish(EpochNumber(1), expected(a), '/tmp/out.bin');
    expect(builder.finished).toHaveLength(1);
  });
});
