import { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { type PromiseWithResolvers, promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import {
  LeanVmClientProof,
  type LeanVmMergeInputs,
  LeanVmMergeResult,
  LeanVmTxStatement,
} from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { createHash } from 'crypto';

import {
  type AggCheckpoint,
  LeanVmAggregator,
  type LeanVmMergeProver,
  MergeFailedError,
  MissingClientProofError,
  StaleAggregateError,
} from './aggregator.js';
import { plan } from './tree.js';

/** A stand-in for the chain `L` over a list of tx names: zero for none. */
const chain = (txs: string[]) =>
  txs.length === 0 ? Buffer32.ZERO : new Buffer32(createHash('sha256').update(txs.join(',')).digest());

/** A fake node file: 8 zero bytes (no claims), then the JSON of the txs it covers and the chain it starts from. */
const fakeNode = (prefix: string[], txs: string[]) =>
  Buffer.concat([Buffer.alloc(8), Buffer.from(JSON.stringify({ prefix, txs }))]);
const readNode = (node: Buffer): { prefix: string[]; txs: string[] } => JSON.parse(node.subarray(8).toString());

const name = (s: LeanVmTxStatement) => s.digest.toBuffer().toString('utf-8').replace(/\0+$/, '');

/**
 * Merges the way the guest does, on names: a leaf chains its clients after its prefix; a merge needs its children to
 * chain and covers both. Jobs can be held (`hold`) and failed (`failures`).
 */
class FakeMergeProver implements LeanVmMergeProver {
  readonly calls: string[] = [];
  readonly held: { inputs: LeanVmMergeInputs; release: PromiseWithResolvers<void>; signal?: AbortSignal }[] = [];
  hold = false;
  /** Failures left by covered tx list (`a,b`). */
  failures = new Map<string, number>();

  async proveLeanVmMerge(inputs: LeanVmMergeInputs, signal?: AbortSignal): Promise<LeanVmMergeResult> {
    let prefix: string[];
    let txs: string[];
    if (inputs.isLeaf) {
      prefix = inputs.prefix.map(name);
      txs = inputs.clients.map(c => name(c.statement));
    } else {
      const [l, r] = inputs.merges.map(readNode);
      if (chain([...l.prefix, ...l.txs]).toString() !== chain(r.prefix).toString()) {
        throw new Error('children do not chain');
      }
      prefix = l.prefix;
      txs = [...l.txs, ...r.txs];
    }
    const label = txs.join('');
    this.calls.push(label);
    if (this.hold) {
      const release = promiseWithResolvers<void>();
      this.held.push({ inputs, release, signal });
      await release.promise;
    }
    signal?.throwIfAborted();
    const left = this.failures.get(label) ?? 0;
    if (left > 0) {
      this.failures.set(label, left - 1);
      throw new Error(`merge of ${label} failed`);
    }
    return new LeanVmMergeResult(fakeNode(prefix, txs), chain(prefix), chain([...prefix, ...txs]), 1);
  }

  releaseAll() {
    for (const h of this.held.splice(0)) {
      h.release.resolve();
    }
  }
}

const tx = (hash: string, withProof = true) => ({
  getTxHash: () => hash,
  leanVmClientProof: withProof
    ? new LeanVmClientProof(
        new LeanVmTxStatement(hash.length % 2, new Buffer32(Buffer.from(hash.padEnd(32, '\0')))),
        Buffer.from('p'),
      )
    : undefined,
});

const cp = (number: number, lastBlock = number): AggCheckpoint => ({
  number,
  archiveRoot: `a${number}`,
  lastArchiveRoot: `a${number - 1}`,
  lastBlock,
});

const E1 = EpochNumber(1);
const E2 = EpochNumber(2);

describe('LeanVmAggregator', () => {
  let prover: FakeMergeProver;
  let agg: LeanVmAggregator;

  const txsOf = (names: string) => names.split('').map(c => tx(c));
  /** The txs the aggregate covers, in order, read back from the root's node. */
  const covered = (proof: Buffer) => JSON.parse(proof.toString()).txs.join('');
  const expected = (...numbers: number[]) => numbers.map(n => ({ number: n, archiveRoot: `a${n}` }));
  const settle = () => retryFastUntil(() => agg.getStatus(E1).running.length === 0, 'the merges settle');

  beforeEach(() => {
    prover = new FakeMergeProver();
    agg = new LeanVmAggregator(() => prover, { maxAttempts: 2 });
  });

  afterEach(() => agg.stop());

  it('merges in the canonical tree as checkpoints arrive and gives the root over the txs in order', async () => {
    agg.addCheckpoint(E1, cp(1), txsOf('ab'));
    await retryFastUntil(() => agg.getStatus(E1).done.length === 1, 'the first pair merges');
    agg.addCheckpoint(E1, cp(2), txsOf('c'));
    agg.addCheckpoint(E1, cp(3), txsOf('de'));

    const proof = await agg.getAggregate(E1, expected(1, 2, 3));

    expect(covered(proof)).toBe('abcde');
    // Every node of the tree for 5 txs, each once.
    expect(prover.calls.length).toBe(plan(5).length);
    expect(new Set(prover.calls)).toEqual(new Set(['ab', 'cd', 'abcd', 'e', 'abcde']));
  });

  it('gives the same root whether txs come one checkpoint at a time or all at once', async () => {
    for (const [i, names] of ['a', 'bc', 'd', 'efg', 'h', 'ij'].entries()) {
      agg.addCheckpoint(E1, cp(i + 1), txsOf(names));
    }
    const incremental = await agg.getAggregate(E1, expected(1, 2, 3, 4, 5, 6));

    const batchProver = new FakeMergeProver();
    const batch = new LeanVmAggregator(() => batchProver);
    batch.addCheckpoint(E1, cp(1), txsOf('abcdefghij'));
    const all = await batch.getAggregate(E1, expected(1));

    expect(incremental.equals(all)).toBe(true);
    expect(new Set(prover.calls)).toEqual(new Set(batchProver.calls));
  });

  it('orders checkpoints that arrive out of order', async () => {
    agg.addCheckpoint(E1, cp(1), txsOf('ab'));
    agg.addCheckpoint(E1, cp(3), txsOf('ef'));
    agg.addCheckpoint(E1, cp(2), txsOf('cd'));

    expect(covered(await agg.getAggregate(E1, expected(1, 2, 3)))).toBe('abcdef');
  });

  it('refuses another checkpoint under a number it holds', () => {
    agg.addCheckpoint(E1, cp(1), txsOf('ab'));
    expect(() => agg.addCheckpoint(E1, { ...cp(1), archiveRoot: 'other' }, txsOf('xy'))).toThrow(
      /different checkpoint/,
    );
  });

  it("gives the aggregate of a session over the epoch's first checkpoints, sharing the full nodes", async () => {
    agg.addCheckpoint(E1, cp(1), txsOf('abc'));
    agg.addCheckpoint(E1, cp(2), txsOf('de'));

    expect(covered(await agg.getAggregate(E1, expected(1)))).toBe('abc');
    expect(covered(await agg.getAggregate(E1, expected(1, 2)))).toBe('abcde');
    expect(prover.calls.filter(c => c === 'ab')).toHaveLength(1);
  });

  it('refuses a session whose checkpoints it does not hold', async () => {
    agg.addCheckpoint(E1, cp(1), txsOf('ab'));
    await expect(agg.getAggregate(E1, [{ number: 1, archiveRoot: 'other' }])).rejects.toThrow(StaleAggregateError);
    await expect(agg.getAggregate(E1, expected(1, 2))).rejects.toThrow(StaleAggregateError);
    await expect(agg.getAggregate(E2, expected(1))).rejects.toThrow(StaleAggregateError);
  });

  it('gives an empty aggregate for an epoch without transactions', async () => {
    agg.addCheckpoint(E1, cp(1), []);
    expect((await agg.getAggregate(E1, expected(1))).length).toBe(0);
  });

  it('keeps the nodes below a prune and remerges the rest over the new txs', async () => {
    agg.addCheckpoint(E1, cp(1, 1), txsOf('ab'));
    agg.addCheckpoint(E1, cp(2, 2), txsOf('cd'));
    await retryFastUntil(() => agg.getStatus(E1).done.includes('L2-0@4'), 'abcd merges');

    agg.prune(1);
    expect(agg.getStatus(E1).done).toEqual(['L1-0@2']);
    agg.addCheckpoint(E1, { ...cp(2, 2), archiveRoot: 'b2' }, txsOf('xy'));

    const proof = await agg.getAggregate(E1, [...expected(1), { number: 2, archiveRoot: 'b2' }]);
    expect(covered(proof)).toBe('abxy');
    expect(prover.calls.filter(c => c === 'ab')).toHaveLength(1);
  });

  it('drops the result of a merge pruned while it ran', async () => {
    prover.hold = true;
    agg.addCheckpoint(E1, cp(1, 1), txsOf('ab'));
    agg.addCheckpoint(E1, cp(2, 2), txsOf('cd'));
    await retryFastUntil(() => prover.held.length === 2, 'both leaves run');

    agg.prune(1);
    expect(
      prover.held.find(h => h.inputs.clients.length === 2 && name(h.inputs.clients[0].statement) === 'c')?.signal
        ?.aborted,
    ).toBe(true);
    prover.hold = false;
    prover.releaseAll();
    await settle();

    agg.addCheckpoint(E1, { ...cp(2, 2), archiveRoot: 'b2' }, txsOf('z'));
    expect(covered(await agg.getAggregate(E1, [...expected(1), { number: 2, archiveRoot: 'b2' }]))).toBe('abz');
    expect(agg.getStatus(E1).done).not.toContain('L1-1@4');
  });

  it('keeps epochs apart and aborts an expired one', async () => {
    prover.hold = true;
    agg.addCheckpoint(E1, cp(1), txsOf('ab'));
    agg.addCheckpoint(E2, cp(2), txsOf('cd'));
    await retryFastUntil(() => prover.held.length === 2, 'both epochs merge');
    const waiting = agg.getAggregate(E1, expected(1));
    const rejected = expect(waiting).rejects.toThrow(StaleAggregateError);

    agg.expire(E1);
    await rejected;
    expect(prover.held[0].signal?.aborted).toBe(true);
    prover.hold = false;
    prover.releaseAll();

    expect(covered(await agg.getAggregate(E2, expected(2)))).toBe('cd');
    expect(agg.getStatus(E1).txs).toBe(0);
  });

  it('retries a failed merge', async () => {
    prover.failures.set('cd', 1);
    agg.addCheckpoint(E1, cp(1), txsOf('abcd'));

    expect(covered(await agg.getAggregate(E1, expected(1)))).toBe('abcd');
    expect(prover.calls.filter(c => c === 'cd')).toHaveLength(2);
  });

  it('fails the session once a merge has failed on every attempt, and tries again for the next one', async () => {
    prover.failures.set('abc', 2);
    agg.addCheckpoint(E1, cp(1), txsOf('abc'));

    await expect(agg.getAggregate(E1, expected(1))).rejects.toThrow(MergeFailedError);
    expect(covered(await agg.getAggregate(E1, expected(1)))).toBe('abc');
  });

  it('merges up to a tx without a client proof and refuses the aggregate over it', async () => {
    agg.addCheckpoint(E1, cp(1), [...txsOf('abcd'), tx('e', false), ...txsOf('fg')]);
    await retryFastUntil(() => agg.getStatus(E1).done.includes('L2-0@4'), 'the prefix merges');

    await expect(agg.getAggregate(E1, expected(1))).rejects.toThrow(MissingClientProofError);
    expect(prover.calls.some(c => c.includes('f'))).toBe(false);
  });
});
