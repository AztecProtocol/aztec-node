import { jest } from '@jest/globals';

import { type TxMetaData, stubTxMetaData } from '../tx_metadata.js';
import { type EvictionContext, EvictionEvent, type PoolOperations, type PreAddPoolAccess } from './interfaces.js';
import { LowPriorityEvictionRule } from './low_priority_eviction_rule.js';
import { LowPriorityPreAddRule } from './low_priority_pre_add_rule.js';

/** The pool's byte cap (integration plan N1): leanVM txs are 0.3-0.4 MB, so count alone does not bound memory. */
const KB = 1024;
const meta = (n: number, priorityFee: bigint, txSizeBytes: number) =>
  stubTxMetaData(`0x${n.toString(16).padStart(64, '0')}`, { priorityFee, txSizeBytes });

/** Pending txs, lowest priority first. */
function access(pending: TxMetaData[]): PreAddPoolAccess {
  return {
    getMetadata: h => pending.find(m => m.txHash === h),
    getTxHashByNullifier: () => undefined,
    getFeePayerBalance: () => Promise.resolve(10n ** 18n),
    getFeePayerPendingTxs: () => [],
    getPendingTxCount: () => pending.length,
    getPendingTxBytes: () => pending.reduce((a, m) => a + (m.txSizeBytes ?? 0), 0),
    iteratePendingByPriority: () => pending.map(m => m.txHash),
  };
}

describe('LowPriorityPreAddRule byte cap', () => {
  const rule = () => new LowPriorityPreAddRule({ maxPoolSize: 0, maxPoolBytes: 1000 * KB });

  it('accepts while the bytes fit', async () => {
    const r = await rule().check(meta(9, 50n, 300 * KB), access([meta(1, 10n, 350 * KB), meta(2, 20n, 350 * KB)]));
    expect(r).toEqual({ shouldIgnore: false, txHashesToEvict: [] });
  });

  it('evicts as many lower-priority txs as it takes to fit', async () => {
    const pending = [meta(1, 10n, 350 * KB), meta(2, 20n, 350 * KB), meta(3, 30n, 250 * KB)];
    const r = await rule().check(meta(9, 50n, 400 * KB), access(pending));
    expect(r.shouldIgnore).toBe(false);
    // 950 + 400 - 1000 = 350 KB to free: the lowest tx alone (350 KB) is enough.
    expect(r.txHashesToEvict).toEqual([pending[0].txHash]);
    const r2 = await rule().check(meta(9, 50n, 800 * KB), access(pending));
    expect(r2.txHashesToEvict).toEqual([pending[0].txHash, pending[1].txHash, pending[2].txHash]);
  });

  it('ignores the incoming tx when a higher-priority tx would have to go', async () => {
    const pending = [meta(1, 10n, 350 * KB), meta(2, 90n, 350 * KB), meta(3, 95n, 250 * KB)];
    const r = await rule().check(meta(9, 50n, 400 * KB), access(pending));
    expect(r.shouldIgnore).toBe(false);
    const r2 = await rule().check(meta(9, 50n, 700 * KB), access(pending));
    expect(r2.shouldIgnore).toBe(true);
    expect(r2.txHashesToEvict).toEqual([]);
  });

  it('still enforces the count cap alongside the byte cap', async () => {
    const both = new LowPriorityPreAddRule({ maxPoolSize: 2, maxPoolBytes: 10_000 * KB });
    const pending = [meta(1, 10n, 1 * KB), meta(2, 20n, 1 * KB)];
    const r = await both.check(meta(9, 50n, 1 * KB), access(pending));
    expect(r.txHashesToEvict).toEqual([pending[0].txHash]);
  });

  it('is off at 0 and follows updateConfig', async () => {
    const r = new LowPriorityPreAddRule({ maxPoolSize: 0 });
    const pending = [meta(1, 10n, 900 * KB)];
    expect((await r.check(meta(9, 50n, 900 * KB), access(pending))).txHashesToEvict).toEqual([]);
    r.updateConfig({ maxPendingTxBytes: 1000 * KB });
    expect((await r.check(meta(9, 50n, 900 * KB), access(pending))).txHashesToEvict).toEqual([pending[0].txHash]);
  });
});

describe('LowPriorityEvictionRule byte cap', () => {
  it('evicts lowest-priority txs until the pool is under the byte cap', async () => {
    const pending = [meta(1, 10n, 400 * KB), meta(2, 20n, 400 * KB), meta(3, 30n, 400 * KB)];
    const deleteTxs = jest.fn((_: string[]) => Promise.resolve());
    const pool: PoolOperations = {
      getPendingTxs: () => pending,
      getPendingFeePayers: () => [],
      getFeePayerPendingTxs: () => [],
      getPendingTxCount: () => pending.length,
      getPendingTxBytes: () => pending.reduce((a, m) => a + (m.txSizeBytes ?? 0), 0),
      getMetadata: h => pending.find(m => m.txHash === h),
      getLowestPriorityPending: (limit: number) => pending.slice(0, limit).map(m => m.txHash),
      deleteTxs,
    };
    const rule = new LowPriorityEvictionRule({ maxPoolSize: 0, maxPoolBytes: 1000 * KB });
    const context: EvictionContext = {
      event: EvictionEvent.TXS_ADDED,
      newTxHashes: [pending[2].txHash],
      feePayers: [],
    };
    const result = await rule.evict(context, pool);
    // 1200 KB pending, cap 1000 KB: evicting the lowest (400 KB) is enough.
    expect(result.txsEvicted).toEqual([pending[0].txHash]);
    expect(deleteTxs).toHaveBeenCalledWith([pending[0].txHash], 'LowPriorityEviction');
  });
});
