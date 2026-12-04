import { createLogger } from '@aztec-labs/foundation/log';

import { type TxMetaData, comparePriority, getMinimumPriceBumpFee } from '../tx_metadata.js';
import {
  type EvictionConfig,
  type PreAddContext,
  type PreAddPoolAccess,
  type PreAddResult,
  type PreAddRule,
  TxPoolRejectionCode,
} from './interfaces.js';

/**
 * Pre-add rule that checks if the pool is at capacity and handles low-priority eviction.
 *
 * When the pool is at capacity:
 * - If incoming tx has higher priority than the lowest priority tx, evict the lowest and accept incoming
 * - If incoming tx has equal or lower priority than the lowest, ignore incoming (it would be evicted anyway)
 */
export class LowPriorityPreAddRule implements PreAddRule {
  public readonly name = 'LowPriorityPreAdd';

  private log = createLogger('p2p:tx_pool_v2:low_priority_pre_add_rule');
  private maxPoolSize: number;
  private maxPoolBytes: number;

  constructor(config: { maxPoolSize: number; maxPoolBytes?: number }) {
    this.maxPoolSize = config.maxPoolSize;
    this.maxPoolBytes = config.maxPoolBytes ?? 0;
  }

  check(incomingMeta: TxMetaData, poolAccess: PreAddPoolAccess, context?: PreAddContext): Promise<PreAddResult> {
    const currentCount = poolAccess.getPendingTxCount();
    const overCount = this.maxPoolSize > 0 && currentCount >= this.maxPoolSize;
    // Byte cap (0 = disabled): the pool's pending bytes plus the incoming tx must fit.
    const currentBytes = this.maxPoolBytes > 0 ? (poolAccess.getPendingTxBytes?.() ?? 0) : 0;
    const incomingBytes = incomingMeta.txSizeBytes ?? 0;
    let bytesToFree = this.maxPoolBytes > 0 ? currentBytes + incomingBytes - this.maxPoolBytes : 0;

    // Pool is not at capacity: accept the tx
    if (!overCount && bytesToFree <= 0) {
      return Promise.resolve({ shouldIgnore: false, txHashesToEvict: [] });
    }

    // Pool is at capacity: evict the lowest-priority pending txs, as long as each is lower priority than the incoming
    // one, until one slot (count cap) and enough bytes (byte cap) are free.
    const txHashesToEvict: string[] = [];
    let blocking: TxMetaData | undefined;
    for (const txHash of poolAccess.iteratePendingByPriority('asc')) {
      if (txHashesToEvict.length >= (overCount ? 1 : 0) && bytesToFree <= 0) {
        break;
      }
      const meta = poolAccess.getMetadata(txHash);
      if (!meta) {
        continue;
      }
      if (!this.isHigherPriority(incomingMeta, meta, context)) {
        blocking = meta;
        break;
      }
      txHashesToEvict.push(meta.txHash);
      bytesToFree -= meta.txSizeBytes ?? 0;
    }

    if (!blocking && txHashesToEvict.length === 0) {
      // No pending txs (shouldn't happen at capacity, but handle gracefully)
      return Promise.resolve({ shouldIgnore: false, txHashesToEvict: [] });
    }

    if (!blocking && bytesToFree <= 0) {
      this.log.debug(
        `Pool at capacity (${currentCount}/${this.maxPoolSize} txs, ${currentBytes}/${this.maxPoolBytes} bytes), ` +
          `evicting ${txHashesToEvict.join(', ')} for ${incomingMeta.txHash} (priority ${incomingMeta.priorityFee})`,
      );
      return Promise.resolve({ shouldIgnore: false, txHashesToEvict });
    }

    // A tx of equal or higher priority stands in the way (or the incoming tx alone exceeds the byte cap): ignore the
    // incoming tx (it would be evicted anyway).
    const lowest = blocking ?? poolAccess.getMetadata(txHashesToEvict[0])!;
    const minimumFee =
      context?.feeComparisonOnly && context.priceBumpPercentage !== undefined
        ? getMinimumPriceBumpFee(lowest.priorityFee, context.priceBumpPercentage)
        : lowest.priorityFee + 1n;

    this.log.debug(
      `Pool at capacity (${currentCount}/${this.maxPoolSize} txs, ${currentBytes}/${this.maxPoolBytes} bytes), ` +
        `ignoring ${incomingMeta.txHash} (priority ${incomingMeta.priorityFee}) - lower than existing minimum ` +
        `(priority ${lowest.priorityFee})`,
    );
    return Promise.resolve({
      shouldIgnore: true,
      txHashesToEvict: [],
      reason: {
        code: TxPoolRejectionCode.LOW_PRIORITY_FEE,
        message: `Tx does not meet minimum priority fee. Required: ${minimumFee}, got: ${incomingMeta.priorityFee}`,
        minimumPriorityFee: minimumFee,
        txPriorityFee: incomingMeta.priorityFee,
      },
    });
  }

  updateConfig(config: EvictionConfig): void {
    if (config.maxPendingTxCount !== undefined) {
      this.maxPoolSize = config.maxPendingTxCount;
    }
    if (config.maxPendingTxBytes !== undefined) {
      this.maxPoolBytes = config.maxPendingTxBytes;
    }
  }

  /**
   * Compare incoming tx against a pending one.
   * feeOnly mode (RPC): use strict fee comparison only — avoids churn from hash ordering.
   * When price bump is also set, require the bumped fee threshold.
   * Default (gossip): use full comparePriority (fee + tx hash tiebreaker) for determinism.
   */
  private isHigherPriority(incomingMeta: TxMetaData, meta: TxMetaData, context?: PreAddContext): boolean {
    return context?.feeComparisonOnly
      ? context.priceBumpPercentage !== undefined
        ? incomingMeta.priorityFee >= getMinimumPriceBumpFee(meta.priorityFee, context.priceBumpPercentage)
        : incomingMeta.priorityFee > meta.priorityFee
      : comparePriority(incomingMeta, meta) > 0;
  }
}
