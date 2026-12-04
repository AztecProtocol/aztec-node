// 1 MB: a leanVM tx proof is 250-365 KB (heavy class up to ~0.4 MB) on top of the tx body and class logs (integration plan N1).
export const MAX_TX_SIZE_KB: number = 1024;

export const MAX_MESSAGE_SIZE_KB: number = 10 * 1024;

/** Maximum size for L2Block response (contains TxEffects, not full Txs with proofs) */
export const MAX_L2_BLOCK_SIZE_KB: number = 3 * 1024; // 3 MB
