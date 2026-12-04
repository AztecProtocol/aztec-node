import { blake3DeriveKey, blake3Keyed } from '@aztec-labs/foundation/crypto/blake3';
import { Buffer } from 'buffer';

import { LEANVM_STATEMENT_CELL, LEANVM_STATEMENT_HEAD_CELLS } from './leanvm_statement.js';

/** BLAKE3 derive_key keys of the v1a digest (leanVM-bake `aztec_tx/gen.py` K_TX, K_EFF). */
export const LEANVM_STATEMENT_K_TX = blake3DeriveKey('aztec-pq 2026-12 tx statement v1');
export const LEANVM_STATEMENT_K_EFF = blake3DeriveKey('aztec-pq 2026-12 tx effects v1');

const M128 = (1n << 128n) - 1n;

function fromLe(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(b[i]);
  }
  return v;
}

/**
 * The digests of a v1a statement as the tx program computes them: E = keyed(K_EFF, effects), D = keyed(K_TX, head ||
 * cells(E)), each read as a little-endian 256-bit integer. D is the program's public input.
 */
export function leanVmStatementDigest(statement: Buffer): { E: bigint; D: bigint } {
  const headBytes = LEANVM_STATEMENT_HEAD_CELLS * LEANVM_STATEMENT_CELL;
  if (statement.length <= headBytes || statement.length % LEANVM_STATEMENT_CELL !== 0) {
    throw new Error(`not a v1a statement: ${statement.length} bytes`);
  }
  const E = fromLe(blake3Keyed(LEANVM_STATEMENT_K_EFF, statement.subarray(headBytes)));
  const eCells = Buffer.alloc(32);
  eCells.writeBigUInt64LE(E & 0xffffffffffffffffn, 0);
  eCells.writeBigUInt64LE((E >> 64n) & 0xffffffffffffffffn, 8);
  eCells.writeBigUInt64LE((E >> 128n) & 0xffffffffffffffffn, 16);
  eCells.writeBigUInt64LE(E >> 192n, 24);
  const D = fromLe(blake3Keyed(LEANVM_STATEMENT_K_TX, Buffer.concat([statement.subarray(0, headBytes), eCells])));
  return { E, D };
}

/** The tx program's public input [lo, hi] (two F128 cells) for digest D. */
export function leanVmPublicInput(D: bigint): [bigint, bigint] {
  return [D & M128, D >> 128n];
}
