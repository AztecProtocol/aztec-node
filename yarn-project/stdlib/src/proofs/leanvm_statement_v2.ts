import { NULL_MSG_SENDER_CONTRACT_ADDRESS } from '@aztec-labs/constants';
import { times } from '@aztec-labs/foundation/collection';
import { Buffer } from 'buffer';

import type { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import type { PublicCallRequest } from '../kernel/public_call_request.js';
import type { PrivateLog } from '../logs/private_log.js';
import type { ScopedL2ToL1Message } from '../messaging/l2_to_l1_message.js';

/**
 * TxStatement v2, the VM rev 4 statement (leanVM-bake docs/vm-rev4/E-interface.md §3, §3a; bit-exact reference
 * e_ref.py / e_vectors.json, branch r4-e-interface).
 *
 * Wire form: `enc_head (24 cells) || enc_groups (36 cells)` = 960 bytes of 16-byte LE cells. The effects are not
 * listed: each of 12 groups is a BLAKE3 chain `G_γ` over its items' 64-byte blocks, with `n_γ` the block count. So the
 * node cannot read nullifiers out of the statement. It rebuilds every chain from the tx's own kernel public inputs
 * ({@link effectGroupsFromKernel}) and compares `n_γ` and `G_γ` ({@link statementV2MatchesKernel}).
 *
 * Digests: `E = keyed(K_TX_EFFECTS, enc_groups)`, `D = keyed(K_TX_STATEMENT, enc_head || E)`; D is the proof's public
 * input. Keys are `BLAKE3(prefix || name)`, prefix `aztec-pq/v1/` (`aztec-pq/fr1/` under pq1-fr, V5). Chains, E and D
 * are never truncated to 253 bits; only item values are.
 */
export const LEANVM_STATEMENT_V2_VERSION = 2;
export const LEANVM_STATEMENT_V2_HEAD_CELLS = 24;
export const LEANVM_STATEMENT_V2_GROUPS = 12;
export const LEANVM_STATEMENT_V2_BYTES = (LEANVM_STATEMENT_V2_HEAD_CELLS + 3 * LEANVM_STATEMENT_V2_GROUPS) * 16;
export const LEANVM_KEY_PREFIX_V1 = 'aztec-pq/v1/';
export const LEANVM_KEY_PREFIX_FR1 = 'aztec-pq/fr1/';
export const LEANVM_LOG_MAX_FIELDS = 16;

export const LEANVM_V2_GROUP_NAMES = [
  'NH_NR',
  'NH_RV',
  'NULL_NR',
  'NULL_RV',
  'LOG_NR',
  'LOG_RV',
  'L2L1_NR',
  'L2L1_RV',
  'PUB_NR',
  'PUB_RV',
  'TEARDOWN',
  'CLASS_LOG',
] as const;

// ---- BLAKE3, enough of it: one compression, and the tree hash of inputs up to one chunk (1024 bytes). ------------

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const ROOT = 8;
const KEYED_HASH = 16;

function rotr(x: number, n: number) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(v: Uint32Array, a: number, b: number, c: number, d: number, x: number, y: number) {
  v[a] = (v[a] + v[b] + x) >>> 0;
  v[d] = rotr(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotr(v[b] ^ v[c], 12);
  v[a] = (v[a] + v[b] + y) >>> 0;
  v[d] = rotr(v[d] ^ v[a], 8);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotr(v[b] ^ v[c], 7);
}

/** One BLAKE3 compression with counter 0; returns the 8-word chaining value. `block` is zero-padded to 64 bytes. */
export function blake3Compress(cv: ArrayLike<number>, block: Buffer, blockLen: number, flags: number): Uint32Array {
  const padded = Buffer.alloc(64);
  block.copy(padded);
  let m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    m[i] = padded.readUInt32LE(4 * i);
  }
  const v = new Uint32Array([...Array.from(cv), IV[0], IV[1], IV[2], IV[3], 0, 0, blockLen, flags]);
  for (let r = 0; r < 7; r++) {
    g(v, 0, 4, 8, 12, m[0], m[1]);
    g(v, 1, 5, 9, 13, m[2], m[3]);
    g(v, 2, 6, 10, 14, m[4], m[5]);
    g(v, 3, 7, 11, 15, m[6], m[7]);
    g(v, 0, 5, 10, 15, m[8], m[9]);
    g(v, 1, 6, 11, 12, m[10], m[11]);
    g(v, 2, 7, 8, 13, m[12], m[13]);
    g(v, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      m = Uint32Array.from(PERM, p => m[p]);
    }
  }
  return Uint32Array.from({ length: 8 }, (_, i) => (v[i] ^ v[i + 8]) >>> 0);
}

function wordsOf(key: Buffer): number[] {
  return times(8, i => key.readUInt32LE(4 * i));
}

function bytesOf(words: ArrayLike<number>): Buffer {
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) {
    out.writeUInt32LE(words[i], 4 * i);
  }
  return out;
}

/** BLAKE3 hash, or keyed_hash with a 32-byte key, of at most 1024 bytes (one chunk, so the chunk is the root). */
export function blake3Short(data: Buffer, key?: Buffer): Buffer {
  if (data.length > 1024) {
    throw new Error('blake3Short takes at most one chunk');
  }
  const base = key ? KEYED_HASH : 0;
  let cv: ArrayLike<number> = key ? wordsOf(key) : IV;
  const blocks = Math.max(1, Math.ceil(data.length / 64));
  for (let k = 0; k < blocks; k++) {
    const blk = data.subarray(64 * k, 64 * k + 64);
    const flags = base | (k === 0 ? CHUNK_START : 0) | (k === blocks - 1 ? CHUNK_END | ROOT : 0);
    cv = blake3Compress(cv, blk, blk.length, flags);
  }
  return bytesOf(cv);
}

// ---- keys, cells, chains -----------------------------------------------------------------------------------------

/** `K_<name> = BLAKE3(prefix || name)`. */
export function leanVmKey(prefix: string, name: string): Buffer {
  return blake3Short(Buffer.from(prefix + name, 'ascii'));
}

function cell(v: bigint): Buffer {
  if (v < 0n || v >= 1n << 128n) {
    throw new Error(`cell out of range: ${v}`);
  }
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
}

function two(v: bigint): Buffer {
  if (v < 0n || v >= 1n << 256n) {
    throw new Error(`value out of range: ${v}`);
  }
  return Buffer.concat([cell(v & ((1n << 128n) - 1n)), cell(v >> 128n)]);
}

function readCell(b: Buffer, at: number): bigint {
  return b.readBigUInt64LE(at) | (b.readBigUInt64LE(at + 8) << 64n);
}

const ZERO_CELL = Buffer.alloc(16);

/** `n_γ` blocks and chain value `G_γ` of one group. */
export interface LeanVmEffectGroup {
  n: bigint;
  G: Buffer;
}

/** The chain of group `gamma` over its 64-byte blocks (raw compressions, flags KEYED_HASH only, counter 0). */
export function leanVmGroupChain(prefix: string, gamma: number, blocks: Buffer[]): LeanVmEffectGroup {
  let cv: ArrayLike<number> = wordsOf(leanVmKey(prefix, `TX_EFFECTS_G${gamma}`));
  for (const b of blocks) {
    if (b.length !== 64) {
      throw new Error('chain block is not 64 bytes');
    }
    cv = blake3Compress(cv, b, 64, KEYED_HASH);
  }
  return { n: BigInt(blocks.length), G: bytesOf(cv) };
}

/** `body_hash = keyed(K_LOG_BODY, cell(len) || le32(fields[1]) || ...)`: a 16-byte length, then each field but the tag. */
export function leanVmLogBodyHash(prefix: string, fields: bigint[]): bigint {
  if (fields.length < 1 || fields.length > LEANVM_LOG_MAX_FIELDS) {
    throw new Error(`a log has 1..${LEANVM_LOG_MAX_FIELDS} fields, got ${fields.length}`);
  }
  const msg = Buffer.concat([cell(BigInt(fields.length)), ...fields.slice(1).map(two)]);
  const h = blake3Short(msg, leanVmKey(prefix, 'LOG_BODY'));
  return readCell(h, 0) | (readCell(h, 16) << 128n);
}

// Item blocks, E-interface.md §3a.
const valueBlock = (v: bigint) => Buffer.concat([two(v), ZERO_CELL, ZERO_CELL]);
const logBlock = (prefix: string, log: PrivateLog) => {
  const fields = log.getEmittedFields().map(f => f.toBigInt());
  return Buffer.concat([two(fields[0]), two(leanVmLogBodyHash(prefix, fields))]);
};
const l2l1Blocks = (m: ScopedL2ToL1Message) => [
  Buffer.concat([two(m.message.recipient.toField().toBigInt()), two(m.message.content.toBigInt())]),
  Buffer.concat([two(m.contractAddress.toBigInt()), ZERO_CELL, ZERO_CELL]),
];
const callBlocks = (r: PublicCallRequest) => {
  const sender = r.msgSender.toBigInt();
  return [
    Buffer.concat([two(sender === NULL_MSG_SENDER_CONTRACT_ADDRESS ? 0n : sender), two(r.contractAddress.toBigInt())]),
    Buffer.concat([two(r.calldataHash.toBigInt()), cell(r.isStaticCall ? 1n : 0n), ZERO_CELL]),
  ];
};

/**
 * Every group's blocks for the tx with these kernel public inputs, and its shape. A private-only tx (`forRollup`) is
 * shape 0, all items non-revertible. A tx with public calls (`forPublic`) is shape 1, split as the kernel split it.
 * Items keep the kernel's order (counter order).
 */
export function effectBlocksFromKernel(
  data: PrivateKernelTailCircuitPublicInputs,
  prefix: string,
): { shape: 0 | 1; blocks: Buffer[][] } {
  const blocks: Buffer[][] = times(LEANVM_STATEMENT_V2_GROUPS, () => [] as Buffer[]);
  const nonEmpty = <T extends { isEmpty(): boolean }>(xs: T[]) => xs.filter(x => !x.isEmpty());
  const fill = (
    nr: 0 | 1,
    acc: {
      noteHashes: { isZero(): boolean; toBigInt(): bigint }[];
      nullifiers: { isZero(): boolean; toBigInt(): bigint }[];
      l2ToL1Msgs: ScopedL2ToL1Message[];
      privateLogs: PrivateLog[];
      contractClassLogsHashes: { isEmpty(): boolean }[];
      publicCallRequests?: PublicCallRequest[];
    },
  ) => {
    acc.noteHashes.filter(x => !x.isZero()).forEach(x => blocks[0 + nr].push(valueBlock(x.toBigInt())));
    acc.nullifiers.filter(x => !x.isZero()).forEach(x => blocks[2 + nr].push(valueBlock(x.toBigInt())));
    nonEmpty(acc.privateLogs).forEach(l => blocks[4 + nr].push(logBlock(prefix, l)));
    nonEmpty(acc.l2ToL1Msgs).forEach(m => blocks[6 + nr].push(...l2l1Blocks(m)));
    nonEmpty(acc.publicCallRequests ?? []).forEach(r => blocks[8 + nr].push(...callBlocks(r)));
    if (nonEmpty(acc.contractClassLogsHashes).length > 0) {
      // Group 11 is reserved (n = 0) in rev 4: a tx with class logs has no v2 statement yet.
      throw new Error('v2 statements carry no contract class logs yet');
    }
  };
  if (data.forPublic) {
    fill(0, data.forPublic.nonRevertibleAccumulatedData);
    fill(1, data.forPublic.revertibleAccumulatedData);
    if (!data.forPublic.publicTeardownCallRequest.isEmpty()) {
      blocks[10].push(...callBlocks(data.forPublic.publicTeardownCallRequest));
    }
    return { shape: 1, blocks };
  }
  fill(0, data.forRollup!.end);
  return { shape: 0, blocks };
}

/** `(n_γ, G_γ)` for every group of the tx with these kernel public inputs. */
export function effectGroupsFromKernel(
  data: PrivateKernelTailCircuitPublicInputs,
  prefix: string,
): { shape: 0 | 1; groups: LeanVmEffectGroup[] } {
  const { shape, blocks } = effectBlocksFromKernel(data, prefix);
  return { shape, groups: blocks.map((b, gamma) => leanVmGroupChain(prefix, gamma, b)) };
}

// ---- head, parse, encode, digest ---------------------------------------------------------------------------------

export interface LeanVmStatementV2 {
  /** 1 iff the tx has an END_SETUP split (it has public calls). */
  shape: 0 | 1;
  anchorHash: bigint;
  chainId: bigint;
  version: bigint;
  gasLimits: { da: bigint; l2: bigint };
  teardownGasLimits: { da: bigint; l2: bigint };
  maxFeesPerGas: { da: bigint; l2: bigint };
  maxPriorityFeesPerGas: { da: bigint; l2: bigint };
  kernelId: bigint;
  protocolContractsHash: bigint;
  gasUsed: { da: bigint; l2: bigint };
  feePayer: bigint;
  expirationTimestamp: bigint;
  groups: LeanVmEffectGroup[];
}

function magic(shape: 0 | 1): bigint {
  const b = Buffer.from([0x41, 0x5a, 0x50, 0x51, LEANVM_STATEMENT_V2_VERSION, 0, shape, 0]);
  return b.readBigUInt64LE(0);
}

/** Whether a statement's first cell says v2. */
export function isLeanVmStatementV2(statement: Buffer): boolean {
  return (
    statement.length >= 6 && statement.subarray(0, 4).toString('ascii') === 'AZPQ' && statement.readUInt16LE(4) === 2
  );
}

/** Parse a v2 statement. Throws unless it is exactly 960 bytes with a v2 magic cell. Group counts are checked by the
 * native verifier and by {@link statementV2MatchesKernel}, which compares them with the tx's own. */
export function parseLeanVmStatementV2(statement: Buffer): LeanVmStatementV2 {
  if (statement.length !== LEANVM_STATEMENT_V2_BYTES) {
    throw new Error(`v2 statement is ${statement.length} bytes, not ${LEANVM_STATEMENT_V2_BYTES}`);
  }
  const shape = statement[6];
  if (readCell(statement, 0) !== magic(shape === 1 ? 1 : 0) || shape > 1) {
    throw new Error('not a v2 statement (magic, version or shape)');
  }
  let at = 16;
  const c = () => {
    const v = readCell(statement, at);
    at += 16;
    return v;
  };
  const f = () => c() | (c() << 128n);
  const pair = () => ({ da: c(), l2: c() });
  const s: LeanVmStatementV2 = {
    shape: shape as 0 | 1,
    anchorHash: f(),
    chainId: f(),
    version: f(),
    gasLimits: pair(),
    teardownGasLimits: pair(),
    maxFeesPerGas: pair(),
    maxPriorityFeesPerGas: pair(),
    kernelId: f(),
    protocolContractsHash: f(),
    gasUsed: pair(),
    feePayer: f(),
    expirationTimestamp: c(),
    groups: [],
  };
  for (let gamma = 0; gamma < LEANVM_STATEMENT_V2_GROUPS; gamma++) {
    const n = c();
    s.groups.push({ n, G: Buffer.from(statement.subarray(at, at + 32)) });
    at += 32;
  }
  return s;
}

export function encodeLeanVmStatementV2Head(s: LeanVmStatementV2): Buffer {
  const pair = (p: { da: bigint; l2: bigint }) => [cell(p.da), cell(p.l2)];
  return Buffer.concat([
    cell(magic(s.shape)),
    two(s.anchorHash),
    two(s.chainId),
    two(s.version),
    ...pair(s.gasLimits),
    ...pair(s.teardownGasLimits),
    ...pair(s.maxFeesPerGas),
    ...pair(s.maxPriorityFeesPerGas),
    two(s.kernelId),
    two(s.protocolContractsHash),
    ...pair(s.gasUsed),
    two(s.feePayer),
    cell(s.expirationTimestamp),
  ]);
}

export function encodeLeanVmStatementV2Groups(groups: LeanVmEffectGroup[]): Buffer {
  if (groups.length !== LEANVM_STATEMENT_V2_GROUPS || groups.some(x => x.G.length !== 32)) {
    throw new Error('v2 statement needs 12 groups of 32-byte chains');
  }
  return Buffer.concat(groups.flatMap(x => [cell(x.n), x.G]));
}

export function encodeLeanVmStatementV2(s: LeanVmStatementV2): Buffer {
  return Buffer.concat([encodeLeanVmStatementV2Head(s), encodeLeanVmStatementV2Groups(s.groups)]);
}

/** `(E, D)` of a v2 statement's bytes; `D` (32 LE bytes) is the proof's public input. */
export function leanVmStatementV2Digest(statement: Buffer, prefix: string): { E: Buffer; D: Buffer } {
  if (statement.length !== LEANVM_STATEMENT_V2_BYTES) {
    throw new Error('v2 statement is not 960 bytes');
  }
  const head = statement.subarray(0, LEANVM_STATEMENT_V2_HEAD_CELLS * 16);
  const E = blake3Short(statement.subarray(head.length), leanVmKey(prefix, 'TX_EFFECTS'));
  const D = blake3Short(Buffer.concat([head, E]), leanVmKey(prefix, 'TX_STATEMENT'));
  return { E, D };
}

/**
 * Where a v2 statement and a tx's kernel public inputs disagree; empty when they agree.
 *
 * Every group is rebuilt from the tx and compared by `(n_γ, G_γ)`, so one changed, missing, extra or reordered item
 * names its group. Head fields are compared as integers. Not compared yet (PLAN S1): the anchor hash (the kernel
 * carries the whole header) and the kernel id (an allow-list key, not in the kernel's layout).
 *
 * Item values from the kernel are BN254 fields; a VM statement whose items are full 256-bit pq1 outputs never matches,
 * so strict binding needs pq1-fr proofs (V5).
 */
export function statementV2MatchesKernel(
  s: LeanVmStatementV2,
  data: PrivateKernelTailCircuitPublicInputs,
  prefix: string,
): string[] {
  const out: string[] = [];
  const eq = (name: string, a: bigint, b: bigint) => {
    if (a !== b) {
      out.push(name);
    }
  };
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  eq('chainId', s.chainId, ctx.chainId.toBigInt());
  eq('version', s.version, ctx.version.toBigInt());
  eq('gasLimits.da', s.gasLimits.da, BigInt(gs.gasLimits.daGas));
  eq('gasLimits.l2', s.gasLimits.l2, BigInt(gs.gasLimits.l2Gas));
  eq('teardownGasLimits.da', s.teardownGasLimits.da, BigInt(gs.teardownGasLimits.daGas));
  eq('teardownGasLimits.l2', s.teardownGasLimits.l2, BigInt(gs.teardownGasLimits.l2Gas));
  eq('maxFeesPerGas.da', s.maxFeesPerGas.da, gs.maxFeesPerGas.feePerDaGas);
  eq('maxFeesPerGas.l2', s.maxFeesPerGas.l2, gs.maxFeesPerGas.feePerL2Gas);
  eq('maxPriorityFeesPerGas.da', s.maxPriorityFeesPerGas.da, gs.maxPriorityFeesPerGas.feePerDaGas);
  eq('maxPriorityFeesPerGas.l2', s.maxPriorityFeesPerGas.l2, gs.maxPriorityFeesPerGas.feePerL2Gas);
  eq('protocolContractsHash', s.protocolContractsHash, data.constants.protocolContractsHash.toBigInt());
  eq('gasUsed.da', s.gasUsed.da, BigInt(data.gasUsed.daGas));
  eq('gasUsed.l2', s.gasUsed.l2, BigInt(data.gasUsed.l2Gas));
  eq('feePayer', s.feePayer, data.feePayer.toBigInt());
  eq('expirationTimestamp', s.expirationTimestamp, data.expirationTimestamp);
  let want: { shape: 0 | 1; groups: LeanVmEffectGroup[] };
  try {
    want = effectGroupsFromKernel(data, prefix);
  } catch (err) {
    out.push(`effects (${(err as Error).message})`);
    return out;
  }
  if (want.shape !== s.shape) {
    out.push('shape');
  }
  want.groups.forEach((w, gamma) => {
    const got = s.groups[gamma];
    if (!got || got.n !== w.n || !got.G.equals(w.G)) {
      out.push(`group ${LEANVM_V2_GROUP_NAMES[gamma]}`);
    }
  });
  return out;
}

/** The v2 statement a tx with these kernel public inputs commits to, given the two head fields the kernel lacks. */
export function leanVmStatementV2FromKernel(
  data: PrivateKernelTailCircuitPublicInputs,
  extra: { anchorHash: bigint; kernelId: bigint },
  prefix: string,
): LeanVmStatementV2 {
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  const { shape, groups } = effectGroupsFromKernel(data, prefix);
  return {
    shape,
    anchorHash: extra.anchorHash,
    chainId: ctx.chainId.toBigInt(),
    version: ctx.version.toBigInt(),
    gasLimits: { da: BigInt(gs.gasLimits.daGas), l2: BigInt(gs.gasLimits.l2Gas) },
    teardownGasLimits: { da: BigInt(gs.teardownGasLimits.daGas), l2: BigInt(gs.teardownGasLimits.l2Gas) },
    maxFeesPerGas: { da: gs.maxFeesPerGas.feePerDaGas, l2: gs.maxFeesPerGas.feePerL2Gas },
    maxPriorityFeesPerGas: { da: gs.maxPriorityFeesPerGas.feePerDaGas, l2: gs.maxPriorityFeesPerGas.feePerL2Gas },
    kernelId: extra.kernelId,
    protocolContractsHash: data.constants.protocolContractsHash.toBigInt(),
    gasUsed: { da: BigInt(data.gasUsed.daGas), l2: BigInt(data.gasUsed.l2Gas) },
    feePayer: data.feePayer.toBigInt(),
    expirationTimestamp: data.expirationTimestamp,
    groups,
  };
}
