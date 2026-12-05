import { Buffer } from 'buffer';
import { Buffer32 } from '@aztec-labs/foundation/buffer';

import { LeanVmClientProof, LeanVmTxStatement, getLeanVmClientProof } from './leanvm_merge_job.js';

/**
 * The node's leanVM proof of a transaction (`Tx.leanVmProof` on the leanVM transaction format), as far as the prover
 * node reads it: the client program's id (its Fiat-Shamir IV), the TxStatement v1a bytes and the raw VM proof. A
 * transaction without one has an empty proof.
 */
export interface NodeLeanVmTxProof {
  programId: Buffer | { toBuffer(): Buffer };
  statement: Buffer;
  proof: Buffer;
}

/** The node's leanVM proof of `tx`, read from its `leanVmProof` field, if it has a non-empty one. */
export function getNodeLeanVmTxProof(tx: object): NodeLeanVmTxProof | undefined {
  const proof = (tx as { leanVmProof?: NodeLeanVmTxProof }).leanVmProof;
  if (!proof || !Buffer.isBuffer(proof.proof) || proof.proof.length === 0 || !Buffer.isBuffer(proof.statement)) {
    return undefined;
  }
  return proof;
}

/**
 * The client programs of the epoch aggregate's key, in its library order: a transaction's client program index (its
 * `kind` in the aggregate's statement) is the position of its program id here.
 */
export class LeanVmProgramLibrary {
  private readonly index = new Map<string, number>();

  constructor(programIds: readonly Buffer[]) {
    if (programIds.length === 0 || programIds.length > 255) {
      throw new Error(`A leanVM program library holds 1 to 255 programs, got ${programIds.length}`);
    }
    programIds.forEach((id, i) => {
      if (id.length !== 32) {
        throw new Error(`A leanVM program id is 32 bytes, got ${id.length}`);
      }
      this.index.set(id.toString('hex'), i);
    });
  }

  /** A comma-separated list of 32-byte hex program ids (`PROVER_NODE_LEANVM_PROGRAM_IDS`). */
  static fromHexList(list: string): LeanVmProgramLibrary {
    const ids = list
      .split(',')
      .map(s => s.trim().replace(/^0x/, ''))
      .filter(s => s.length > 0)
      .map(s => Buffer.from(s, 'hex'));
    return new LeanVmProgramLibrary(ids);
  }

  /**
   * The library from each client program's key index and id, as the leanVM addon's `loadLibrary` reads the aggregator's
   * manifest: indexes need not be dense (the key's library may hold programs of other roles).
   */
  static fromIndexed(entries: readonly { index: number; id: Buffer }[]): LeanVmProgramLibrary {
    if (entries.length === 0) {
      throw new Error('A leanVM program library holds 1 to 255 programs, got 0');
    }
    const lib = new LeanVmProgramLibrary([entries[0].id]);
    lib.index.clear();
    for (const { index, id } of entries) {
      if (!Number.isInteger(index) || index < 0 || index > 254) {
        throw new Error(`A leanVM library index is 0 to 254, got ${index}`);
      }
      if (id.length !== 32) {
        throw new Error(`A leanVM program id is 32 bytes, got ${id.length}`);
      }
      if (lib.index.has(id.toString('hex')) || [...lib.index.values()].includes(index)) {
        throw new Error(`A leanVM program library repeats program ${id.toString('hex')} or index ${index}`);
      }
      lib.index.set(id.toString('hex'), index);
    }
    return lib;
  }

  /** Whether both libraries give every program the same index. */
  equals(other: LeanVmProgramLibrary): boolean {
    return (
      this.index.size === other.index.size && [...this.index].every(([id, i]) => other.index.get(id) === i)
    );
  }

  /** The library index of `programId`, if it is one of the library's. */
  indexOf(programId: Buffer): number | undefined {
    return this.index.get(programId.toString('hex'));
  }
}

const programIdBytes = (id: NodeLeanVmTxProof['programId']): Buffer => (Buffer.isBuffer(id) ? id : id.toBuffer());

/**
 * The aggregator's client proof of a transaction that carries a leanVM proof: its library index, its statement
 * digest `D = digestV1a(statement)` and its VM proof. Undefined for a transaction without one. Throws for a program the
 * library does not hold or a statement that is not v1a.
 */
export function leanVmClientProofFromTx(tx: object, library: LeanVmProgramLibrary): LeanVmClientProof | undefined {
  const proof = getNodeLeanVmTxProof(tx);
  if (!proof) {
    return undefined;
  }
  const id = programIdBytes(proof.programId);
  const kind = library.indexOf(id);
  if (kind === undefined) {
    throw new Error(`The leanVM program ${id.toString('hex')} is not in the aggregate's library`);
  }
  return new LeanVmClientProof(new LeanVmTxStatement(kind, new Buffer32(digestV1a(proof.statement))), proof.proof);
}

/**
 * The accessor the aggregator reads client proofs with: the node's `Tx.leanVmProof` when `library` is given (the
 * leanVM transaction format), else the earlier stub field (`getLeanVmClientProof`).
 */
export function leanVmClientProofAccessor(
  library: LeanVmProgramLibrary | undefined,
): (tx: object) => LeanVmClientProof | undefined {
  return library ? tx => leanVmClientProofFromTx(tx, library) : getLeanVmClientProof;
}

/** The v1a statement's head: 26 cells of 16 bytes. */
const V1A_HEAD_BYTES = 26 * 16;
/** `derive_key("aztec-pq 2026-12 tx statement v1", "")`. */
export const V1A_K_TX = Buffer.from('c666554bec2bcf578b7156c36775713bffe561fc760a92181ea6ce098141576f', 'hex');
/** `derive_key("aztec-pq 2026-12 tx effects v1", "")`. */
export const V1A_K_EFF = Buffer.from('feda2d3e165aa292ebea5ece34629cd55d5aeaf74f42128e84d12b4255f281f9', 'hex');

/** TxStatement v1a's digest: `D = keyed(K_TX, head || keyed(K_EFF, effects))`, the client proof's public input. */
export function digestV1a(statement: Buffer): Buffer {
  if (statement.length <= V1A_HEAD_BYTES || statement.length % 16 !== 0) {
    throw new Error(`A v1a statement is a head of ${V1A_HEAD_BYTES} bytes and whole cells, got ${statement.length}`);
  }
  const effects = blake3Keyed(V1A_K_EFF, statement.subarray(V1A_HEAD_BYTES));
  return blake3Keyed(V1A_K_TX, Buffer.concat([statement.subarray(0, V1A_HEAD_BYTES), effects]));
}

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;
const KEYED_HASH = 16;
const BLOCK = 64;
const CHUNK = 1024;

function compress(cv: Uint32Array, block: Uint32Array, counter: number, blockLen: number, flags: number): Uint32Array {
  const s = new Uint32Array(16);
  s.set(cv, 0);
  s.set(IV.slice(0, 4), 8);
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen;
  s[15] = flags;
  let m = block.slice();
  const g = (a: number, b: number, c: number, d: number, x: number, y: number) => {
    s[a] = (s[a] + s[b] + x) >>> 0;
    s[d] = ((s[d] ^ s[a]) >>> 16) | ((s[d] ^ s[a]) << 16);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = ((s[b] ^ s[c]) >>> 12) | ((s[b] ^ s[c]) << 20);
    s[a] = (s[a] + s[b] + y) >>> 0;
    s[d] = ((s[d] ^ s[a]) >>> 8) | ((s[d] ^ s[a]) << 24);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = ((s[b] ^ s[c]) >>> 7) | ((s[b] ^ s[c]) << 25);
  };
  for (let round = 0; round < 7; round++) {
    g(0, 4, 8, 12, m[0], m[1]);
    g(1, 5, 9, 13, m[2], m[3]);
    g(2, 6, 10, 14, m[4], m[5]);
    g(3, 7, 11, 15, m[6], m[7]);
    g(0, 5, 10, 15, m[8], m[9]);
    g(1, 6, 11, 12, m[10], m[11]);
    g(2, 7, 8, 13, m[12], m[13]);
    g(3, 4, 9, 14, m[14], m[15]);
    m = Uint32Array.from(PERMUTATION, i => m[i]);
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = (s[i] ^ s[i + 8]) >>> 0;
  }
  return out;
}

function words(bytes: Uint8Array, len: number): Uint32Array {
  const padded = new Uint8Array(len);
  padded.set(bytes.subarray(0, Math.min(bytes.length, len)));
  const view = new DataView(padded.buffer);
  return Uint32Array.from({ length: len / 4 }, (_, i) => view.getUint32(4 * i, true));
}

function bytesOf(cv: Uint32Array): Buffer {
  const out = Buffer.alloc(32);
  cv.forEach((w, i) => out.writeUInt32LE(w, 4 * i));
  return out;
}

/** BLAKE3's keyed hash mode (32-byte key, 32-byte output) of `input`. */
export function blake3Keyed(key: Uint8Array, input: Uint8Array): Buffer {
  if (key.length !== 32) {
    throw new Error('A BLAKE3 key is 32 bytes');
  }
  const k = words(key, 32);
  const parent = (left: Uint32Array, right: Uint32Array, root: boolean) => {
    const block = new Uint32Array(16);
    block.set(left, 0);
    block.set(right, 8);
    return compress(k, block, 0, BLOCK, KEYED_HASH | PARENT | (root ? ROOT : 0));
  };
  const chunks = Math.max(1, Math.ceil(input.length / CHUNK));
  const stack: Uint32Array[] = [];
  let cv = k;
  for (let c = 0; c < chunks; c++) {
    const chunk = input.subarray(c * CHUNK, Math.min(input.length, (c + 1) * CHUNK));
    const last = c === chunks - 1;
    const blocks = Math.max(1, Math.ceil(chunk.length / BLOCK));
    cv = k;
    for (let b = 0; b < blocks; b++) {
      const block = chunk.subarray(b * BLOCK, Math.min(chunk.length, (b + 1) * BLOCK));
      const flags =
        KEYED_HASH |
        (b === 0 ? CHUNK_START : 0) |
        (b === blocks - 1 ? CHUNK_END : 0) |
        (last && b === blocks - 1 && stack.length === 0 ? ROOT : 0);
      cv = compress(cv, words(block, BLOCK), c, block.length, flags);
    }
    if (!last) {
      let total = c + 1;
      while ((total & 1) === 0) {
        cv = parent(stack.pop()!, cv, false);
        total >>= 1;
      }
      stack.push(cv);
    } else if (stack.length > 0) {
      while (stack.length > 1) {
        cv = parent(stack.pop()!, cv, false);
      }
      cv = parent(stack.pop()!, cv, true);
    }
  }
  return bytesOf(cv);
}
