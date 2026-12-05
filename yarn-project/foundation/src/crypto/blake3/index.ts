import { blake3 as nobleBlake3 } from '@noble/hashes/blake3';
import { Buffer } from 'buffer';

/** Plain BLAKE3 (32-byte output). */
export function blake3(data: Uint8Array): Buffer {
  return Buffer.from(nobleBlake3(data));
}

/** BLAKE3 keyed_hash mode with a 32-byte key (32-byte output). */
export function blake3Keyed(key: Uint8Array, data: Uint8Array): Buffer {
  if (key.length !== 32) {
    throw new Error(`BLAKE3 key must be 32 bytes, got ${key.length}`);
  }
  // noble copies the key with `.slice()`, which on a Node Buffer is a view, and wipes its copy after hashing: pass a
  // fresh Uint8Array so the caller's key survives.
  return Buffer.from(nobleBlake3(data, { key: new Uint8Array(key) }));
}

/** BLAKE3 derive_key(context, keyMaterial) (32-byte output). */
export function blake3DeriveKey(context: string, keyMaterial: Uint8Array = new Uint8Array(0)): Buffer {
  return Buffer.from(nobleBlake3(keyMaterial, { context: new TextEncoder().encode(context) }));
}

/** BLAKE3 domain flags (the spec's `CHUNK_START`, `CHUNK_END`, `PARENT`, `ROOT`, `KEYED_HASH`, ...). */
export const BLAKE3_FLAGS = {
  CHUNK_START: 1,
  CHUNK_END: 2,
  PARENT: 4,
  ROOT: 8,
  KEYED_HASH: 16,
  DERIVE_KEY_CONTEXT: 32,
  DERIVE_KEY_MATERIAL: 64,
} as const;

/** The BLAKE3 IV (SHA-256's), the chaining value of an unkeyed hash's first block. */
export const BLAKE3_IV: readonly number[] = Object.freeze([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function mix(v: Uint32Array, a: number, b: number, c: number, d: number, x: number, y: number) {
  v[a] = v[a] + v[b] + x;
  v[d] = rotr32(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];
  v[b] = rotr32(v[b] ^ v[c], 12);
  v[a] = v[a] + v[b] + y;
  v[d] = rotr32(v[d] ^ v[a], 8);
  v[c] = v[c] + v[d];
  v[b] = rotr32(v[b] ^ v[c], 7);
}

/**
 * One raw BLAKE3 compression: the first 8 words of the output, i.e. the next chaining value. For callers that hash
 * outside BLAKE3's tree mode (the leanVM statement v2 effect chains: a chain of compressions with flags KEYED_HASH).
 *
 * @param cv - The 8-word chaining value (the key's words for a keyed hash, {@link BLAKE3_IV} otherwise).
 * @param block - Up to 64 message bytes, zero-padded to 64.
 * @param counter - The chunk counter (a 64-bit value).
 * @param blockLen - The block length the compression is told (0..64), independent of `block.length`.
 * @param flags - The domain flags ({@link BLAKE3_FLAGS}).
 */
export function blake3Compress(
  cv: ArrayLike<number>,
  block: Uint8Array,
  counter: bigint | number,
  blockLen: number,
  flags: number,
): Uint32Array {
  if (cv.length !== 8) {
    throw new Error(`BLAKE3 chaining value must be 8 words, got ${cv.length}`);
  }
  if (block.length > 64 || blockLen < 0 || blockLen > 64) {
    throw new Error(`BLAKE3 block must be at most 64 bytes (got ${block.length}, blockLen ${blockLen})`);
  }
  const t = BigInt(counter);
  if (t < 0n || t >= 1n << 64n) {
    throw new Error(`BLAKE3 counter out of range: ${t}`);
  }
  const padded = new Uint8Array(64);
  padded.set(block);
  const dv = new DataView(padded.buffer);
  let m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    m[i] = dv.getUint32(4 * i, true);
  }
  const v = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = cv[i];
    v[i + 8] = i < 4 ? BLAKE3_IV[i] : 0;
  }
  v[12] = Number(t & 0xffffffffn);
  v[13] = Number(t >> 32n);
  v[14] = blockLen;
  v[15] = flags;
  for (let r = 0; r < 7; r++) {
    mix(v, 0, 4, 8, 12, m[0], m[1]);
    mix(v, 1, 5, 9, 13, m[2], m[3]);
    mix(v, 2, 6, 10, 14, m[4], m[5]);
    mix(v, 3, 7, 11, 15, m[6], m[7]);
    mix(v, 0, 5, 10, 15, m[8], m[9]);
    mix(v, 1, 6, 11, 12, m[10], m[11]);
    mix(v, 2, 7, 8, 13, m[12], m[13]);
    mix(v, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      m = Uint32Array.from(MSG_PERMUTATION, p => m[p]);
    }
  }
  return Uint32Array.from({ length: 8 }, (_, i) => v[i] ^ v[i + 8]);
}

/** Little-endian bytes of 8 chaining-value words (a BLAKE3 output's 32 bytes when the compression was the root). */
export function blake3CvBytes(cv: ArrayLike<number>): Buffer {
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) {
    out.writeUInt32LE(cv[i] >>> 0, 4 * i);
  }
  return out;
}

/** The 8 little-endian words of a 32-byte key (the chaining value a keyed hash starts from). */
export function blake3KeyWords(key: Uint8Array): Uint32Array {
  if (key.length !== 32) {
    throw new Error(`BLAKE3 key must be 32 bytes, got ${key.length}`);
  }
  const dv = new DataView(key.buffer, key.byteOffset, 32);
  return Uint32Array.from({ length: 8 }, (_, i) => dv.getUint32(4 * i, true));
}
