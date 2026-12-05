import { Buffer } from 'buffer';

import { poseidon2HashWithSeparator } from '../crypto/poseidon/index.js';
import { type Pq1frTree, isPq1frSelected, pq1frNodeHashBuffers } from '../crypto/pq1fr/index.js';
import { sha256Trunc } from '../crypto/sha256/index.js';

/**
 * Defines hasher interface used by Merkle trees.
 */
export interface Hasher {
  /**
   * Hash two arrays.
   * @param lhs - The first array.
   * @param rhs - The second array.
   * @returns The new 32-byte hash.
   */
  hash(lhs: Uint8Array, rhs: Uint8Array): Buffer<ArrayBuffer>;

  /**
   * Hashes an array of buffers.
   * @param inputs - The array of buffers to hash.
   * @returns The resulting 32-byte hash.
   */
  hashInputs(inputs: Buffer[]): Buffer<ArrayBuffer>;
}

/**
 * Defines an async hasher interface used by Merkle trees.
 */
export interface AsyncHasher {
  /**
   * Hash two arrays.
   * @param lhs - The first array.
   * @param rhs - The second array.
   * @returns The new 32-byte hash.
   */
  hash(lhs: Uint8Array, rhs: Uint8Array): Promise<Buffer<ArrayBuffer>>;

  /**
   * Hashes an array of buffers.
   * @param inputs - The array of buffers to hash.
   * @returns The resulting 32-byte hash.
   */
  hashInputs(inputs: Buffer[]): Promise<Buffer<ArrayBuffer>>;
}

export const shaMerkleHash: Hasher['hash'] = (left: Buffer, right: Buffer) =>
  sha256Trunc(Buffer.concat([left, right])) as Buffer<ArrayBuffer>;

/** Creates a poseidon2 merkle hasher with the given domain separator. */
export const makePoseidonMerkleHash =
  (separator: number): AsyncHasher['hash'] =>
  async (left: Buffer, right: Buffer) =>
    (await poseidon2HashWithSeparator([left, right], separator)).toBuffer() as Buffer<ArrayBuffer>;

/** Creates a pq1-fr (BLAKE3, T253) merkle hasher for one of the client-facing trees: `H_{T_NODE}(left, right)`. */
export const makePq1frMerkleHash =
  (tree: Pq1frTree): AsyncHasher['hash'] =>
  (left: Uint8Array, right: Uint8Array) =>
    Promise.resolve(pq1frNodeHashBuffers(tree, left, right));

/**
 * Creates a merkle hasher that follows the protocol hash scheme switch at call time: Poseidon2 with `separator` by
 * default, `H_{T_NODE}` when `AZTEC_PROTOCOL_HASH=pq1fr` (or `setProtocolHashScheme('pq1fr')`).
 */
export const makeProtocolMerkleHash = (tree: Pq1frTree, separator: number): AsyncHasher['hash'] => {
  const poseidon = makePoseidonMerkleHash(separator);
  const pq1fr = makePq1frMerkleHash(tree);
  return (left: Uint8Array, right: Uint8Array) =>
    isPq1frSelected() ? pq1fr(left, right) : poseidon(Buffer.from(left), Buffer.from(right));
};
