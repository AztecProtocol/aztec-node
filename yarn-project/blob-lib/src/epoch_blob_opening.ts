import { BLOBS_PER_CHECKPOINT, FIELDS_PER_BLOB } from '@aztec-labs/constants';
import { sum } from '@aztec-labs/foundation/collection';
import { keccak256 } from '@aztec-labs/foundation/crypto/keccak';
import { BLS12Fr, BLS12Point } from '@aztec-labs/foundation/curves/bls12';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { bufferToHex } from '@aztec-labs/foundation/string';
import { Buffer } from 'buffer';

import { getBlobsPerL1Block } from './blob_utils.js';
import { encodeCheckpointEndMarker } from './encoding/checkpoint_end_marker.js';
import { getKzg } from './kzg_context.js';

/**
 * The opening of the blobs of a range of checkpoints that L1 checks with one call of the point evaluation precompile,
 * on `(D, 0, 0, E)`: it verifies `e(D, [1]_2) = e(E, [s]_2)`.
 *
 * Each checkpoint's blob data is hashed with Keccak-256 (`K`) in a chain over its blocks, from `h_0` = 32 zero bytes:
 *
 * ```text
 * h_b   = K(BLOCK || h_{b-1} || block b's fields)       F = K(CHECKPOINT || h_B || end marker)
 * z     = K31(Z || F || C_0 .. C_{n-1})                 y_l = p_l(z)
 * gamma = K31(GAMMA || z || y_0 .. y_{n-1})
 * Q     = Σ_l gamma^l π_l                               π_l: blob l's KZG proof at z
 * alpha = K31(ALPHA || previous alpha || gamma || Q)
 * D    += alpha (Σ_l gamma^l C_l - (Σ_l gamma^l y_l) G + z Q)
 * E    += alpha Q
 * ```
 *
 * `K31` is the first 31 bytes of `K` as a big-endian integer; a point is hashed in its 48-byte compressed form, a
 * scalar as 32 big-endian bytes. `alpha` starts at zero, and `D` and `E` at the point at infinity, at the range's
 * first checkpoint. These definitions are the epoch program's, which proves the same `D` and `E` from the data it
 * builds; `fixtures/epoch_blob_opening.json` holds its values.
 */
export type EpochBlobOpening = {
  d: BLS12Point;
  e: BLS12Point;
};

/** The domain tags of the hashes of an epoch's blob opening. */
export enum EpochBlobOpeningTag {
  BLOCK = 0x01,
  CHECKPOINT = 0x02,
  Z = 0x03,
  GAMMA = 0x04,
  ALPHA = 0x05,
}

/** A checkpoint's blob data, with the Keccak chain over its blocks. */
export type CheckpointBlobDataHash = {
  /** The checkpoint's blob fields: its blocks' fields, then the end marker. */
  fields: Fr[];
  /** Each block's chain value `h_b`. */
  blockHashes: Buffer[];
  endMarker: Fr;
  /** `F`, the hash of the whole data. */
  dataHash: Buffer;
};

/** The values of one checkpoint's term of an {@link EpochBlobOpening}. */
export type CheckpointBlobOpening = CheckpointBlobDataHash & {
  /** The KZG commitments to the checkpoint's blobs. */
  commitments: BLS12Point[];
  z: BLS12Fr;
  /** Each blob's polynomial evaluated at `z`. */
  ys: BLS12Fr[];
  gamma: BLS12Fr;
  /** The combined KZG proof of the checkpoint's blobs at `z`. */
  q: BLS12Point;
  alpha: BLS12Fr;
};

function tag(value: EpochBlobOpeningTag): Buffer {
  return Buffer.from([value]);
}

function k31(...parts: Buffer[]): BLS12Fr {
  return new BLS12Fr(keccak256(Buffer.concat(parts)).subarray(0, 31));
}

function fieldsToBuffer(fields: Fr[]): Buffer {
  return Buffer.concat(fields.map(f => f.toBuffer()));
}

/**
 * Appends the end marker to a checkpoint's blob data and hashes it.
 * @param blocks - The blob fields of each of the checkpoint's blocks, in order.
 */
export function hashCheckpointBlobData(blocks: Fr[][]): CheckpointBlobDataHash {
  if (blocks.length === 0) {
    throw new Error('A checkpoint has no blocks.');
  }
  const numBlobFields = sum(blocks.map(block => block.length)) + 1;
  if (numBlobFields > BLOBS_PER_CHECKPOINT * FIELDS_PER_BLOB) {
    throw new Error(
      `A checkpoint's ${numBlobFields} blob fields exceed its ${BLOBS_PER_CHECKPOINT} blobs of ${FIELDS_PER_BLOB}.`,
    );
  }

  const blockHashes: Buffer[] = [];
  let previous: Buffer = Buffer.alloc(32);
  for (const block of blocks) {
    previous = keccak256(Buffer.concat([tag(EpochBlobOpeningTag.BLOCK), previous, fieldsToBuffer(block)]));
    blockHashes.push(previous);
  }
  const endMarker = encodeCheckpointEndMarker({ numBlobFields });
  const dataHash = keccak256(Buffer.concat([tag(EpochBlobOpeningTag.CHECKPOINT), previous, endMarker.toBuffer()]));
  return { fields: [...blocks.flat(), endMarker], blockHashes, endMarker, dataHash };
}

async function openCheckpoint(blocks: Fr[][], previousAlpha: BLS12Fr): Promise<CheckpointBlobOpening> {
  const data = hashCheckpointBlobData(blocks);
  const blobs = await getBlobsPerL1Block(data.fields);

  const z = k31(tag(EpochBlobOpeningTag.Z), data.dataHash, ...blobs.map(blob => blob.commitment));
  const evaluations = await Promise.all(blobs.map(blob => blob.evaluate(z)));
  const ys = evaluations.map(({ y }) => y);
  const gamma = k31(tag(EpochBlobOpeningTag.GAMMA), z.toBuffer(), ...ys.map(y => y.toBuffer()));

  let q = BLS12Point.ZERO;
  let power = BLS12Fr.ONE;
  for (const { proof } of evaluations) {
    q = q.add(BLS12Point.decompress(proof).mul(power));
    power = power.mul(gamma);
  }
  const alpha = k31(tag(EpochBlobOpeningTag.ALPHA), previousAlpha.toBuffer(), gamma.toBuffer(), q.compress());

  return {
    ...data,
    commitments: blobs.map(blob => BLS12Point.decompress(blob.commitment)),
    z,
    ys,
    gamma,
    q,
    alpha,
  };
}

/** Adds a checkpoint's term to `D` and `E`. */
function fold(opening: EpochBlobOpening, checkpoint: CheckpointBlobOpening): EpochBlobOpening {
  const { commitments, ys, z, gamma, q, alpha } = checkpoint;
  let d = opening.d;
  let combinedY = BLS12Fr.ZERO;
  let power = alpha;
  for (const [l, commitment] of commitments.entries()) {
    d = d.add(commitment.mul(power));
    combinedY = combinedY.add(ys[l].mul(power));
    power = power.mul(gamma);
  }
  d = d.add(BLS12Point.ONE.mul(combinedY.negate())).add(q.mul(alpha.mul(z)));
  return { d, e: opening.e.add(q.mul(alpha)) };
}

/**
 * Computes the blob opening of a range of checkpoints, from the first checkpoint of the range.
 * @param checkpoints - For each checkpoint in order, the blob fields of each of its blocks, without the end marker.
 * @returns `D` and `E`, and the values of each checkpoint's term.
 */
export async function computeEpochBlobOpening(
  checkpoints: Fr[][][],
): Promise<EpochBlobOpening & { checkpoints: CheckpointBlobOpening[] }> {
  let opening: EpochBlobOpening = { d: BLS12Point.ZERO, e: BLS12Point.ZERO };
  let alpha = BLS12Fr.ZERO;
  const opened: CheckpointBlobOpening[] = [];
  for (const blocks of checkpoints) {
    const checkpoint = await openCheckpoint(blocks, alpha);
    opening = fold(opening, checkpoint);
    alpha = checkpoint.alpha;
    opened.push(checkpoint);
  }
  return { ...opening, checkpoints: opened };
}

/** Whether the point evaluation precompile accepts the opening, as L1's proof submission calls it: `(D, 0, 0, E)`. */
export function verifyEpochBlobOpening({ d, e }: EpochBlobOpening): boolean {
  const zero = Buffer.alloc(32);
  return getKzg().verifyKzgProof(d.compress(), zero, zero, e.compress());
}

/** The `blobInputs` of L1's proof submission: `D || E`, compressed, 96 bytes. */
export function getEpochBlobOpeningInputs({ d, e }: EpochBlobOpening): `0x${string}` {
  return bufferToHex(Buffer.concat([d.compress(), e.compress()]));
}
