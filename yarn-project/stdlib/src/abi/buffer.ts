import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import chunk from 'lodash.chunk';

const BYTES_PER_FIELD = Fr.SIZE_IN_BYTES - 1;

/**
 * Formats a buffer as an array of fields. Splits the input into 31-byte chunks, and stores each
 * of them into a field, omitting the field's first byte. With a target length, adds zero-fields at the end until it.
 * @param input - Input to format.
 * @param targetLength - Length of the target array in number of fields. Without it, no zero-fields are added, so the
 * result has exactly `1 + ceil(input.length / 31)` fields.
 * @returns A field with the total length in bytes, followed by an array of fields such that their concatenation is
 * equal to the input buffer (the last one zero-padded after its bytes), followed by enough zeroes to reach targetLength.
 */
export function bufferAsFields(input: Buffer, targetLength?: number): Fr[] {
  const encoded = [
    new Fr(input.length),
    ...chunk(input, BYTES_PER_FIELD).map(c => {
      const fieldBytes = Buffer.alloc(Fr.SIZE_IN_BYTES);
      Buffer.from(c).copy(fieldBytes, 1);
      return Fr.fromBuffer(fieldBytes);
    }),
  ];
  if (targetLength === undefined) {
    return encoded;
  }
  if (encoded.length > targetLength) {
    throw new Error(`Input buffer exceeds maximum size: got ${encoded.length} but max is ${targetLength}`);
  }
  // Fun fact: we cannot use padArrayEnd here since typescript cannot deal with a Tuple this big
  return [...encoded, ...Array(targetLength - encoded.length).fill(Fr.ZERO)];
}

/**
 * Decodes a buffer from fields laid out as {@link bufferAsFields} lays them out. Every array of fields decodes to some
 * buffer: the first field declares the length in bytes and each next field carries its low 31 bytes. A declared length
 * above the bytes the fields carry is cut to them, and the bytes after the declared length are ignored, as is the top
 * byte of each field.
 * @param fields - The byte length, then the fields carrying the bytes.
 * @returns A buffer of `min(declared length, 31 * (fields.length - 1))` bytes, empty for an empty array.
 */
export function bufferFromFields(fields: Fr[]): Buffer {
  if (fields.length === 0) {
    return Buffer.alloc(0);
  }
  const [declaredLength, ...payload] = fields;
  const available = payload.length * BYTES_PER_FIELD;
  const byteLength = declaredLength.toBigInt() < BigInt(available) ? Number(declaredLength.toBigInt()) : available;
  return Buffer.concat(payload.map(f => f.toBuffer().subarray(1))).subarray(0, byteLength);
}
