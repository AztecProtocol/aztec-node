import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { bufferSchemaFor } from '@aztec-labs/foundation/schemas';
import { BufferReader, bigintToUInt64BE, serializeToBuffer } from '@aztec-labs/foundation/serialize';

/** The input of the zkVM epoch program and the digest the program must commit to when it runs on it. */
export class EpochZkvmProofInputs {
  constructor(
    /** The bytes the epoch input builder wrote. */
    public readonly input: Buffer,
    /** The digest L1 rebuilds from the epoch's submission. */
    public readonly expectedDigest: Buffer32,
  ) {}

  toBuffer(): Buffer {
    return serializeToBuffer(this.expectedDigest, this.input);
  }

  static fromBuffer(buffer: Buffer | BufferReader): EpochZkvmProofInputs {
    const reader = BufferReader.asReader(buffer);
    const expectedDigest = Buffer32.fromBuffer(reader);
    return new EpochZkvmProofInputs(reader.readToEnd(), expectedDigest);
  }

  toJSON() {
    return this.toBuffer();
  }

  static get schema() {
    return bufferSchemaFor(EpochZkvmProofInputs);
  }
}

/** What running the zkVM epoch program produced. */
export class EpochZkvmProofResult {
  constructor(
    /** The proof bytes L1's verifier receives. */
    public readonly proof: Buffer,
    /** The digest the program committed to. */
    public readonly digest: Buffer32,
    /** The number of zkVM steps the program took. */
    public readonly steps: number,
  ) {}

  toBuffer(): Buffer {
    return serializeToBuffer(this.digest, bigintToUInt64BE(BigInt(this.steps)), this.proof);
  }

  static fromBuffer(buffer: Buffer | BufferReader): EpochZkvmProofResult {
    const reader = BufferReader.asReader(buffer);
    const digest = Buffer32.fromBuffer(reader);
    const steps = Number(reader.readUInt64());
    return new EpochZkvmProofResult(reader.readToEnd(), digest, steps);
  }

  toJSON() {
    return this.toBuffer();
  }

  static get schema() {
    return bufferSchemaFor(EpochZkvmProofResult);
  }
}
