import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { bufferSchemaFor } from '@aztec-labs/foundation/schemas';
import { BufferReader, BufferSink } from '@aztec-labs/foundation/serialize';
import { Buffer } from 'buffer';

/** Wire version of {@link LeanVmTxProof}. 0 is the empty placeholder. */
export const LEANVM_TX_PROOF_VERSION = 1;
/** Largest proof a node takes (a heavy zero-knowledge tx proof is ~0.4 MB). Matches leanVM-bake `node_verifier`. */
export const LEANVM_MAX_PROOF_BYTES = 1 << 20;
/** Largest tx statement a node takes (a full v3 statement, every group at its cap, is ~85 KB). Matches leanVM-bake
 * `node_verifier::MAX_STATEMENT_BYTES`. */
export const LEANVM_MAX_STATEMENT_BYTES = 128 << 10;

/**
 * A leanVM client proof for a tx (integration plan N1).
 *
 * - `programId`: which tx program the proof is of (its Fiat-Shamir IV, a hash of its bytecode). The node only takes
 *   programs it was configured with.
 * - `sizeClass`: the proof's size class (`verifier::zk_class` id, 1 = c20, 2 = c21). Proofs of a class pad to the same
 *   shape; the verifier checks the proof announces an allowed class.
 * - `statement`: the TxStatement v1a encoding (16-byte little-endian cells: head, then effects). The node recomputes
 *   the statement digest D from these bytes and verifies the proof against D, then checks the statement agrees with
 *   the tx's public inputs (`statementMatchesKernel`).
 * - `proof`: the leanVM proof bytes.
 *
 * Wire: u8 version, u8 sizeClass, 32 bytes programId, u32 statement length, statement, u32 proof length, proof.
 */
export class LeanVmTxProof {
  constructor(
    public readonly version: number,
    public readonly sizeClass: number,
    public readonly programId: Buffer,
    public readonly statement: Buffer,
    public readonly proof: Buffer,
  ) {
    if (programId.length !== 32) {
      throw new Error(`LeanVmTxProof programId must be 32 bytes, got ${programId.length}`);
    }
    if (statement.length > LEANVM_MAX_STATEMENT_BYTES || proof.length > LEANVM_MAX_PROOF_BYTES) {
      throw new Error(`LeanVmTxProof too large: statement ${statement.length} B, proof ${proof.length} B`);
    }
  }

  static empty(): LeanVmTxProof {
    return new LeanVmTxProof(0, 0, Buffer.alloc(32), Buffer.alloc(0), Buffer.alloc(0));
  }

  isEmpty(): boolean {
    return this.version === 0 && this.proof.length === 0;
  }

  /** Random bytes of a realistic size, for tests that only move txs around. */
  static random(proofBytes = 300_000): LeanVmTxProof {
    return new LeanVmTxProof(
      LEANVM_TX_PROOF_VERSION,
      1,
      randomBytes(32),
      randomBytes(16 * 70),
      randomBytes(proofBytes),
    );
  }

  static get schema() {
    return bufferSchemaFor(LeanVmTxProof);
  }

  toJSON() {
    return this.toBuffer();
  }

  /** Serialized size in bytes. */
  getSize(): number {
    return 1 + 1 + 32 + 4 + this.statement.length + 4 + this.proof.length;
  }

  toBuffer(): Buffer;
  toBuffer(sink: BufferSink): void;
  toBuffer(sink?: BufferSink): Buffer | void {
    if (!sink) {
      return BufferSink.serialize(this, this.getSize());
    }
    sink.writeUInt8(this.version);
    sink.writeUInt8(this.sizeClass);
    sink.writeBytes(this.programId);
    sink.writeNumber(this.statement.length);
    sink.writeBytes(this.statement);
    sink.writeNumber(this.proof.length);
    sink.writeBytes(this.proof);
  }

  static fromBuffer(buffer: Buffer | BufferReader): LeanVmTxProof {
    const reader = BufferReader.asReader(buffer);
    const version = reader.readUInt8();
    if (version !== 0 && version !== LEANVM_TX_PROOF_VERSION) {
      throw new Error(`Unsupported LeanVmTxProof version ${version}`);
    }
    const sizeClass = reader.readUInt8();
    const programId = reader.readBytes(32);
    const statementLength = reader.readNumber();
    if (statementLength > LEANVM_MAX_STATEMENT_BYTES) {
      throw new Error(`LeanVmTxProof statement too large: ${statementLength} B`);
    }
    const statement = reader.readBytes(statementLength);
    const proofLength = reader.readNumber();
    if (proofLength > LEANVM_MAX_PROOF_BYTES) {
      throw new Error(`LeanVmTxProof proof too large: ${proofLength} B`);
    }
    const proof = reader.readBytes(proofLength);
    return new LeanVmTxProof(version, sizeClass, programId, statement, proof);
  }

  equals(other: LeanVmTxProof): boolean {
    return (
      this.version === other.version &&
      this.sizeClass === other.sizeClass &&
      this.programId.equals(other.programId) &&
      this.statement.equals(other.statement) &&
      this.proof.equals(other.proof)
    );
  }
}
