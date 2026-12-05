import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { bufferSchemaFor } from '@aztec-labs/foundation/schemas';
import {
  BufferReader,
  bigintToUInt64BE,
  numToUInt8,
  numToUInt32BE,
  serializeToBuffer,
} from '@aztec-labs/foundation/serialize';

/**
 * A transaction's statement in the epoch aggregate: its client program's kind (an index into the aggregator's program
 * library) and its statement digest `D`. The aggregate's public output `L_n` chains these in epoch order.
 */
export class LeanVmTxStatement {
  constructor(
    /** The client program kind (0 private, 1 public in the epoch-72 library). */
    public readonly kind: number,
    /** The statement digest `D` the client proof publishes. */
    public readonly digest: Buffer32,
  ) {
    if (!Number.isInteger(kind) || kind < 0 || kind > 255) {
      throw new Error(`A leanVM client kind is a byte, got ${kind}`);
    }
  }

  toBuffer(): Buffer {
    return serializeToBuffer(numToUInt8(this.kind), this.digest);
  }

  static fromBuffer(buffer: Buffer | BufferReader): LeanVmTxStatement {
    const reader = BufferReader.asReader(buffer);
    return new LeanVmTxStatement(reader.readUInt8(), Buffer32.fromBuffer(reader));
  }

  equals(other: LeanVmTxStatement): boolean {
    return this.kind === other.kind && this.digest.equals(other.digest);
  }
}

/** A transaction's leanVM client proof: its statement and the raw VM proof (`verifier::Proof::to_bytes`). */
export class LeanVmClientProof {
  constructor(
    public readonly statement: LeanVmTxStatement,
    public readonly proof: Buffer,
  ) {}

  toBuffer(): Buffer {
    return serializeToBuffer(this.statement, numToUInt32BE(this.proof.length), this.proof);
  }

  static fromBuffer(buffer: Buffer | BufferReader): LeanVmClientProof {
    const reader = BufferReader.asReader(buffer);
    return new LeanVmClientProof(LeanVmTxStatement.fromBuffer(reader), reader.readBuffer());
  }
}

const CLIENTS = 0;
const MERGES = 1;

/**
 * One 2-to-1 merge of the epoch aggregate's canonical tree (`leanvm-aggregator merge`). Either one or two client proofs
 * (a level-1 node), with the statements of every transaction of the epoch before them (their chain is the merge's
 * `acc_in`), or two merge proofs of the level below, as the node files the aggregator wrote.
 */
export class LeanVmMergeInputs {
  private constructor(
    public readonly clients: LeanVmClientProof[],
    public readonly prefix: LeanVmTxStatement[],
    public readonly merges: Buffer[],
  ) {}

  static ofClients(clients: LeanVmClientProof[], prefix: LeanVmTxStatement[]): LeanVmMergeInputs {
    if (clients.length < 1 || clients.length > 2) {
      throw new Error(`A level-1 merge takes one or two client proofs, got ${clients.length}`);
    }
    return new LeanVmMergeInputs(clients, prefix, []);
  }

  static ofMerges(left: Buffer, right: Buffer): LeanVmMergeInputs {
    return new LeanVmMergeInputs([], [], [left, right]);
  }

  get isLeaf(): boolean {
    return this.clients.length > 0;
  }

  toBuffer(): Buffer {
    if (this.isLeaf) {
      return serializeToBuffer(
        numToUInt8(CLIENTS),
        numToUInt32BE(this.clients.length),
        ...this.clients,
        numToUInt32BE(this.prefix.length),
        ...this.prefix,
      );
    }
    return serializeToBuffer(numToUInt8(MERGES), ...this.merges.flatMap(m => [numToUInt32BE(m.length), m]));
  }

  static fromBuffer(buffer: Buffer | BufferReader): LeanVmMergeInputs {
    const reader = BufferReader.asReader(buffer);
    const tag = reader.readUInt8();
    if (tag === CLIENTS) {
      const clients = Array.from({ length: reader.readNumber() }, () => LeanVmClientProof.fromBuffer(reader));
      const prefix = Array.from({ length: reader.readNumber() }, () => LeanVmTxStatement.fromBuffer(reader));
      return LeanVmMergeInputs.ofClients(clients, prefix);
    }
    if (tag === MERGES) {
      return LeanVmMergeInputs.ofMerges(reader.readBuffer(), reader.readBuffer());
    }
    throw new Error(`Unknown leanVM merge input tag ${tag}`);
  }

  toJSON() {
    return this.toBuffer();
  }

  static get schema() {
    return bufferSchemaFor(LeanVmMergeInputs);
  }
}

/** What one merge produced: the node file (claims and proof) and the chain pair `(L_in, L_out)` it publishes. */
export class LeanVmMergeResult {
  constructor(
    /** `leanvm-aggregator`'s node file: `[u64 LE claims length][claims][AggregateProof::to_bytes]`. */
    public readonly node: Buffer,
    /** The chain before the node's first transaction (zero for a node starting the epoch). */
    public readonly chainIn: Buffer32,
    /** The chain after its last transaction. */
    public readonly chainOut: Buffer32,
    /** The merge program's cycles. */
    public readonly cycles: number,
  ) {}

  /** The aggregate proof alone (`AggregateProof::to_bytes`): what the epoch program's tail holds for a root. */
  aggregateProof(): Buffer {
    if (this.node.length < 8) {
      throw new Error('A leanVM node file is at least 8 bytes');
    }
    const claimsLength = Number(this.node.readBigUInt64LE(0));
    if (8 + claimsLength > this.node.length) {
      throw new Error('A leanVM node file shorter than its claims');
    }
    return this.node.subarray(8 + claimsLength);
  }

  toBuffer(): Buffer {
    return serializeToBuffer(this.chainIn, this.chainOut, bigintToUInt64BE(BigInt(this.cycles)), this.node);
  }

  static fromBuffer(buffer: Buffer | BufferReader): LeanVmMergeResult {
    const reader = BufferReader.asReader(buffer);
    const chainIn = Buffer32.fromBuffer(reader);
    const chainOut = Buffer32.fromBuffer(reader);
    const cycles = Number(reader.readUInt64());
    return new LeanVmMergeResult(reader.readToEnd(), chainIn, chainOut, cycles);
  }

  toJSON() {
    return this.toBuffer();
  }

  static get schema() {
    return bufferSchemaFor(LeanVmMergeResult);
  }
}

/**
 * STUB until the transaction format carries the leanVM client proof (owned by the tx-format work, plan node N1): a
 * transaction that has one exposes it as `leanVmClientProof`. Every caller reads it through this accessor, so the
 * field can move without touching them.
 */
export interface WithLeanVmClientProof {
  leanVmClientProof?: LeanVmClientProof;
}

/** The transaction's leanVM client proof, if it carries one (see `WithLeanVmClientProof`). */
export function getLeanVmClientProof(tx: object): LeanVmClientProof | undefined {
  const proof = (tx as WithLeanVmClientProof).leanVmClientProof;
  return proof instanceof LeanVmClientProof ? proof : undefined;
}
