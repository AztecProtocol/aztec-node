import { CONTRACT_CLASS_LOG_HEADER_LENGTH, CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE } from '@aztec-labs/constants';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { bufferFromFields } from '@aztec-labs/stdlib/abi';
import type { ContractClassPublic, ContractClassPublicWithCommitment } from '@aztec-labs/stdlib/contract';
import { computeContractClassLogPayloadDigest } from '@aztec-labs/stdlib/hash';
import type { ContractClassLog } from '@aztec-labs/stdlib/logs';

import { ProtocolContractAddress } from '../protocol_contract_data.js';

/** Event emitted from the ContractClassRegistry. */
export class ContractClassPublishedEvent {
  constructor(
    public readonly contractClassId: Fr,
    public readonly version: number,
    public readonly artifactHash: Fr,
    public readonly privateFunctionsRoot: Fr,
    public readonly packedPublicBytecode: Buffer,
    /** The digest of the log's payload as published, which the class id commits to. */
    public readonly publicBytecodeCommitment: Fr,
  ) {}

  static isContractClassPublishedEvent(log: ContractClassLog) {
    return (
      log.contractAddress.equals(ProtocolContractAddress.ContractClassRegistry) &&
      log.fields.fields[0].toBigInt() === CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE
    );
  }

  /**
   * Parses the event from a log of the ContractClassRegistry. Every log parses: the bytecode is decoded from the
   * payload as published, its declared length cut to the bytes the payload carries.
   */
  static fromLog(log: ContractClassLog) {
    // See how the log is serialized in `noir-projects/fnd/noir-contracts/contracts/protocol/contract_class_registry_contract/src/events/class_published.nr`.
    const [, contractClassId, version, artifactHash, privateFunctionsRoot] = log.fields.fields;
    const payload = log.fields.fields.slice(CONTRACT_CLASS_LOG_HEADER_LENGTH, log.emittedLength);

    return new ContractClassPublishedEvent(
      contractClassId,
      version.toNumberUnsafe(),
      artifactHash,
      privateFunctionsRoot,
      bufferFromFields(payload),
      computeContractClassLogPayloadDigest(payload),
    );
  }

  /** Converts the event to a contract class, without its bytecode commitment. */
  toContractClassPublic(): ContractClassPublic {
    return {
      id: this.contractClassId,
      artifactHash: this.artifactHash,
      packedBytecode: this.packedPublicBytecode,
      privateFunctionsRoot: this.privateFunctionsRoot,
      version: this.version as 1,
    };
  }

  /** Converts the event to a contract class with its bytecode commitment. */
  toContractClassPublicWithBytecodeCommitment(): ContractClassPublicWithCommitment {
    return { ...this.toContractClassPublic(), publicBytecodeCommitment: this.publicBytecodeCommitment };
  }

  public static extractContractClassEvents(logs: ContractClassLog[]): ContractClassPublishedEvent[] {
    return logs
      .filter((log: ContractClassLog) => ContractClassPublishedEvent.isContractClassPublishedEvent(log))
      .map((log: ContractClassLog) => ContractClassPublishedEvent.fromLog(log));
  }
}
