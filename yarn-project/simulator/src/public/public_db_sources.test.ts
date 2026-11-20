import { CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE } from '@aztec-labs/constants';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { ProtocolContractAddress } from '@aztec-labs/protocol-contracts';
import { bufferAsFields } from '@aztec-labs/stdlib/abi';
import {
  type ContractDataSource,
  ContractDeploymentData,
  computePublicBytecodeCommitment,
} from '@aztec-labs/stdlib/contract';
import { computeContractClassLogPayloadDigest } from '@aztec-labs/stdlib/hash';
import { ContractClassLog, ContractClassLogFields } from '@aztec-labs/stdlib/logs';
import { Buffer } from 'buffer';
import { mock } from 'jest-mock-extended';

import { PublicContractsDB } from './public_db_sources.js';

describe('PublicContractsDB', () => {
  let db: PublicContractsDB;

  /** Adds the class that a ContractClassPublished log publishing `payload` declares, and returns its id. */
  const publishClass = (payload: Fr[]) => {
    const classId = Fr.random();
    const fields = [new Fr(CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE), classId, new Fr(1), Fr.random(), Fr.random()];
    const emittedFields = [...fields, ...payload];
    const log = new ContractClassLog(
      ProtocolContractAddress.ContractClassRegistry,
      ContractClassLogFields.fromEmittedFields(emittedFields),
      emittedFields.length,
    );
    db.addContractsFromLogs(new ContractDeploymentData([log], []));
    return classId;
  };

  beforeEach(() => {
    db = new PublicContractsDB(mock<ContractDataSource>());
  });

  it('gives a published class the commitment of its bytecode', async () => {
    const bytecode = Buffer.from('aabbccdd'.repeat(10), 'hex');
    const classId = publishClass(bufferAsFields(bytecode));

    expect((await db.getContractClass(classId))?.packedBytecode).toEqual(bytecode);
    expect(await db.getBytecodeCommitment(classId)).toEqual(computePublicBytecodeCommitment(bytecode));
  });

  it('gives a class published with a non-canonical payload the digest of the payload as published', async () => {
    const chunk = Fr.fromBuffer(Buffer.from('20' + 'ab'.repeat(31), 'hex'));
    const payload = [new Fr(1000), chunk];
    const classId = publishClass(payload);

    expect((await db.getContractClass(classId))?.packedBytecode).toEqual(Buffer.from('ab'.repeat(31), 'hex'));
    expect(await db.getBytecodeCommitment(classId)).toEqual(computeContractClassLogPayloadDigest(payload));
  });
});
