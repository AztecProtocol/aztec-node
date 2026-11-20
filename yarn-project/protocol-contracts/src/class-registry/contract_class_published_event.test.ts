import {
  CONTRACT_CLASS_LOG_SIZE_IN_FIELDS,
  CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE,
  MAX_PACKED_PUBLIC_BYTECODE_SIZE_IN_FIELDS,
} from '@aztec-labs/constants';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { setupCustomSnapshotSerializers } from '@aztec-labs/foundation/testing';
import { bufferAsFields } from '@aztec-labs/stdlib/abi';
import { computePublicBytecodeCommitment } from '@aztec-labs/stdlib/contract';
import { computeContractClassLogPayloadDigest } from '@aztec-labs/stdlib/hash';
import { ContractClassLog, ContractClassLogFields } from '@aztec-labs/stdlib/logs';
import { Buffer } from 'buffer';

import { ProtocolContractAddress } from '../protocol_contract_data.js';
import { getSampleContractClassPublishedEventPayload } from '../tests/fixtures.js';
import { ContractClassPublishedEvent } from './contract_class_published_event.js';

/** Builds a ContractClassPublished log that publishes exactly `payload` after its header. */
function buildPublicationLog(payload: Fr[]): ContractClassLog {
  const emittedFields = [
    new Fr(CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE),
    Fr.random(), // contractClassId
    new Fr(1), // version
    Fr.random(), // artifactHash
    Fr.random(), // privateFunctionsRoot
    ...payload,
  ];
  return new ContractClassLog(
    ProtocolContractAddress.ContractClassRegistry,
    ContractClassLogFields.fromEmittedFields(emittedFields),
    emittedFields.length,
  );
}

describe('ContractClassPublishedEvent', () => {
  beforeAll(() => setupCustomSnapshotSerializers(expect));

  it('parses an event as emitted by the ContractClassRegistry', () => {
    const log = ContractClassLog.fromBuffer(getSampleContractClassPublishedEventPayload());
    expect(ContractClassPublishedEvent.isContractClassPublishedEvent(log)).toBe(true);

    const event = ContractClassPublishedEvent.fromLog(log);

    // See ./__snapshots__/README.md for how to update the snapshot.
    expect(event).toMatchSnapshot();
  });

  it('gives back the bytecode of a canonical payload, with its commitment', () => {
    const bytecode = Buffer.from('aabbccdd'.repeat(20), 'hex');
    const event = ContractClassPublishedEvent.fromLog(buildPublicationLog(bufferAsFields(bytecode)));

    expect(event.packedPublicBytecode).toEqual(bytecode);
    expect(event.publicBytecodeCommitment).toEqual(computePublicBytecodeCommitment(bytecode));
  });

  it('gives back the bytecode of a canonical payload whose last packed field is zero', () => {
    const bytecode = Buffer.concat([Buffer.from('aabbccdd', 'hex'), Buffer.alloc(40)]);
    const payload = bufferAsFields(bytecode);
    expect(payload.at(-1)).toEqual(Fr.ZERO);

    const event = ContractClassPublishedEvent.fromLog(buildPublicationLog(payload));

    expect(event.packedPublicBytecode).toEqual(bytecode);
    expect(event.publicBytecodeCommitment).toEqual(computePublicBytecodeCommitment(bytecode));
  });

  it('gives back the empty bytecode', () => {
    const event = ContractClassPublishedEvent.fromLog(buildPublicationLog(bufferAsFields(Buffer.alloc(0))));

    expect(event.packedPublicBytecode).toEqual(Buffer.alloc(0));
    expect(event.publicBytecodeCommitment).toEqual(computePublicBytecodeCommitment(Buffer.alloc(0)));
  });

  it('cuts a declared bytecode length above the published bytes, and commits to the payload as published', () => {
    const chunk = Fr.fromBuffer(Buffer.from('00' + 'ab'.repeat(31), 'hex'));
    const payload = [new Fr(Fr.MODULUS - 1n), chunk, chunk];

    const event = ContractClassPublishedEvent.fromLog(buildPublicationLog(payload));

    expect(event.packedPublicBytecode).toEqual(Buffer.from('ab'.repeat(62), 'hex'));
    expect(event.publicBytecodeCommitment).toEqual(computeContractClassLogPayloadDigest(payload));
  });

  it('decodes no bytecode from an empty payload', () => {
    const event = ContractClassPublishedEvent.fromLog(buildPublicationLog([]));

    expect(event.packedPublicBytecode).toEqual(Buffer.alloc(0));
    expect(event.publicBytecodeCommitment).toEqual(computeContractClassLogPayloadDigest([]));
  });

  it('fits a max-size public bytecode within CONTRACT_CLASS_LOG_SIZE_IN_FIELDS', () => {
    // The max bytecode in bytes is (MAX_PACKED_PUBLIC_BYTECODE_SIZE_IN_FIELDS - 1) * 31,
    // since one field is used for the length prefix.
    const maxBytecodeBytes = (MAX_PACKED_PUBLIC_BYTECODE_SIZE_IN_FIELDS - 1) * 31;
    const maxBytecode = Buffer.alloc(maxBytecodeBytes, 0xab);

    const payload = bufferAsFields(maxBytecode);
    expect(payload).toHaveLength(MAX_PACKED_PUBLIC_BYTECODE_SIZE_IN_FIELDS);

    const log = buildPublicationLog(payload);
    expect(log.emittedLength).toBeLessThanOrEqual(CONTRACT_CLASS_LOG_SIZE_IN_FIELDS);
    expect(ContractClassPublishedEvent.isContractClassPublishedEvent(log)).toBe(true);

    const event = ContractClassPublishedEvent.fromLog(log);
    expect(event.packedPublicBytecode).toEqual(maxBytecode);
  });
});
