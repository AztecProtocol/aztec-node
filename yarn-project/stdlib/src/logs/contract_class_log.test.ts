import { CONTRACT_CLASS_LOG_SIZE_IN_FIELDS } from '@aztec-labs/constants';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { Buffer } from 'buffer';

import { bufferAsFields } from '../abi/buffer.js';
import { AztecAddress } from '../aztec-address/index.js';
import { ContractClassLog, ContractClassLogFields } from './contract_class_log.js';

describe('ContractClassLog', () => {
  let log: ContractClassLog;

  beforeAll(async () => {
    log = await ContractClassLog.random();
  });

  it('serializes to buffer and deserializes it back', () => {
    const buffer = log.toBuffer();
    const res = ContractClassLog.fromBuffer(buffer);
    expect(res).toEqual(log);
  });

  it('convert to and from json', () => {
    const parsed = ContractClassLog.schema.parse(JSON.parse(jsonStringify(log)));
    expect(parsed).toEqual(log);
  });

  describe('hash', () => {
    const header = ['0x1234', '0x5678', '0x1', '0xabc', '0xdef'].map(h => Fr.fromHexString(h));
    const payload = bufferAsFields(Buffer.from(times(300, i => (7 * i + 3) % 256)));
    const emittedFields = [...header, ...payload];

    const makeLog = (fields: Fr[], emittedLength: number) =>
      new ContractClassLog(
        AztecAddress.fromFieldUnsafe(Fr.ONE),
        ContractClassLogFields.fromEmittedFields(fields),
        emittedLength,
      );

    it('hashes the test vector shared with Noir, C++ and Rust', async () => {
      expect(payload).toHaveLength(11);
      expect(await makeLog(emittedFields, emittedFields.length).hash()).toEqual(
        Fr.fromHexString('0x0d41c56a68bffc8d8de53b75ffd86f3f2d4e7408f823aad6afca7dc4600803d5'),
      );
    });

    it('covers the trailing zero fields of the payload up to the emitted length', async () => {
      const withTrailingZero = [...emittedFields, Fr.ZERO];
      const hash = await makeLog(withTrailingZero, emittedFields.length).hash();
      const hashWithTrailingZero = await makeLog(withTrailingZero, withTrailingZero.length).hash();
      expect(hashWithTrailingZero).not.toEqual(hash);
    });

    it('changes with a header field and with a payload field', async () => {
      const hash = await makeLog(emittedFields, emittedFields.length).hash();
      for (const index of [0, header.length - 1, header.length, emittedFields.length - 1]) {
        const changed = [...emittedFields];
        changed[index] = changed[index].add(Fr.ONE);
        expect(await makeLog(changed, emittedFields.length).hash()).not.toEqual(hash);
      }
    });
  });

  it('number of emitted blob fields is correct', () => {
    const smallLogFields = [new Fr(1), new Fr(2), new Fr(3)];
    const smallLog = new ContractClassLog(
      AztecAddress.fromFieldUnsafe(Fr.ONE),
      ContractClassLogFields.fromEmittedFields(smallLogFields),
      smallLogFields.length,
    );
    expect(smallLog.toBlobFields().length).toEqual(smallLogFields.length + 1 /* contract address */);

    const largeLogFields = times(CONTRACT_CLASS_LOG_SIZE_IN_FIELDS - smallLogFields.length, () => Fr.random());
    const largeLog = new ContractClassLog(
      AztecAddress.fromFieldUnsafe(Fr.ONE),
      ContractClassLogFields.fromEmittedFields(largeLogFields),
      largeLogFields.length,
    );
    expect(largeLog.toBlobFields().length).toEqual(largeLogFields.length + 1 /* contract address */);
  });
});
