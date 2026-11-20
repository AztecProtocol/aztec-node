import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';

import { bufferAsFields, bufferFromFields } from './buffer.js';

describe('buffer', () => {
  it('converts buffer back and forth from fields', () => {
    const buffer = Buffer.from('1234567890abcdef'.repeat(10), 'hex');
    const fields = bufferAsFields(buffer, 20);
    expect(bufferFromFields(fields).toString('hex')).toEqual(buffer.toString('hex'));
  });

  it('throws if max length is exceeded', () => {
    const buffer = Buffer.from('1234567890abcdef'.repeat(10), 'hex');
    expect(() => bufferAsFields(buffer, 3)).toThrow(/exceeds maximum size/);
  });

  it('adds no zero-fields without a target length', () => {
    const buffer = Buffer.from('ab'.repeat(32), 'hex');
    const fields = bufferAsFields(buffer);
    expect(fields).toEqual([
      new Fr(32),
      Fr.fromHexString('0x' + 'ab'.repeat(31)),
      Fr.fromHexString('0xab' + '00'.repeat(30)),
    ]);
    expect(bufferAsFields(Buffer.alloc(0))).toEqual([Fr.ZERO]);
  });

  it('cuts a declared length above the bytes the fields carry', () => {
    const fields = [new Fr(93), Fr.fromBuffer(Buffer.from('00' + 'ab'.repeat(31), 'hex'))];
    expect(bufferFromFields(fields)).toEqual(Buffer.from('ab'.repeat(31), 'hex'));
  });

  it('cuts a declared length as large as a field', () => {
    const fields = [new Fr(Fr.MODULUS - 1n), Fr.fromBuffer(Buffer.from('00' + 'ab'.repeat(31), 'hex'))];
    expect(bufferFromFields(fields)).toEqual(Buffer.from('ab'.repeat(31), 'hex'));
  });

  it('ignores the bytes after the declared length and the top byte of each field', () => {
    const fields = [new Fr(2), Fr.fromBuffer(Buffer.from('20' + 'ab'.repeat(31), 'hex')), Fr.ONE];
    expect(bufferFromFields(fields)).toEqual(Buffer.from('abab', 'hex'));
  });

  it('decodes a declared length with no fields after it to an empty buffer', () => {
    expect(bufferFromFields([new Fr(10)])).toEqual(Buffer.alloc(0));
  });

  it('returns exact buffer when payload matches declared length', () => {
    const buffer = Buffer.from('ff'.repeat(31), 'hex'); // exactly 1 field of payload
    const fields = bufferAsFields(buffer, 5);
    const result = bufferFromFields(fields);
    expect(result.length).toBe(31);
    expect(result.toString('hex')).toEqual(buffer.toString('hex'));
  });

  it('returns an empty buffer for an empty field array', () => {
    const result = bufferFromFields([]);
    expect(result.length).toBe(0);
  });
});
