import { Buffer } from 'buffer';

import { blake3, blake3DeriveKey, blake3Keyed } from './index.js';

describe('blake3', () => {
  it('matches the BLAKE3 test vector for the empty input', () => {
    expect(blake3(new Uint8Array(0)).toString('hex')).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
    );
  });

  it('leaves a Buffer key intact across calls', () => {
    const key = blake3DeriveKey('aztec test context');
    const before = Buffer.from(key);
    const first = blake3Keyed(key, Buffer.from('abc'));
    expect(key).toEqual(before);
    expect(blake3Keyed(key, Buffer.from('abc'))).toEqual(first);
  });
});
