import { Buffer } from 'buffer';

import {
  BLAKE3_FLAGS,
  BLAKE3_IV,
  blake3,
  blake3Compress,
  blake3CvBytes,
  blake3DeriveKey,
  blake3KeyWords,
  blake3Keyed,
} from './index.js';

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

  describe('compress', () => {
    const { CHUNK_START, CHUNK_END, ROOT, KEYED_HASH } = BLAKE3_FLAGS;
    const block = Uint8Array.from({ length: 64 }, (_, i) => i);

    // Vectors from leanVM-bake aztec_tx/b3.py `compress` (the VM opcode's reference).
    it('matches fixed vectors (counter low and high words)', () => {
      expect(blake3CvBytes(blake3Compress(BLAKE3_IV, block, 5, 64, CHUNK_START)).toString('hex')).toBe(
        '222eed1ba548292debc8153533497788a37c62f039ebbdda9649284b03af5535',
      );
      expect(
        blake3CvBytes(blake3Compress(BLAKE3_IV, block, (1n << 32n) + 7n, 64, CHUNK_START | CHUNK_END)).toString('hex'),
      ).toBe('f38331d3092c22d0558407a7b2611c68d9881c5d792398e92011d9d2bfcf131b');
    });

    it('is the root of a one-block hash', () => {
      const msg = Buffer.from('abc');
      const flags = CHUNK_START | CHUNK_END | ROOT;
      expect(blake3CvBytes(blake3Compress(BLAKE3_IV, msg, 0, msg.length, flags))).toEqual(blake3(msg));
      const key = Uint8Array.from({ length: 32 }, (_, i) => 32 + i);
      const keyed = blake3CvBytes(blake3Compress(blake3KeyWords(key), msg, 0, msg.length, flags | KEYED_HASH));
      expect(keyed.toString('hex')).toBe('768e5224e221766c35f16b73ed98c19c12c9055474c9cfa6879367affe6e530e');
      expect(keyed).toEqual(blake3Keyed(key, msg));
    });

    it('refuses malformed inputs', () => {
      expect(() => blake3Compress(BLAKE3_IV.slice(0, 7), block, 0, 64, 0)).toThrow();
      expect(() => blake3Compress(BLAKE3_IV, new Uint8Array(65), 0, 64, 0)).toThrow();
      expect(() => blake3Compress(BLAKE3_IV, block, 1n << 64n, 64, 0)).toThrow();
    });
  });
});
