import { blake3 as nobleBlake3 } from '@noble/hashes/blake3';
import { Buffer } from 'buffer';

/** Plain BLAKE3 (32-byte output). */
export function blake3(data: Uint8Array): Buffer {
  return Buffer.from(nobleBlake3(data));
}

/** BLAKE3 keyed_hash mode with a 32-byte key (32-byte output). */
export function blake3Keyed(key: Uint8Array, data: Uint8Array): Buffer {
  if (key.length !== 32) {
    throw new Error(`BLAKE3 key must be 32 bytes, got ${key.length}`);
  }
  // noble copies the key with `.slice()`, which on a Node Buffer is a view, and wipes its copy after hashing: pass a
  // fresh Uint8Array so the caller's key survives.
  return Buffer.from(nobleBlake3(data, { key: new Uint8Array(key) }));
}

/** BLAKE3 derive_key(context, keyMaterial) (32-byte output). */
export function blake3DeriveKey(context: string, keyMaterial: Uint8Array = new Uint8Array(0)): Buffer {
  return Buffer.from(nobleBlake3(keyMaterial, { context: new TextEncoder().encode(context) }));
}
