import { times } from '@aztec-labs/foundation/collection';
import { pq1frHash } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { ml_kem768 as mlKem768 } from '@noble/post-quantum/ml-kem.js';
import { Buffer } from 'buffer';

import { bufferFromFieldChunks, bufferToFieldChunks } from '../abi/buffer.js';
import type { AztecAddress } from '../aztec-address/index.js';
import { PostQuantumPublicKey } from '../keys/post_quantum_public_key.js';

/**
 * pq1-fr notes v1: the post-quantum note scheme under `AZTEC_PROTOCOL_HASH=pq1fr` (leanVM-bake
 * `docs/integration/pq1fr-notes.md`, reference `aztec_tx/pqnotes_fr.py`, aztec-nr `messages/encryption/pq1_notes.nr`).
 *
 * Handshake: `(K, ct) = ML-KEM-768.Encaps(ek)`, `H_ct = H_PQ_CT(ct as 36 Fields)`,
 * `S = H_PQ_PAIR(K_lo, K_hi, H_ct, recipient)`, `S_app = H_PQ_APP(S, app)`.
 * Handshake logs: 3 logs of `[j, H_ct, 13 ct Fields]`, each word masked with handshake keystream (`PQ_HS_KS`) word
 * `15j + i` under `H_PQ_HS_MASK(recipient)`; log `j` is tagged with `H_PQ_HS_TAG(recipient, j)` (raw, before
 * `computeLogTag`); the registry pushes the nullifier `H_PQ_HS_NULLIFIER(S)`.
 * Message: `[salt, c_0..c_12, mac]`, `k = H_PQ_KEY(secret, salt)`, `c_j = w_j + ks_j`,
 * `mac = H_PQ_MAC(k, c..) + ks_13` (the keystream word after `c_12`, so the published mac is near-uniform mod r).
 */
export const PQ1FR_MLKEM_CIPHERTEXT_BYTES = 1088;
export const PQ1FR_MLKEM_CIPHERTEXT_FIELDS = 36;
export const PQ1FR_MESSAGE_WORDS = 13;
export const PQ1FR_MESSAGE_PLAINTEXT_LEN = 12;
export const PQ1FR_MESSAGE_CIPHERTEXT_LEN = 15;
const TWO_POW_128 = 1n << 128n;

/** The ML-KEM shared key's two 16-byte halves, each read little-endian. */
export function pq1frKeyHalves(k: Uint8Array): [Fr, Fr] {
  if (k.length !== 32) {
    throw new Error(`An ML-KEM-768 shared key is 32 bytes, got ${k.length}`);
  }
  const le = (b: Uint8Array) => new Fr(BigInt('0x' + (Buffer.from(b).reverse().toString('hex') || '0')));
  return [le(k.subarray(0, 16)), le(k.subarray(16, 32))];
}

/** An ML-KEM-768 ciphertext as the 36 Fields aztec-nr carries (31-byte chunks). */
export function pq1frCiphertextToFields(ct: Uint8Array): Fr[] {
  if (ct.length !== PQ1FR_MLKEM_CIPHERTEXT_BYTES) {
    throw new Error(`An ML-KEM-768 ciphertext is ${PQ1FR_MLKEM_CIPHERTEXT_BYTES} bytes, got ${ct.length}`);
  }
  return bufferToFieldChunks(Buffer.from(ct));
}

/** Decodes {@link pq1frCiphertextToFields}; throws on a non-canonical encoding. */
export function pq1frCiphertextFromFields(fields: Fr[]): Buffer {
  if (fields.length !== PQ1FR_MLKEM_CIPHERTEXT_FIELDS) {
    throw new Error(`An ML-KEM-768 ciphertext is ${PQ1FR_MLKEM_CIPHERTEXT_FIELDS} Fields, got ${fields.length}`);
  }
  const ct = bufferFromFieldChunks(fields).subarray(0, PQ1FR_MLKEM_CIPHERTEXT_BYTES);
  if (pq1frCiphertextToFields(ct).some((f, i) => !f.equals(fields[i]))) {
    throw new Error('Non-canonical ML-KEM-768 ciphertext encoding');
  }
  return ct;
}

export function pq1frCiphertextHash(ctFields: Fr[]): Fr {
  return pq1frHash('PQ_CT', ctFields);
}

export function pq1frPairSecret(k: Uint8Array, hCt: Fr, recipient: AztecAddress): Fr {
  const [lo, hi] = pq1frKeyHalves(k);
  return pq1frHash('PQ_PAIR', [lo, hi, hCt, recipient]);
}

export function pq1frAppSecret(s: Fr, app: AztecAddress): Fr {
  return pq1frHash('PQ_APP', [s, app]);
}

/**
 * The sender side of a handshake: encapsulates to `ek` (fresh randomness unless `m` is given, for vectors) and returns
 * the oracle's answer to aztec-nr: `[K_lo, K_hi, ct_0..ct_35]`.
 */
export function pq1frEncapsulate(ek: PostQuantumPublicKey, m?: Uint8Array): Fr[] {
  const { cipherText, sharedSecret } = mlKem768.encapsulate(ek.toBuffer(), m);
  return [...pq1frKeyHalves(sharedSecret), ...pq1frCiphertextToFields(cipherText)];
}

/**
 * Decapsulates `ctFields` with the ML-KEM decapsulation key `dk`: the shared key `K`, or undefined when the encoding or
 * `hCt` does not match the ciphertext.
 */
export function pq1frDecapsulate(dk: Uint8Array, hCt: Fr, ctFields: Fr[]): Uint8Array | undefined {
  let ct: Buffer;
  try {
    ct = pq1frCiphertextFromFields(ctFields);
  } catch {
    return undefined;
  }
  if (!pq1frCiphertextHash(ctFields).equals(hCt)) {
    return undefined;
  }
  return mlKem768.decapsulate(ct, dk);
}

/**
 * The recipient side of a handshake: decapsulates `ctFields` with the ML-KEM decapsulation key `dk` and returns the
 * handshake's messaging secret for `app`, or undefined when the encoding or `hCt` does not match the ciphertext.
 */
export function pq1frHandshakeAppSecret(
  dk: Uint8Array,
  recipient: AztecAddress,
  hCt: Fr,
  ctFields: Fr[],
  app: AztecAddress,
): Fr | undefined {
  const k = pq1frDecapsulate(dk, hCt, ctFields);
  return k && pq1frAppSecret(pq1frPairSecret(k, hCt, recipient), app);
}

export const PQ1FR_HANDSHAKE_LOGS = 3;
export const PQ1FR_HANDSHAKE_LOG_DATA = 13;
export const PQ1FR_HANDSHAKE_LOG_LEN = 2 + PQ1FR_HANDSHAKE_LOG_DATA;

/** The nullifier the handshake registry pushes for pair secret `s`. */
export function pq1frHandshakeNullifier(s: Fr): Fr {
  return pq1frHash('PQ_HS_NULLIFIER', [s]);
}

/** The key of the handshake log masks to `recipient`: `k_m = H_PQ_HS_MASK(recipient)`. */
export function pq1frHandshakeMaskKey(recipient: AztecAddress): Fr {
  return pq1frHash('PQ_HS_MASK', [recipient]);
}

/** Handshake keystream word `i`: the message keystream's construction in its own domain, `PQ_HS_KS`. */
export function pq1frHandshakeKeystream(k: Fr, i: number): Fr {
  const lo = pq1frHash('PQ_HS_KS', [k, new Fr(2 * i)]).toBigInt();
  const hi = pq1frHash('PQ_HS_KS', [k, new Fr(2 * i + 1)]).toBigInt();
  return new Fr((lo + TWO_POW_128 * hi) % Fr.MODULUS);
}

/** Mask word `index`: handshake keystream word `index` under `k_m`, so masked words are near-uniform mod r. */
export function pq1frHandshakeMask(recipient: AztecAddress, index: number): Fr {
  return pq1frHandshakeKeystream(pq1frHandshakeMaskKey(recipient), index);
}

/**
 * The raw tag of handshake log `j` to `recipient`; the registry emits log `j` under
 * `computeLogTag(raw, NON_INTERACTIVE_HANDSHAKE_LOG_TAG)`, so the logs of one handshake have unrelated tags.
 */
export function pq1frHandshakeRawTag(recipient: AztecAddress, j: number): Fr {
  return pq1frHash('PQ_HS_TAG', [recipient, new Fr(j)]);
}

/** The unmasked handshake log bodies: log `j` is `[j, H_ct, ct_{13j}..ct_{13j+12}]` (zero-padded). */
export function pq1frHandshakeLogBodies(hCt: Fr, ctFields: Fr[]): Fr[][] {
  return times(PQ1FR_HANDSHAKE_LOGS, j => [
    new Fr(j),
    hCt,
    ...times(PQ1FR_HANDSHAKE_LOG_DATA, i => ctFields[PQ1FR_HANDSHAKE_LOG_DATA * j + i] ?? Fr.ZERO),
  ]);
}

/** The handshake log payloads the registry emits (without the tag): every word `i` of log `j` plus its mask. */
export function pq1frHandshakeLogPayloads(recipient: AztecAddress, hCt: Fr, ctFields: Fr[]): Fr[][] {
  const k = pq1frHandshakeMaskKey(recipient);
  return pq1frHandshakeLogBodies(hCt, ctFields).map((body, j) =>
    body.map((w, i) => w.add(pq1frHandshakeKeystream(k, PQ1FR_HANDSHAKE_LOG_LEN * j + i))),
  );
}

/** Unmasks one handshake log payload for `recipient`: `{ j, body }`, or undefined if it is not one of its logs. */
export function pq1frUnmaskHandshakeLog(recipient: AztecAddress, payload: Fr[]): { j: number; body: Fr[] } | undefined {
  if (payload.length !== PQ1FR_HANDSHAKE_LOG_LEN) {
    return undefined;
  }
  const k = pq1frHandshakeMaskKey(recipient);
  for (let j = 0; j < PQ1FR_HANDSHAKE_LOGS; j++) {
    const base = PQ1FR_HANDSHAKE_LOG_LEN * j;
    if (payload[0].sub(pq1frHandshakeKeystream(k, base)).equals(new Fr(j))) {
      return { j, body: payload.map((w, i) => w.sub(pq1frHandshakeKeystream(k, base + i))) };
    }
  }
  return undefined;
}

/** Whether `ctFields` is the canonical chunk encoding of a 1088-byte ciphertext (what the registry constrains). */
export function pq1frIsCanonicalCiphertext(ctFields: Fr[]): boolean {
  try {
    pq1frCiphertextFromFields(ctFields);
    return true;
  } catch {
    return false;
  }
}

/** The pq1-fr recipient-tsk messaging secret from the recipient's app tagging key `H_TSK_APP(tsk_m, app)`. */
export function pq1frRecipientTskSecret(tskApp: Fr, recipient: AztecAddress): Fr {
  return pq1frHash('RECIPIENT_TSK_SECRET', [tskApp, recipient]);
}

/** The pq1-fr self-send (address-derived, sender == recipient) messaging secret. */
export function pq1frSelfSecret(tskApp: Fr, account: AztecAddress): Fr {
  return pq1frHash('PQ_SELF', [tskApp, account]);
}

export function pq1frMessageKey(secret: Fr, salt: Fr): Fr {
  return pq1frHash('PQ_KEY', [secret, salt]);
}

export function pq1frKeystream(k: Fr, j: number): Fr {
  const lo = pq1frHash('PQ_KS', [k, new Fr(2 * j)]).toBigInt();
  const hi = pq1frHash('PQ_KS', [k, new Fr(2 * j + 1)]).toBigInt();
  return new Fr((lo + TWO_POW_128 * hi) % Fr.MODULUS);
}

/** The mac word's mask: keystream word 13, which continues the `c_0..c_12` keystream without reuse. */
export function pq1frMacMask(k: Fr): Fr {
  return pq1frKeystream(k, PQ1FR_MESSAGE_WORDS);
}

/** Encrypts `plaintext` (at most 12 Fields) under `secret` with `salt`: `[salt, c_0..c_12, mac]`. */
export function pq1frEncrypt(secret: Fr, salt: Fr, plaintext: Fr[]): Fr[] {
  if (plaintext.length > PQ1FR_MESSAGE_PLAINTEXT_LEN) {
    throw new Error(`Plaintext length exceeds ${PQ1FR_MESSAGE_PLAINTEXT_LEN}`);
  }
  const k = pq1frMessageKey(secret, salt);
  const words = [new Fr(plaintext.length), ...plaintext];
  const c = times(PQ1FR_MESSAGE_WORDS, j => (words[j] ?? Fr.ZERO).add(pq1frKeystream(k, j)));
  return [salt, ...c, pq1frHash('PQ_MAC', [k, ...c]).add(pq1frMacMask(k))];
}

/** Decrypts a {@link pq1frEncrypt} ciphertext; undefined on a wrong length, a MAC failure or a bad length word. */
export function pq1frDecrypt(secret: Fr, ciphertext: Fr[]): Fr[] | undefined {
  if (ciphertext.length !== PQ1FR_MESSAGE_CIPHERTEXT_LEN) {
    return undefined;
  }
  const k = pq1frMessageKey(secret, ciphertext[0]);
  const c = ciphertext.slice(1, 1 + PQ1FR_MESSAGE_WORDS);
  if (
    !pq1frHash('PQ_MAC', [k, ...c])
      .add(pq1frMacMask(k))
      .equals(ciphertext[PQ1FR_MESSAGE_CIPHERTEXT_LEN - 1])
  ) {
    return undefined;
  }
  const words = c.map((cj, j) => cj.sub(pq1frKeystream(k, j)));
  const n = words[0].toBigInt();
  if (n > BigInt(PQ1FR_MESSAGE_PLAINTEXT_LEN)) {
    return undefined;
  }
  return words.slice(1, 1 + Number(n));
}
