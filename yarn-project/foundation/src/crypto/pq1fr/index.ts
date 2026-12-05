/**
 * pq1-fr: BLAKE3 protocol hashes whose outputs fit a BN254 `Fr` (PLAN nodes S2/S4, implementation node H2).
 *
 * `H_D(x_1..x_n) = T253(BLAKE3.keyed_hash(K_D, LE32(x_1) || ... || LE32(x_n)))` where
 * `K_D = BLAKE3("aztec-pq/fr1/" || D)` and `T253(b)` reads the 32-byte digest little-endian and clears its top 3 bits
 * (`& (2^253 - 1)`), so every output is a canonical Field without reduction. Argument order is Aztec's Poseidon2 call
 * with its domain separator removed. The reference is `aztec_state/pq1fr/pq1fr.py`; `vectors.json` beside it is what
 * the tests check.
 *
 * This module is pure (no WASM): it only needs `@noble/hashes` BLAKE3, so it runs synchronously in node and browsers.
 */
import { blake3 } from '@noble/hashes/blake3';
import { sha3_256 as sha3256 } from '@noble/hashes/sha3';
import { Buffer } from 'buffer';

import { getEnv } from '../../config/env.js';
import { Fr } from '../../curves/bn254/field.js';
import { type Fieldable, serializeToFields } from '../../serialize/serialize.js';

/** Key-derivation prefix: a format tag, so no pq1 (256-bit) value verifies as a pq1-fr value. */
export const PQ1FR_PREFIX = 'aztec-pq/fr1/';

/** Mask applied to the little-endian reading of every digest (T253). */
export const PQ1FR_MASK = (1n << 253n) - 1n;

/** Indexed-tree tail sentinel: `next = r - 1`, `next_index = 0` (pq1 used 2^256 - 1, which is not a Field). */
export const PQ1FR_INF = Fr.MODULUS - 1n;

/** Every pq1-fr domain and its arity (`undefined` = variable length). Mirrors `DOMAINS` in pq1fr.py. */
export const PQ1FR_DOMAINS = {
  // tree nodes, one key per tree (the archive tree stays Poseidon2)
  NOTE_HASH_NODE: 2,
  NULLIFIER_NODE: 2,
  PUBLIC_DATA_NODE: 2,
  L1_TO_L2_NODE: 2,
  VALIDATED_CLASS_NODE: 2, // SPEC rev 2 §7.7: validated-class tree (depth 20, leaf = class_id)
  // indexed leaves
  NULLIFIER_LEAF: 3, // (nullifier, next_nullifier, next_index)
  PUBLIC_DATA_LEAF: 4, // (slot, value, next_slot, next_index)
  // siloing and uniqueness
  SILOED_NOTE_HASH: 2, // (contract, note_hash)
  NOTE_HASH_NONCE: 2, // (first_nullifier, index_in_tx)
  UNIQUE_NOTE_HASH: 2, // (nonce, siloed_note_hash)
  SILOED_NULLIFIER: 2, // (contract, nullifier)
  PRIVATE_LOG_FIRST_FIELD: 2, // (contract, tag)
  // public storage
  PUBLIC_LEAF_SLOT: 2, // (contract, storage_slot)
  PUBLIC_STORAGE_MAP_SLOT: 2, // (map_slot, key)
  DPM_VALUES: undefined,
  // contract class and instance
  PRIVATE_FUNCTION_LEAF: 2, // (selector, program_id_fr)
  PRIVATE_FUNCTIONS_NODE: 2,
  CONTRACT_CLASS_ID: 3, // (artifact_hash, private_functions_root, public_bytecode_commitment)
  INITIALIZER: 2, // (selector, args_hash)
  SALTED_INITIALIZATION_HASH: 4, // (salt, initialization_hash, deployer, immutables_hash)
  PARTIAL_ADDRESS: 2, // (original_class_id, salted_initialization_hash)
  PUBLIC_KEYS_HASH: 6, // (npk_hash, ivpk_hash, ovpk_hash, tpk_hash, mspk_hash, fallback_hash)
  CONTRACT_ADDRESS: 2, // (public_keys_hash, partial_address)
  // keys
  NPK_M: 1,
  NSK_APP: 2, // (nsk_m, contract)
  OVSK_APP: 2, // SPEC rev 5 §10.1: (ovsk_m, contract)
  TSK_APP: 2, // SPEC rev 5 §10.1: (tsk_m, contract)
  OVPK_M: 1,
  TPK_M: 1,
  MSPK_M: 1,
  MASTER_SECRET: 2, // (sk, kind): 1 nsk, 2 ovsk, 3 tsk, 4 mssk
  // application hashes
  FUNCTION_ARGS: undefined, // empty list -> 0
  FUNCTION_RETURNS: undefined, // empty list -> 0
  NOTE_HASH: undefined,
  NOTE_NULLIFIER: 2, // (note_hash, nsk_app)
  AUTHWIT_INNER: undefined,
  AUTHWIT_OUTER: 4, // (consumer, chain_id, version, inner_hash)
  SECRET_HASH: 1,
  APP_HASH: undefined, // SPEC rev 4 §9.1: app-level separator-less poseidon2_hash sites
  // SPEC rev 2 §7.2-7.3
  PUBLIC_CALLDATA: undefined, // Turbo's public calldata hash; never shared with FUNCTION_ARGS
  CONTRACT_CLASS_LOG_HASH: undefined, // (log header fields.., payload digest)
  // SPEC rev 3 §8.3 (H5)
  PROTOCOL_CONTRACTS: 11, // the MAX_PROTOCOL_CONTRACTS derived addresses; slot i = magic address i + 1
} as const satisfies Record<string, number | undefined>;

/**
 * Domains named by the SPEC §7.1 generic rule: an Aztec `DOM_SEP__<NAME>` that the SPEC table does not list is domain
 * `<NAME>`, with the Poseidon2 inputs minus the separator. Listed only where TS computes them; aztec-nr's pq1-fr build
 * maps the same separators to the same names (`pq1_domains.nr`). Kept apart from {@link PQ1FR_DOMAINS}, which mirrors
 * the SPEC table (`pq1fr.py` `DOMAINS`, `vectors.json`).
 */
export const PQ1FR_GENERIC_DOMAINS = {
  PROTOCOL_NULLIFIER: 4, // (origin, chain_id, version, salt); docs/integration/pq1fr-protocol-nullifier.md
  PRIVATE_INITIALIZATION_NULLIFIER: 2, // (address, init_hash)
  PUBLIC_INITIALIZATION_NULLIFIER: 1, // (address)
  EVENT_COMMITMENT: undefined, // (randomness, event_type_id, serialized event..)
  PRIVATE_CONTENT_HASH: undefined,
  // log tags, `compute_log_tag(raw_tag, sep)`: (raw_tag)
  EVENT_LOG_TAG: 1,
  UNCONSTRAINED_MSG_LOG_TAG: 1,
  CONSTRAINED_MSG_LOG_TAG: 1,
  NON_INTERACTIVE_HANDSHAKE_LOG_TAG: 1,
  NOTE_COMPLETION_LOG_TAG: 1,
  POST_QUANTUM_PUBLIC_KEY_REGISTRY_LOG_TAG: 1,
  // tag chain and recipient-tsk secret (aztec-nr pq1-fr: pq1_fr_hash(TAG_SECRET_INDEX, [secret, index]);
  // poseidon2_hash_with_separator(.., DOM_SEP__RECIPIENT_TSK_SECRET))
  TAG_SECRET_INDEX: 2, // (messaging_secret, index)
  RECIPIENT_TSK_SECRET: 2, // (tsk_app, recipient)
  // pq1-fr notes v1 (leanVM-bake docs/integration/pq1fr-notes.md)
  PQ_CT: 36, // ML-KEM-768 ciphertext, 36 Fields (31-byte chunks)
  PQ_PAIR: 4, // (K_lo, K_hi, H_ct, recipient)
  PQ_APP: 2, // (S, app)
  PQ_KEY: 2, // (messaging_secret, salt)
  PQ_KS: 2, // (k, j)
  PQ_MAC: 14, // (k, c_0..c_12)
  PQ_SELF: 2, // (tsk_app, account): the pq1-fr self-send (address-derived) messaging secret
  PQ_HS_NULLIFIER: 1, // (S): pushed by the handshake registry, one handshake per pair secret
  PQ_HS_MASK: 1, // (recipient): the key of the handshake log masks (keystream under PQ_HS_KS)
  PQ_HS_KS: 2, // (k_m, i): the handshake mask keystream, PQ_KS's construction in its own domain
  PQ_HS_TAG: 2, // (recipient, j): the raw tag of handshake log j
} as const satisfies Record<string, number | undefined>;

/** A pq1-fr domain name: the SPEC table's, or a generic one. */
export type Pq1frDomain = keyof typeof PQ1FR_DOMAINS | keyof typeof PQ1FR_GENERIC_DOMAINS;

/** The domain's arity (`undefined` = variable length), or `null` if `domain` is not a pq1-fr domain. */
function domainArity(domain: string): number | undefined | null {
  if (domain in PQ1FR_DOMAINS) {
    return PQ1FR_DOMAINS[domain as keyof typeof PQ1FR_DOMAINS];
  }
  if (domain in PQ1FR_GENERIC_DOMAINS) {
    return PQ1FR_GENERIC_DOMAINS[domain as keyof typeof PQ1FR_GENERIC_DOMAINS];
  }
  return null;
}

/** Whether `domain` is a generic log tag domain (`compute_log_tag`'s separators: one input, the raw tag). */
export function isPq1frLogTagDomain(domain: string): domain is keyof typeof PQ1FR_GENERIC_DOMAINS {
  return domain in PQ1FR_GENERIC_DOMAINS && domain.endsWith('_LOG_TAG');
}

/** Whether `domain` names a pq1-fr domain (table or generic). */
export function isPq1frDomain(domain: string): domain is Pq1frDomain {
  return domainArity(domain) !== null;
}

const EMPTY_IS_ZERO: ReadonlySet<Pq1frDomain> = new Set<Pq1frDomain>(['FUNCTION_ARGS', 'FUNCTION_RETURNS']);

/** Master secret kinds for the MASTER_SECRET domain (SPEC §4). Kind 5 seeds ML-KEM keygen and is not truncated. */
export const PQ1FR_KEY_KIND = { NSK: 1, OVSK: 2, TSK: 3, MSSK: 4, MLKEM_SEED: 5 } as const;

/** Tree heights the vectors use (Aztec's), and the private function tree height. */
export const PQ1FR_TREE_HEIGHT = {
  NOTE_HASH: 42,
  NULLIFIER: 42,
  PUBLIC_DATA: 40,
  L1_TO_L2: 36,
  VALIDATED_CLASS: 20,
} as const;
export const PQ1FR_FUNCTION_TREE_HEIGHT = 7;

/** A tree whose nodes are pq1-fr hashed. */
export type Pq1frTree = keyof typeof PQ1FR_TREE_HEIGHT;

const keyCache = new Map<Pq1frDomain, Uint8Array>();
const encoder = new TextEncoder();

/** `K_D = BLAKE3("aztec-pq/fr1/" || D)`. */
export function pq1frKey(domain: Pq1frDomain): Uint8Array {
  let key = keyCache.get(domain);
  if (!key) {
    if (!isPq1frDomain(domain)) {
      throw new Error(`Unknown pq1-fr domain ${domain}`);
    }
    key = blake3(encoder.encode(PQ1FR_PREFIX + domain));
    keyCache.set(domain, key);
  }
  return key;
}

/** 32-byte little-endian encoding of a canonical field value. */
function le32(value: bigint, out: Uint8Array, offset: number) {
  if (value < 0n || value >= Fr.MODULUS) {
    throw new Error(`pq1-fr input is not a canonical Field: 0x${value.toString(16)}`);
  }
  let v = value;
  for (let i = 0; i < 32; i++) {
    out[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

/** T253 of a 32-byte digest: its little-endian reading with the top 3 bits cleared. */
export function pq1frT253(digest: Uint8Array): bigint {
  if (digest.length !== 32) {
    throw new Error(`pq1-fr T253 expects 32 bytes, got ${digest.length}`);
  }
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    v = (v << 8n) | BigInt(digest[i]);
  }
  return v & PQ1FR_MASK;
}

/** The untruncated keyed BLAKE3 digest of the LE32 encoding of `values` (no arity check). */
export function pq1frRaw(domain: Pq1frDomain, values: bigint[], dkLen = 32): Uint8Array {
  const msg = new Uint8Array(values.length * 32);
  values.forEach((v, i) => le32(v, msg, i * 32));
  return blake3(msg, { key: pq1frKey(domain), dkLen });
}

/**
 * `H_D` over bigints. Checks the domain's arity. An empty list (variable-length domains only) is 0 for
 * FUNCTION_ARGS/RETURNS and otherwise the T253 of the keyed hash of the empty message, as pq1fr.rs `hash` does.
 */
export function pq1frHashBigInt(domain: Pq1frDomain, values: bigint[]): bigint {
  const arity = domainArity(domain);
  if (arity === null) {
    throw new Error(`Unknown pq1-fr domain ${domain}`);
  }
  if (arity !== undefined && values.length !== arity) {
    throw new Error(`pq1-fr domain ${domain} takes ${arity} values, got ${values.length}`);
  }
  if (values.length === 0 && EMPTY_IS_ZERO.has(domain)) {
    return 0n;
  }
  return pq1frT253(pq1frRaw(domain, values));
}

/** `H_D` over anything that serializes to fields (Fr, AztecAddress, FunctionSelector, number, bigint, ...). */
export function pq1frHash(domain: Pq1frDomain, inputs: Fieldable[]): Fr {
  const fields = serializeToFields(inputs);
  return new Fr(
    pq1frHashBigInt(
      domain,
      fields.map(f => f.toBigInt()),
    ),
  );
}

/** Async form of {@link pq1frHash}, for drop-in use where a Poseidon2 promise was returned. */
export function pq1frHashAsync(domain: Pq1frDomain, inputs: Fieldable[]): Promise<Fr> {
  return Promise.resolve(pq1frHash(domain, inputs));
}

/** An external 32-byte digest (SHA3-256 of an ML-KEM key, a VM program id) as a Field: T253 of its LE reading. */
export function pq1frFrOfDigest(digest: Uint8Array): Fr {
  return new Fr(pq1frT253(digest));
}

/** `ivpk_hash = T253(SHA3-256(ek))` of an ML-KEM-768 encapsulation key (SPEC §4). */
export function pq1frIvpkHash(mlkemEncapsulationKey: Uint8Array): Fr {
  return pq1frFrOfDigest(sha3256(mlkemEncapsulationKey));
}

/**
 * ML-KEM key generation seed `(d, z)`: the 64-byte BLAKE3 XOF output of `keyed_hash(K_MASTER_SECRET, LE32(sk) || LE32(5))`,
 * untruncated (SPEC §4; UNVERIFIED against the key store, P4 owns it).
 */
export function pq1frMlkemSeed(secretKey: Fieldable): Uint8Array {
  const [sk] = serializeToFields([secretKey]);
  return pq1frRaw('MASTER_SECRET', [sk.toBigInt(), BigInt(PQ1FR_KEY_KIND.MLKEM_SEED)], 64);
}

// ---- trees ---------------------------------------------------------------------------------------------------------

/** Node hash `N_T(l, r) = H_{T_NODE}(l, r)`. */
export function pq1frNodeHash(tree: Pq1frTree, left: Fieldable, right: Fieldable): Fr {
  return pq1frHash(`${tree}_NODE`, [left, right]);
}

/** Node hasher over 32-byte big-endian field buffers (the `MerkleTreeCalculator` / `Hasher` convention). */
export function pq1frNodeHashBuffers(tree: Pq1frTree, left: Uint8Array, right: Uint8Array): Buffer<ArrayBuffer> {
  return pq1frNodeHash(
    tree,
    Fr.fromBuffer(Buffer.from(left)),
    Fr.fromBuffer(Buffer.from(right)),
  ).toBuffer() as Buffer<ArrayBuffer>;
}

const zeroCache = new Map<Pq1frTree, bigint[]>();

/** Empty-subtree hashes `Z_T[0..height]`: `Z_T[0] = 0`, `Z_T[k+1] = N_T(Z_T[k], Z_T[k])`. */
export function pq1frZeroHashes(tree: Pq1frTree): bigint[] {
  let z = zeroCache.get(tree);
  if (!z) {
    z = [0n];
    for (let i = 0; i < PQ1FR_TREE_HEIGHT[tree]; i++) {
      z.push(pq1frHashBigInt(`${tree}_NODE`, [z[i], z[i]]));
    }
    zeroCache.set(tree, z);
  }
  return z;
}

/** Root of a tree of `height` holding `leaves` at indices 0.. and empty leaves elsewhere. */
export function pq1frTreeRoot(tree: Pq1frTree, leaves: bigint[]): bigint {
  const z = pq1frZeroHashes(tree);
  let layer = [...leaves];
  for (let lvl = 0; lvl < PQ1FR_TREE_HEIGHT[tree]; lvl++) {
    if (layer.length === 0) {
      return z[PQ1FR_TREE_HEIGHT[tree]];
    }
    if (layer.length % 2) {
      layer.push(z[lvl]);
    }
    const next: bigint[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(pq1frHashBigInt(`${tree}_NODE`, [layer[i], layer[i + 1]]));
    }
    layer = next;
  }
  return layer.length ? layer[0] : z[PQ1FR_TREE_HEIGHT[tree]];
}

/** Root from a leaf, its index and its sibling path (direction bit `b` hashes `(sib, cur)` when set). */
export function pq1frRootFromPath(tree: Pq1frTree, leaf: bigint, index: bigint, siblings: bigint[]): bigint {
  let cur = leaf;
  siblings.forEach((sib, lvl) => {
    cur =
      (index >> BigInt(lvl)) & 1n
        ? pq1frHashBigInt(`${tree}_NODE`, [sib, cur])
        : pq1frHashBigInt(`${tree}_NODE`, [cur, sib]);
  });
  return cur;
}

/** Nullifier leaf preimage hash `(nullifier, next_nullifier, next_index)`. */
export function pq1frNullifierLeafHash(nullifier: bigint, nextNullifier: bigint, nextIndex: bigint): bigint {
  return pq1frHashBigInt('NULLIFIER_LEAF', [nullifier, nextNullifier, nextIndex]);
}

/** Public data leaf preimage hash `(slot, value, next_slot, next_index)`. */
export function pq1frPublicDataLeafHash(slot: bigint, value: bigint, nextSlot: bigint, nextIndex: bigint): bigint {
  return pq1frHashBigInt('PUBLIC_DATA_LEAF', [slot, value, nextSlot, nextIndex]);
}

/**
 * Leaf hashes of an indexed tree prefilled with keys `0..n-1` (Aztec's genesis prefill; public data values 0), the
 * last one pointing at the tail sentinel `(r - 1, 0)`.
 */
export function pq1frGenesisIndexedLeaves(tree: 'NULLIFIER' | 'PUBLIC_DATA', n = 128): bigint[] {
  const out: bigint[] = [];
  for (let i = 0n; i < BigInt(n); i++) {
    const [next, nextIdx] = i < BigInt(n - 1) ? [i + 1n, i + 1n] : [PQ1FR_INF, 0n];
    out.push(
      tree === 'NULLIFIER' ? pq1frNullifierLeafHash(i, next, nextIdx) : pq1frPublicDataLeafHash(i, 0n, next, nextIdx),
    );
  }
  return out;
}

// ---- scheme switch ---------------------------------------------------------------------------------------------------

/** Which hash family the protocol hashes use. `poseidon2` is the default and today's protocol. */
export type ProtocolHashScheme = 'poseidon2' | 'pq1fr';

/** Environment variable selecting the scheme when no override is set: `AZTEC_PROTOCOL_HASH=pq1fr`. */
export const PROTOCOL_HASH_SCHEME_ENV = 'AZTEC_PROTOCOL_HASH';

let schemeOverride: ProtocolHashScheme | undefined;

/** Selects the scheme process-wide (pass `undefined` to fall back to the environment). */
export function setProtocolHashScheme(scheme: ProtocolHashScheme | undefined) {
  schemeOverride = scheme;
}

/** The selected scheme: the override, else `AZTEC_PROTOCOL_HASH`, else `poseidon2`. */
export function getProtocolHashScheme(): ProtocolHashScheme {
  if (schemeOverride) {
    return schemeOverride;
  }
  const env = getEnv()[PROTOCOL_HASH_SCHEME_ENV];
  if (env === undefined || env === '' || env === 'poseidon2') {
    return 'poseidon2';
  }
  if (env === 'pq1fr' || env === 'pq1-fr') {
    return 'pq1fr';
  }
  throw new Error(`Unknown ${PROTOCOL_HASH_SCHEME_ENV}=${env} (expected poseidon2 or pq1fr)`);
}

/** True when the pq1-fr scheme is selected. */
export function isPq1frSelected(): boolean {
  return getProtocolHashScheme() === 'pq1fr';
}
