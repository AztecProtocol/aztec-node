/**
 * pq1-fr (BLAKE3, 253-bit outputs) versions of the protocol hashes in this package, per
 * `aztec_state/pq1fr/SPEC.md` (PLAN node H2, TypeScript half).
 *
 * Every function here is the pq1-fr counterpart of a Poseidon2 function elsewhere in stdlib, with the same argument
 * order minus the domain separator. They are always available; whether the *default* stdlib functions (`siloNoteHash`,
 * `computePublicDataTreeLeafSlot`, the tree hashers, ...) use them is chosen by the protocol hash scheme switch in
 * `@aztec-labs/foundation/crypto/pq1fr` (`AZTEC_PROTOCOL_HASH=pq1fr` or `setProtocolHashScheme('pq1fr')`). The
 * default is Poseidon2, so nothing changes unless the switch is set.
 */
import {
  PQ1FR_FUNCTION_TREE_HEIGHT,
  PQ1FR_INF,
  PQ1FR_KEY_KIND,
  type Pq1frDomain,
  type Pq1frTree,
  pq1frHash,
  pq1frHashBigInt,
  pq1frIvpkHash,
  pq1frNodeHash,
} from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { Fieldable } from '@aztec-labs/foundation/serialize';

import { AztecAddress } from '../aztec-address/index.js';

export {
  PQ1FR_INF,
  getProtocolHashScheme,
  isPq1frSelected,
  pq1frHash,
  setProtocolHashScheme,
  type ProtocolHashScheme,
  type Pq1frDomain,
  type Pq1frTree,
} from '@aztec-labs/foundation/crypto/pq1fr';

// ---- siloing, uniqueness, slots (hash.ts / map_slot.ts) ----------------------------------------------------------

/** pq1-fr `siloNoteHash`: `H_SILOED_NOTE_HASH(contract, note_hash)`. */
export function pq1frSiloNoteHash(contract: AztecAddress, noteHash: Fr): Fr {
  return pq1frHash('SILOED_NOTE_HASH', [contract, noteHash]);
}

/** pq1-fr `computeNoteHashNonce`: `H_NOTE_HASH_NONCE(first_nullifier, index_in_tx)`. */
export function pq1frComputeNoteHashNonce(nullifierZero: Fr, noteHashIndex: number): Fr {
  return pq1frHash('NOTE_HASH_NONCE', [nullifierZero, noteHashIndex]);
}

/** pq1-fr `computeUniqueNoteHash`: `H_UNIQUE_NOTE_HASH(nonce, siloed_note_hash)`. */
export function pq1frComputeUniqueNoteHash(noteNonce: Fr, siloedNoteHash: Fr): Fr {
  return pq1frHash('UNIQUE_NOTE_HASH', [noteNonce, siloedNoteHash]);
}

/** Silo, nonce and uniqueness in one go, as the kernel does for a private note hash. */
export function pq1frMakeUniqueNoteHash(
  contract: AztecAddress,
  innerNoteHash: Fr,
  firstNullifier: Fr,
  noteHashIndex: number,
): Fr {
  const siloed = pq1frSiloNoteHash(contract, innerNoteHash);
  return pq1frComputeUniqueNoteHash(pq1frComputeNoteHashNonce(firstNullifier, noteHashIndex), siloed);
}

/** pq1-fr `siloNullifier`: `H_SILOED_NULLIFIER(contract, nullifier)`. */
export function pq1frSiloNullifier(contract: AztecAddress, innerNullifier: Fr): Fr {
  return pq1frHash('SILOED_NULLIFIER', [contract, innerNullifier]);
}

/** pq1-fr `computeSiloedPrivateLogFirstField`: `H_PRIVATE_LOG_FIRST_FIELD(contract, tag)`. */
export function pq1frComputeSiloedPrivateLogFirstField(contract: AztecAddress, field: Fr): Fr {
  return pq1frHash('PRIVATE_LOG_FIRST_FIELD', [contract, field]);
}

/** pq1-fr `computePublicDataTreeLeafSlot`: `H_PUBLIC_LEAF_SLOT(contract, storage_slot)`. */
export function pq1frComputePublicDataTreeLeafSlot(contractAddress: AztecAddress, storageSlot: Fr): Fr {
  return pq1frHash('PUBLIC_LEAF_SLOT', [contractAddress, storageSlot]);
}

/** pq1-fr `deriveStorageSlotInMap`: `H_PUBLIC_STORAGE_MAP_SLOT(map_slot, key)`. */
export function pq1frDeriveStorageSlotInMap(mapSlot: Fr | bigint, key: { toField: () => Fr }): Fr {
  return pq1frHash('PUBLIC_STORAGE_MAP_SLOT', [mapSlot, key.toField()]);
}

/** pq1-fr `computeVarArgsHash`: `H_FUNCTION_ARGS(args..)`, 0 for no args. */
export function pq1frComputeVarArgsHash(args: Fr[]): Fr {
  return pq1frHash('FUNCTION_ARGS', args);
}

/** pq1-fr private function returns hash: `H_FUNCTION_RETURNS(values..)`, 0 for none. */
export function pq1frComputeReturnsHash(values: Fr[]): Fr {
  return pq1frHash('FUNCTION_RETURNS', values);
}

/** pq1-fr DelayedPublicMutable packed-values hash. */
export function pq1frComputeDpmValuesHash(values: Fr[]): Fr {
  return pq1frHash('DPM_VALUES', values);
}

/** pq1-fr secret hash (aztec-nr `compute_secret_hash`): `H_SECRET_HASH(secret)`. */
export function pq1frComputeSecretHash(secret: Fr): Fr {
  return pq1frHash('SECRET_HASH', [secret]);
}

/** pq1-fr note nullifier: `H_NOTE_NULLIFIER(note_hash, nsk_app)`. */
export function pq1frComputeNoteNullifier(noteHash: Fr, nskApp: Fr): Fr {
  return pq1frHash('NOTE_NULLIFIER', [noteHash, nskApp]);
}

/** pq1-fr authwit inner hash over the given fields. */
export function pq1frComputeInnerAuthWitHash(args: Fieldable[]): Fr {
  return pq1frHash('AUTHWIT_INNER', args);
}

/** pq1-fr authwit outer hash: `H_AUTHWIT_OUTER(consumer, chain_id, version, inner)`. */
export function pq1frComputeOuterAuthWitHash(consumer: AztecAddress, chainId: Fr, version: Fr, innerHash: Fr): Fr {
  return pq1frHash('AUTHWIT_OUTER', [consumer, chainId, version, innerHash]);
}

// ---- trees -------------------------------------------------------------------------------------------------------

/** Node hash of one of the four client-facing trees: `H_{T_NODE}(left, right)`. */
export function pq1frMerkleHash(tree: Pq1frTree, left: Fr, right: Fr): Fr {
  return pq1frNodeHash(tree, left, right);
}

/** Nullifier leaf preimage hash: `H_NULLIFIER_LEAF(nullifier, next_nullifier, next_index)`. */
export function pq1frHashNullifierLeafPreimage(preimage: {
  leaf: { nullifier: Fr };
  nextKey: Fr;
  nextIndex: bigint;
}): Fr {
  return pq1frHash('NULLIFIER_LEAF', [preimage.leaf.nullifier, preimage.nextKey, preimage.nextIndex]);
}

/** Public data leaf preimage hash: `H_PUBLIC_DATA_LEAF(slot, value, next_slot, next_index)`. */
export function pq1frHashPublicDataLeafPreimage(preimage: {
  leaf: { slot: Fr; value: Fr };
  nextKey: Fr;
  nextIndex: bigint;
}): Fr {
  return pq1frHash('PUBLIC_DATA_LEAF', [preimage.leaf.slot, preimage.leaf.value, preimage.nextKey, preimage.nextIndex]);
}

/** The pq1-fr indexed-tree tail: `next = r - 1`, `next_index = 0`. */
export const PQ1FR_INDEXED_TREE_TAIL = { nextKey: new Fr(PQ1FR_INF), nextIndex: 0n } as const;

// ---- contract class and instance (SPEC §3-4) ----------------------------------------------------------------------

/** A private function as pq1-fr hashes it: its selector and the Fr of its VM program id (in place of the vk hash). */
export type Pq1frPrivateFunction = { selector: { toField: () => Fr } | Fr; programId: Fr };

function selectorField(s: { toField: () => Fr } | Fr): Fr {
  return s instanceof Fr ? s : s.toField();
}

/** `H_PRIVATE_FUNCTION_LEAF(selector, program_id_fr)`. */
export function pq1frComputePrivateFunctionLeaf(fn: Pq1frPrivateFunction): Fr {
  return pq1frHash('PRIVATE_FUNCTION_LEAF', [selectorField(fn.selector), fn.programId]);
}

/**
 * Root of the private function tree: leaves sorted by selector (as `computePrivateFunctionsRoot` does), empty leaf 0,
 * nodes `H_PRIVATE_FUNCTIONS_NODE`, height 7.
 */
export function pq1frComputePrivateFunctionsRoot(fns: Pq1frPrivateFunction[]): Fr {
  const sorted = [...fns].sort((a, b) =>
    Number(selectorField(a.selector).toBigInt() - selectorField(b.selector).toBigInt()),
  );
  let layer = sorted.map(fn => pq1frComputePrivateFunctionLeaf(fn).toBigInt());
  let zero = 0n;
  for (let lvl = 0; lvl < PQ1FR_FUNCTION_TREE_HEIGHT; lvl++) {
    if (layer.length % 2) {
      layer.push(zero);
    }
    const next: bigint[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(pq1frHashBigInt('PRIVATE_FUNCTIONS_NODE', [layer[i], layer[i + 1]]));
    }
    zero = pq1frHashBigInt('PRIVATE_FUNCTIONS_NODE', [zero, zero]);
    layer = next.length ? next : [zero];
  }
  return new Fr(layer[0]);
}

/** `H_CONTRACT_CLASS_ID(artifact_hash, private_functions_root, public_bytecode_commitment)`. */
export function pq1frComputeContractClassId(preimage: {
  artifactHash: Fr;
  privateFunctionsRoot: Fr;
  publicBytecodeCommitment: Fr;
}): Fr {
  return pq1frHash('CONTRACT_CLASS_ID', [
    preimage.artifactHash,
    preimage.privateFunctionsRoot,
    preimage.publicBytecodeCommitment,
  ]);
}

/** `H_INITIALIZER(selector, args_hash)`. */
export function pq1frComputeInitializationHashFromArgsHash(selector: { toField: () => Fr } | Fr, argsHash: Fr): Fr {
  return pq1frHash('INITIALIZER', [selectorField(selector), argsHash]);
}

/** `H_SALTED_INITIALIZATION_HASH(salt, initialization_hash, deployer, immutables_hash)`. */
export function pq1frComputeSaltedInitializationHash(instance: {
  salt: Fr;
  initializationHash: Fr;
  deployer: AztecAddress;
  immutablesHash: Fr;
}): Fr {
  return pq1frHash('SALTED_INITIALIZATION_HASH', [
    instance.salt,
    instance.initializationHash,
    instance.deployer,
    instance.immutablesHash,
  ]);
}

/** `H_PARTIAL_ADDRESS(original_class_id, salted_initialization_hash)`. */
export function pq1frComputePartialAddress(originalContractClassId: Fr, saltedInitializationHash: Fr): Fr {
  return pq1frHash('PARTIAL_ADDRESS', [originalContractClassId, saltedInitializationHash]);
}

/** The six public key hashes of a pq1-fr address preimage, in hashing order (SPEC §4). */
export type Pq1frPublicKeys = {
  npkHash: Fr;
  ivpkHash: Fr;
  ovpkHash: Fr;
  tpkHash: Fr;
  mspkHash: Fr;
  fallbackHash: Fr;
};

/** `X_m = H_MASTER_SECRET(sk, kind)`. */
export function pq1frDeriveMasterSecret(secretKey: Fr, kind: 'NSK' | 'OVSK' | 'TSK' | 'MSSK'): Fr {
  return pq1frHash('MASTER_SECRET', [secretKey, PQ1FR_KEY_KIND[kind]]);
}

/** Public key hashes of an account from its secret `sk` and its ML-KEM-768 encapsulation key bytes. */
export function pq1frDerivePublicKeys(secretKey: Fr, mlkemEncapsulationKey: Uint8Array): Pq1frPublicKeys {
  return {
    npkHash: pq1frHash('NPK_M', [pq1frDeriveMasterSecret(secretKey, 'NSK')]),
    ivpkHash: pq1frIvpkHash(mlkemEncapsulationKey),
    ovpkHash: pq1frHash('OVPK_M', [pq1frDeriveMasterSecret(secretKey, 'OVSK')]),
    tpkHash: pq1frHash('TPK_M', [pq1frDeriveMasterSecret(secretKey, 'TSK')]),
    mspkHash: pq1frHash('MSPK_M', [pq1frDeriveMasterSecret(secretKey, 'MSSK')]),
    fallbackHash: Fr.ZERO,
  };
}

/** `nsk_app = H_NSK_APP(nsk_m, contract)`. */
export function pq1frComputeAppNullifierSecretKey(nskM: Fr, app: AztecAddress): Fr {
  return pq1frHash('NSK_APP', [nskM, app]);
}

/** `H_PUBLIC_KEYS_HASH(npk, ivpk, ovpk, tpk, mspk, fallback)`. */
export function pq1frComputePublicKeysHash(keys: Pq1frPublicKeys): Fr {
  return pq1frHash('PUBLIC_KEYS_HASH', [
    keys.npkHash,
    keys.ivpkHash,
    keys.ovpkHash,
    keys.tpkHash,
    keys.mspkHash,
    keys.fallbackHash,
  ]);
}

/** `address = H_CONTRACT_ADDRESS(public_keys_hash, partial_address)`: no curve point, so not an encryption key. */
export function pq1frComputeAddress(publicKeysHash: Fr, partialAddress: Fr): AztecAddress {
  return new AztecAddress(pq1frHash('CONTRACT_ADDRESS', [publicKeysHash, partialAddress]));
}

/** Full address derivation from an instance preimage and the six public key hashes. */
export function pq1frComputeContractAddress(
  instance: {
    salt: Fr;
    initializationHash: Fr;
    deployer: AztecAddress;
    immutablesHash: Fr;
    originalContractClassId: Fr;
  },
  publicKeys: Pq1frPublicKeys,
): AztecAddress {
  const salted = pq1frComputeSaltedInitializationHash(instance);
  const partial = pq1frComputePartialAddress(instance.originalContractClassId, salted);
  return pq1frComputeAddress(pq1frComputePublicKeysHash(publicKeys), partial);
}

/** Hash an arbitrary domain asynchronously (drop-in for a `poseidon2HashWithSeparator` promise). */
export function pq1frHashAsync(domain: Pq1frDomain, inputs: Fieldable[]): Promise<Fr> {
  return Promise.resolve(pq1frHash(domain, inputs));
}
