import { DomainSeparator } from '@aztec-labs/constants';
import { poseidon2Hash, poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import { isPq1frLogTagDomain, isPq1frSelected, pq1frHashAsync } from '@aztec-labs/foundation/crypto/pq1fr';
import { sha256ToField } from '@aztec-labs/foundation/crypto/sha256';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';

import { AztecAddress } from '../aztec-address/index.js';

/**
 * Computes a Poseidon2 merkle tree internal node hash for append-only trees (note-hash, L1->L2, archive).
 * Always Poseidon2: under pq1-fr the archive (and other non-client trees) keep it; use
 * {@link computeNoteHashMerkleHash} / {@link computeL1ToL2MerkleHash} for the trees the pq1-fr switch covers.
 */
export function computeMerkleHash(left: Fr, right: Fr): Promise<Fr> {
  return poseidon2HashWithSeparator([left, right], DomainSeparator.MERKLE_HASH);
}

/** Merkle-node hasher for the note hash tree: Poseidon2 `MERKLE_HASH`, or `H_NOTE_HASH_NODE` under pq1-fr. */
export function computeNoteHashMerkleHash(left: Fr, right: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('NOTE_HASH_NODE', [left, right]);
  }
  return computeMerkleHash(left, right);
}

/** Merkle-node hasher for the L1->L2 message tree: Poseidon2 `MERKLE_HASH`, or `H_L1_TO_L2_NODE` under pq1-fr. */
export function computeL1ToL2MerkleHash(left: Fr, right: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('L1_TO_L2_NODE', [left, right]);
  }
  return computeMerkleHash(left, right);
}

/** Merkle-node hasher for the nullifier tree's sibling paths. */
export function computeNullifierMerkleHash(left: Fr, right: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('NULLIFIER_NODE', [left, right]);
  }
  return poseidon2HashWithSeparator([left, right], DomainSeparator.NULLIFIER_MERKLE);
}

/** Merkle-node hasher for the public-data tree's sibling paths. */
export function computePublicDataMerkleHash(left: Fr, right: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PUBLIC_DATA_NODE', [left, right]);
  }
  return poseidon2HashWithSeparator([left, right], DomainSeparator.PUBLIC_DATA_MERKLE);
}

/**
 * Hashes a nullifier leaf preimage `(nullifier, next_nullifier, next_index)`: Poseidon2 without separator (as the
 * native world state does), or `H_NULLIFIER_LEAF` under pq1-fr.
 */
export function hashNullifierLeafPreimage(preimage: { toHashInputs(): Buffer[] }): Promise<Fr> {
  const inputs = preimage.toHashInputs().map(b => Fr.fromBuffer(b));
  if (isPq1frSelected()) {
    return pq1frHashAsync('NULLIFIER_LEAF', inputs);
  }
  return poseidon2Hash(inputs);
}

/**
 * Computes a hash of a given verification key.
 * @param keyAsFields - The verification key as fields.
 * @returns The hash of the verification key.
 */
export async function hashVK(keyAsFields: Fr[]): Promise<Fr> {
  // Should match the implementation in barretenberg/cpp/src/barretenberg/flavor/flavor.hpp > hash()
  return await poseidon2Hash(keyAsFields);
}

/**
 * Computes a note hash nonce, which will be used to create a unique note hash.
 * @param nullifierZero - The first nullifier in the tx.
 * @param noteHashIndex - The index of the note hash.
 * @returns A note hash nonce.
 */
export function computeNoteHashNonce(nullifierZero: Fr, noteHashIndex: number): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('NOTE_HASH_NONCE', [nullifierZero, noteHashIndex]);
  }
  return poseidon2HashWithSeparator([nullifierZero, noteHashIndex], DomainSeparator.NOTE_HASH_NONCE);
}

/**
 * Computes a siloed note hash, given the contract address and the note hash itself.
 * A siloed note hash effectively namespaces a note hash to a specific contract.
 * @param contract - The contract address
 * @param noteHash - The note hash to silo.
 * @returns A siloed note hash.
 */
export function siloNoteHash(contract: AztecAddress, noteHash: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('SILOED_NOTE_HASH', [contract, noteHash]);
  }
  return poseidon2HashWithSeparator([contract, noteHash], DomainSeparator.SILOED_NOTE_HASH);
}

/**
 * Computes a unique note hash.
 * @param noteNonce - The nonce that was injected into the note hash preimage in order to guarantee uniqueness.
 * @param siloedNoteHash - A siloed note hash.
 * @returns A unique note hash.
 */
export function computeUniqueNoteHash(noteNonce: Fr, siloedNoteHash: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('UNIQUE_NOTE_HASH', [noteNonce, siloedNoteHash]);
  }
  return poseidon2HashWithSeparator([noteNonce, siloedNoteHash], DomainSeparator.UNIQUE_NOTE_HASH);
}

/**
 * Computes a siloed nullifier, given the contract address and the inner nullifier.
 * A siloed nullifier effectively namespaces a nullifier to a specific contract.
 * @param contract - The contract address.
 * @param innerNullifier - The nullifier to silo.
 * @returns A siloed nullifier.
 */
export function siloNullifier(contract: AztecAddress, innerNullifier: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('SILOED_NULLIFIER', [contract, innerNullifier]);
  }
  return poseidon2HashWithSeparator([contract, innerNullifier], DomainSeparator.SILOED_NULLIFIER);
}

/**
 * Computes the siloed private initialization nullifier for a contract, given its address and initialization hash.
 * @param contract - The contract address.
 * @param initializationHash - The contract's initialization hash.
 * @returns The siloed private initialization nullifier.
 */
export async function computeSiloedPrivateInitializationNullifier(
  contract: AztecAddress,
  initializationHash: Fr,
): Promise<Fr> {
  const innerNullifier = isPq1frSelected()
    ? await pq1frHashAsync('PRIVATE_INITIALIZATION_NULLIFIER', [contract, initializationHash])
    : await poseidon2HashWithSeparator(
        [contract, initializationHash],
        DomainSeparator.PRIVATE_INITIALIZATION_NULLIFIER,
      );
  return siloNullifier(contract, innerNullifier);
}

/**
 * Computes the siloed public initialization nullifier for a contract. Not all contracts emit this nullifier: it is only
 * emitted when the contract has public functions that perform initialization checks (i.e. external public functions that
 * are not `#[noinitcheck]` or `#[only_self]`).
 * @param contract - The contract address.
 * @returns The siloed public initialization nullifier.
 */
export async function computeSiloedPublicInitializationNullifier(contract: AztecAddress): Promise<Fr> {
  const innerNullifier = isPq1frSelected()
    ? await pq1frHashAsync('PUBLIC_INITIALIZATION_NULLIFIER', [contract])
    : await poseidon2HashWithSeparator([contract], DomainSeparator.PUBLIC_INITIALIZATION_NULLIFIER);
  return siloNullifier(contract, innerNullifier);
}

/**
 * Computes the protocol nullifier, which is the hash of the initial tx request siloed with the null msg sender address.
 * @param txRequestHash - The hash of the initial tx request.
 * @returns The siloed value of the protocol nullifier.
 *
 * @dev Must match the implementation in noir-protocol-circuits/crates/types/src/hash.nr > compute_protocol_nullifier
 */
export function computeProtocolNullifier(protocolNullifierValue: Fr): Promise<Fr> {
  return siloNullifier(AztecAddress.NULL_MSG_SENDER, protocolNullifierValue);
}

/**
 * Domain-separates a raw log tag with the given domain separator. Under pq1-fr the separator names the domain (SPEC
 * §7.1 generic rule, as aztec-nr's `compute_log_tag` maps it); a separator with no pq1-fr domain is refused.
 */
export function computeLogTag(rawTag: number | bigint | boolean | Fr | Buffer, domSep: DomainSeparator): Promise<Fr> {
  if (isPq1frSelected()) {
    const domain = DomainSeparator[domSep];
    if (domain === undefined || !isPq1frLogTagDomain(domain)) {
      return Promise.reject(new Error(`pq1-fr: separator ${domSep} has no pq1-fr log tag domain`));
    }
    return pq1frHashAsync(domain, [new Fr(rawTag)]);
  }
  return poseidon2HashWithSeparator([new Fr(rawTag)], domSep);
}

/**
 * Computes the commitment of a private event from its preimage.
 * @param randomness - Random value emitted alongside the event to prevent preimage brute-forcing.
 * @param eventSelector - Event selector as an Fr.
 * @param content - Serialized event content.
 *
 * @dev Must match the implementation in aztec-nr/aztec/src/event/event_interface.nr > compute_private_serialized_event_commitment
 */
export function computePrivateEventCommitment(randomness: Fr, eventSelector: Fr, content: Fr[]): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('EVENT_COMMITMENT', [randomness, eventSelector, ...content]);
  }
  return poseidon2HashWithSeparator([randomness, eventSelector, ...content], DomainSeparator.EVENT_COMMITMENT);
}

export function computeSiloedPrivateLogFirstField(contract: AztecAddress, field: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PRIVATE_LOG_FIRST_FIELD', [contract, field]);
  }
  return poseidon2HashWithSeparator([contract, field], DomainSeparator.PRIVATE_LOG_FIRST_FIELD);
}

/**
 * Computes a public data tree value ready for insertion.
 * @param value - Raw public data tree value to hash into a tree-insertion-ready value.
 * @returns Value hash into a tree-insertion-ready value.

 */
export function computePublicDataTreeValue(value: Fr): Fr {
  return value;
}

/**
 * Computes a public data tree index from contract address and storage slot.
 * @param contractAddress - Contract where insertion is occurring.
 * @param storageSlot - Storage slot where insertion is occurring.
 * @returns Public data tree index computed from contract address and storage slot.

 */
export function computePublicDataTreeLeafSlot(contractAddress: AztecAddress, storageSlot: Fr): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PUBLIC_LEAF_SLOT', [contractAddress, storageSlot]);
  }
  return poseidon2HashWithSeparator([contractAddress, storageSlot], DomainSeparator.PUBLIC_LEAF_SLOT);
}

/**
 * Computes the hash of a list of arguments.
 * Used for input arguments or return values for private functions, or for authwit creation.
 * @param args - Arguments to hash.
 * @returns Hash of the arguments.
 */
export function computeVarArgsHash(args: Fr[]): Promise<Fr> {
  if (args.length === 0) {
    return Promise.resolve(Fr.ZERO);
  }
  if (isPq1frSelected()) {
    return pq1frHashAsync('FUNCTION_ARGS', args);
  }

  return poseidon2HashWithSeparator(args, DomainSeparator.FUNCTION_ARGS);
}

/**
 * Computes the hash of a public function's calldata.
 * @param calldata - Calldata to hash.
 * @returns Hash of the calldata.
 */
export function computeCalldataHash(calldata: Fr[]): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PUBLIC_CALLDATA', calldata);
  }
  return poseidon2HashWithSeparator(calldata, DomainSeparator.PUBLIC_CALLDATA);
}

/**
 * Computes the hash of the private content of an L1 to L2 message.
 * @dev Used for the L1 to L2 message flow and for the TransparentNote.
 * @param privateContent - The private content of the message (e.g. `[claimSecret]`)
 * @returns The hash
 */
export function computePrivateContentHash(privateContent: Fr[]): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PRIVATE_CONTENT_HASH', privateContent);
  }
  return poseidon2HashWithSeparator(privateContent, DomainSeparator.PRIVATE_CONTENT_HASH);
}

/**
 * Calculates a siloed hash of a scoped l2 to l1 message.
 * @returns Fr containing 248 bits of information of sha256 hash.
 */
export function computeL2ToL1MessageHash({
  l2Sender,
  l1Recipient,
  content,
  rollupVersion,
  chainId,
}: {
  l2Sender: AztecAddress;
  l1Recipient: EthAddress;
  content: Fr;
  rollupVersion: Fr;
  chainId: Fr;
}) {
  return sha256ToField([l2Sender, rollupVersion, l1Recipient, chainId, content]);
}
