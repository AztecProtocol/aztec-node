import type { GrumpkinScalar } from '@aztec-labs/foundation/curves/grumpkin';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { type PostQuantumPublicKey, type PublicKey, derivePq1frKeys } from '@aztec-labs/stdlib/keys';

/**
 * The four master privacy secret keys the key store holds for an account: the nullifier-hiding, incoming-viewing,
 * outgoing-viewing, and tagging keys.
 */
export type AccountPrivacySecretKeys = {
  masterNullifierHidingSecretKey: GrumpkinScalar;
  masterIncomingViewingSecretKey: GrumpkinScalar;
  masterOutgoingViewingSecretKey: GrumpkinScalar;
  masterTaggingSecretKey: GrumpkinScalar;
};

/**
 * The keys needed to register an account: the four privacy secret keys the key store holds, plus the *public*
 * message-signing and fallback keys. The message-signing and fallback secret keys are withheld from the key store (and
 * hence from PXE, which embeds it), since it is not trusted to hold them: only their public keys are needed (to
 * reconstruct the account's address).
 */
export type AccountPrivacyKeys = AccountPrivacySecretKeys & {
  masterMessageSigningPublicKey: PublicKey;
  masterFallbackPublicKey: PublicKey;
};

/**
 * The keys a key store holds for a pq1-fr account (`aztec_state/pq1fr/SPEC.md` §10.2): Field master secrets for the
 * nullifier, outgoing viewing and tagging keys, the ML-KEM-768 pair as the incoming viewing key, and only the hashes of
 * the message-signing and fallback public keys.
 */
export type Pq1frAccountKeys = {
  masterNullifierSecretKey: Fr;
  masterOutgoingViewingSecretKey: Fr;
  masterTaggingSecretKey: Fr;
  postQuantumKeyPair: { publicKey: PostQuantumPublicKey; secretKey: Uint8Array };
  mspkMHash: Fr;
  fbpkMHash: Fr;
};

/**
 * The {@link Pq1frAccountKeys} a key store holds for the account with secret `secretKey` (`aztec_state/pq1fr/SPEC.md`
 * §4): the pq1-fr counterpart of `deriveKeys`. The message-signing secret is derived only to hash it and is not returned.
 */
export function pq1frAccountKeysFromSecret(secretKey: Fr): Pq1frAccountKeys {
  const keys = derivePq1frKeys(secretKey);
  return {
    masterNullifierSecretKey: keys.masterNullifierSecretKey,
    masterOutgoingViewingSecretKey: keys.masterOutgoingViewingSecretKey,
    masterTaggingSecretKey: keys.masterTaggingSecretKey,
    postQuantumKeyPair: keys.postQuantumKeyPair,
    mspkMHash: keys.publicKeys.mspkMHash,
    fbpkMHash: keys.publicKeys.fbpkMHash,
  };
}
