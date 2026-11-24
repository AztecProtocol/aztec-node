import type { Fr } from '@aztec-labs/foundation/curves/bn254';

/** The public inputs of an epoch proof that L1 checks when the proof is submitted. */
export type EpochProofPublicInputs = {
  previousArchiveRoot: Fr;
  endArchiveRoot: Fr;
  outHash: Fr;
  previousInboxRollingHash: Fr;
  endInboxRollingHash: Fr;
  proverId: Fr;
};
