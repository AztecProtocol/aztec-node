import type { Tx } from '../tx/tx.js';

/**
 * Generates the proofs of the epoch. It has no methods until the zkVM proving calls are added to it.
 */
export interface ServerCircuitProver {}

export type IVCProofVerificationResult = {
  // The result of verification
  valid: boolean;
  // The duration of the verification in milliseconds
  durationMs: number;
  // The total duration, including proof serialisation and file-system cleanup
  totalDurationMs: number;
};

/**
 * A verifier used by nodes to check tx proofs are valid.
 */
export interface ClientProtocolCircuitVerifier {
  /**
   * Verifies the private protocol circuit's proof. Rejects, instead of reporting the proof invalid, when the proof
   * could not be checked (for example, when the proving backend is unavailable).
   * @param tx - The tx to verify the proof of
   * @returns Whether the proof is valid, with verification timings
   */
  verifyProof(tx: Tx): Promise<IVCProofVerificationResult>;

  /**
   * Stop the verifier.
   */
  stop(): Promise<void>;
}
