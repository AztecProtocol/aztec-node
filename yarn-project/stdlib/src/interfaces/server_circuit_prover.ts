import type { EpochZkvmProofInputs, EpochZkvmProofResult } from '../proofs/epoch_zkvm_job.js';
import type { LeanVmMergeInputs, LeanVmMergeResult } from '../proofs/leanvm_merge_job.js';
import type { Tx } from '../tx/tx.js';

/**
 * Generates the proofs of the epoch.
 */
export interface ServerCircuitProver {
  /**
   * Runs the zkVM epoch program on the input and returns the proof L1 receives with the digest the program committed to.
   * @param inputs - The program input and the digest it must commit to.
   * @param signal - Cancels the run.
   * @param epochNumber - The epoch the input belongs to.
   */
  proveEpochZkvm(
    inputs: EpochZkvmProofInputs,
    signal?: AbortSignal,
    epochNumber?: number,
  ): Promise<EpochZkvmProofResult>;

  /**
   * Runs one merge of the epoch's leanVM aggregate (`leanvm-aggregator merge`).
   * @param inputs - The merge's children (client proofs with the statements before them, or two merge nodes).
   * @param signal - Cancels the run.
   * @param epochNumber - The epoch the merge belongs to.
   */
  proveLeanVmMerge(inputs: LeanVmMergeInputs, signal?: AbortSignal, epochNumber?: number): Promise<LeanVmMergeResult>;
}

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
