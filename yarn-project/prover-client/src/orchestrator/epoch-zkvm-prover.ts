import type { ARCHIVE_HEIGHT } from '@aztec-labs/constants';
import type { EpochNumber } from '@aztec-labs/foundation/branded-types';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { Tuple } from '@aztec-labs/foundation/serialize';
import type { Proof } from '@aztec-labs/stdlib/proofs';
import type { EpochProofPublicInputs } from '@aztec-labs/stdlib/rollup';
import type { BlockHeader } from '@aztec-labs/stdlib/tx';

/**
 * Thrown by `EpochZkvmProver.prove` when the proof was cancelled, so callers can tell a cancellation apart from a
 * genuine proving failure (and choose to rebuild and retry instead of failing the epoch).
 */
export class TopTreeCancelledError extends Error {
  constructor(reason = 'Epoch proving cancelled') {
    super(reason);
    this.name = 'TopTreeCancelledError';
  }
}

/** What the epoch proof needs to know about one checkpoint of the epoch. */
export type CheckpointZkvmInputs = {
  l2ToL1MsgsPerBlock: Fr[][][];
  blobFields: Fr[];
  previousBlockHeader: BlockHeader;
  previousArchiveSiblingPath: Tuple<Fr, typeof ARCHIVE_HEIGHT>;
};

/** The proof of an epoch together with the public inputs L1 checks it against. */
export type EpochZkvmProof = {
  publicInputs: EpochProofPublicInputs;
  proof: Proof;
};

/**
 * The single place the epoch proof comes from. It will call the zkVM program that proves the whole epoch; until that
 * is wired in, `prove` fails.
 */
export class EpochZkvmProver {
  private cancelled = false;

  /** Proves the epoch made of the given contiguous checkpoints. */
  public prove(
    _epochNumber: EpochNumber,
    _checkpoints: CheckpointZkvmInputs[],
    _signal?: AbortSignal,
  ): Promise<EpochZkvmProof> {
    if (this.cancelled) {
      return Promise.reject(new TopTreeCancelledError());
    }
    return Promise.reject(new Error('The epoch proof comes from the zkVM, which is not wired in yet'));
  }

  /** Cancels the proof; `abortJobs` asks the prover to abort the jobs it has queued at the broker. */
  public cancel(_options: { abortJobs: boolean } = { abortJobs: true }) {
    this.cancelled = true;
  }

  public stop(): Promise<void> {
    return Promise.resolve();
  }
}
