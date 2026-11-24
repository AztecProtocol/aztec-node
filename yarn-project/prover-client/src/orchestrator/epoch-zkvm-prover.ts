import { type ARCHIVE_HEIGHT, PAIRING_POINTS_SIZE } from '@aztec-labs/constants';
import type { CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import type { Tuple } from '@aztec-labs/foundation/serialize';
import { Timer } from '@aztec-labs/foundation/timer';
import type { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import { EpochZkvmProofInputs, Proof } from '@aztec-labs/stdlib/proofs';
import type { EpochProofPublicInputs } from '@aztec-labs/stdlib/rollup';
import type { BlockHeader } from '@aztec-labs/stdlib/tx';
import { mkdtemp, readFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import type { BrokerCircuitProverFacade } from '../proving_broker/broker_prover_facade.js';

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
  checkpoint: Checkpoint;
  previousInboxRollingHash: Fr;
  l2ToL1MsgsPerBlock: Fr[][][];
  blobFields: Fr[];
  previousBlockHeader: BlockHeader;
  previousArchiveSiblingPath: Tuple<Fr, typeof ARCHIVE_HEIGHT>;
};

/** The proof of an epoch together with the public inputs L1 checks it against. */
export type EpochZkvmProof = {
  publicInputs: EpochProofPublicInputs;
  proof: Proof;
  /** The digest of the epoch program's output that L1 must rebuild from the submission. Unset for a mock proof. */
  digest?: Buffer32;
};

/** How the epoch proof is made: `mock` returns a zero proof, `zisk-execute` runs the epoch program in ZisK's emulator. */
export type EpochProofMode = 'mock' | 'zisk-execute';

/** What `EpochZkvmProver` needs from the epoch input feeder of the prover node. */
export interface EpochInputSource {
  /** Writes the input of the epoch's checkpoints, which must be exactly `expected`, to `outPath`. */
  finish(
    epoch: EpochNumber,
    expected: readonly { number: CheckpointNumber; archive: { root: Fr } }[],
    outPath: string,
  ): Promise<{ outPath: string; digest: Buffer }>;
  /** Releases the epoch's state in the builder. */
  abort(epoch: EpochNumber): Promise<void>;
}

/** Everything an `EpochZkvmProver` is made from. Without an `inputSource` the prover is in `mock` mode. */
export type EpochZkvmProverDeps = {
  proverId: EthAddress;
  facade?: Pick<BrokerCircuitProverFacade, 'proveEpochZkvm'>;
  inputSource?: EpochInputSource;
  log?: Logger;
};

/** The public inputs of the epoch made of the given contiguous checkpoints, as L1 checks them. */
export function computeEpochProofPublicInputs(
  checkpoints: readonly Pick<CheckpointZkvmInputs, 'checkpoint' | 'previousInboxRollingHash'>[],
  proverId: EthAddress,
): EpochProofPublicInputs {
  const first = checkpoints[0];
  const last = checkpoints[checkpoints.length - 1];
  return {
    previousArchiveRoot: first.checkpoint.header.lastArchiveRoot,
    endArchiveRoot: last.checkpoint.archive.root,
    outHash: last.checkpoint.header.epochOutHash,
    previousInboxRollingHash: first.previousInboxRollingHash,
    endInboxRollingHash: last.checkpoint.header.inboxRollingHash,
    proverId: proverId.toField(),
  };
}

/**
 * The single place the epoch proof comes from. In `zisk-execute` mode it takes the epoch's input from the builder
 * and has an agent run the epoch program on it in ZisK's emulator, which returns a fake proof together with the digest
 * the program committed. In `mock` mode it returns a zero proof without running anything.
 */
export class EpochZkvmProver {
  private readonly log: Logger;
  private readonly abort = new AbortController();
  private readonly cancelledPromise: Promise<never>;
  private cancelled = false;

  constructor(private readonly deps: EpochZkvmProverDeps) {
    this.log = deps.log ?? createLogger('prover-client:epoch-zkvm-prover');
    this.cancelledPromise = new Promise<never>((_, reject) => {
      this.abort.signal.addEventListener('abort', () => reject(new TopTreeCancelledError()), { once: true });
    });
    this.cancelledPromise.catch(() => {});
  }

  public get mode(): EpochProofMode {
    return this.deps.inputSource ? 'zisk-execute' : 'mock';
  }

  /** Proves the epoch made of the given contiguous checkpoints. */
  public async prove(
    epochNumber: EpochNumber,
    checkpoints: CheckpointZkvmInputs[],
    signal?: AbortSignal,
  ): Promise<EpochZkvmProof> {
    if (this.cancelled) {
      throw new TopTreeCancelledError();
    }
    const publicInputs = computeEpochProofPublicInputs(checkpoints, this.deps.proverId);
    const { inputSource, facade } = this.deps;
    if (!inputSource) {
      return { publicInputs, proof: Proof.empty() };
    }
    if (!facade) {
      throw new Error('The epoch prover in zisk-execute mode needs the broker facade');
    }

    const timer = new Timer();
    const dir = await mkdtemp(join(tmpdir(), 'epoch-input-'));
    try {
      const built = await inputSource.finish(
        epochNumber,
        checkpoints.map(c => c.checkpoint),
        join(dir, 'input.bin'),
      );
      const inputs = new EpochZkvmProofInputs(await readFile(built.outPath), Buffer32.fromBuffer(built.digest));
      this.log.info(`Built the input of epoch ${epochNumber}: ${inputs.input.length} bytes`, {
        epochNumber,
        inputBytes: inputs.input.length,
        digest: inputs.expectedDigest.toString(),
        durationMs: timer.ms(),
      });

      const jobSignal = signal ? AbortSignal.any([signal, this.abort.signal]) : this.abort.signal;
      const result = await Promise.race([facade.proveEpochZkvm(inputs, jobSignal, epochNumber), this.cancelledPromise]);
      this.log.info(`Ran the epoch program for epoch ${epochNumber} in ${result.steps} steps`, {
        epochNumber,
        steps: result.steps,
        digest: result.digest.toString(),
        durationMs: timer.ms(),
      });

      await inputSource.abort(epochNumber).catch(err => this.log.warn(`Error releasing epoch ${epochNumber}`, err));
      // The proof's bytes are all it holds, as the zero proof's are: report no public inputs so none are sliced off.
      return {
        publicInputs,
        proof: new Proof(result.proof, PAIRING_POINTS_SIZE),
        digest: result.digest,
      };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /**
   * Cancels the proof. With `abortJobs` the job at the broker is aborted too. The builder's epoch stays open, so a
   * later session over the same checkpoints can finish it.
   */
  public cancel(options: { abortJobs: boolean } = { abortJobs: true }) {
    this.cancelled = true;
    if (options.abortJobs) {
      this.abort.abort();
    }
  }

  public stop(): Promise<void> {
    return Promise.resolve();
  }
}
