import { RollupAbi } from '@aztec-foundation/l1-artifacts';

import { type EpochBlobOpening, getEpochBlobOpeningInputs, verifyEpochBlobOpening } from '@aztec-labs/blob-lib';
import {
  type RollupContract,
  type ViemCommitteeAttestations,
  computeAttestationsHash,
} from '@aztec-labs/ethereum/contracts';
import type { L1TxUtils } from '@aztec-labs/ethereum/l1-tx-utils';
import { CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, type LoggerBindings, createLogger } from '@aztec-labs/foundation/log';
import { bufferToHex } from '@aztec-labs/foundation/string';
import { Timer } from '@aztec-labs/foundation/timer';
import type { PublisherConfig, TxSenderConfig } from '@aztec-labs/sequencer-client';
import type { Proof } from '@aztec-labs/stdlib/proofs';
import type { CheckpointHeader, EpochProofPublicInputs } from '@aztec-labs/stdlib/rollup';
import type { L1PublishProofStats } from '@aztec-labs/stdlib/stats';
import { type TelemetryClient, getTelemetryClient } from '@aztec-labs/telemetry-client';
import { type Hex, type TransactionReceipt, encodeFunctionData, formatEther, formatGwei } from 'viem';

import { type EstimatedSubmitProofStats, ProverNodePublisherMetrics } from './metrics.js';

function getEpochProofArgs(publicInputs: EpochProofPublicInputs) {
  return {
    previousArchive: publicInputs.previousArchiveRoot.toString(),
    endArchive: publicInputs.endArchiveRoot.toString(),
    outHash: publicInputs.outHash.toString(),
    previousInboxRollingHash: publicInputs.previousInboxRollingHash.toString(),
    endInboxRollingHash: publicInputs.endInboxRollingHash.toString(),
    proverId: EthAddress.fromField(publicInputs.proverId).toString(),
  };
}

/**
 * The arguments of the rollup's `getEpochOutputDigest` view for a proof submission of the given range: the ones the
 * submission sends, with the headers of every checkpoint of the range.
 */
export function getEpochOutputDigestArgs(args: {
  fromCheckpoint: CheckpointNumber;
  toCheckpoint: CheckpointNumber;
  publicInputs: EpochProofPublicInputs;
  blobOpening: EpochBlobOpening;
  headers: CheckpointHeader[];
}) {
  return [
    BigInt(args.fromCheckpoint),
    BigInt(args.toCheckpoint),
    getEpochProofArgs(args.publicInputs),
    args.headers.map(header => header.toViem()),
    getEpochBlobOpeningInputs(args.blobOpening),
  ] as const;
}

/** Arguments to the submitEpochProof method of the rollup contract */
export type L1SubmitEpochProofArgs = {
  epochSize: number;
  previousArchive: Fr;
  endArchive: Fr;
  endTimestamp: Fr;
  outHash: Fr;
  proverId: Fr;
  headers: CheckpointHeader[];
  proof: Proof;
};

/**
 * Result of a proof submission attempt. `'already-submitted'` means this prover had already registered a proof of
 * the same length for the epoch on L1, so nothing was sent; it is not a failure. For a full proof, only a full-epoch
 * registration counts: a proof registered while the epoch was still open is non-full, so a full proof is resent to
 * replace it.
 */
export type SubmitEpochProofResult = 'published' | 'already-submitted' | 'failed';

/** Maximum number of times one epoch proof is sent to L1, counting resends after it ran out of gas. */
const MAX_SUBMIT_EPOCH_PROOF_ATTEMPTS = 3;

export class ProverNodePublisher {
  private metrics: ProverNodePublisherMetrics;

  protected log: Logger;

  protected rollupContract: RollupContract;

  protected proofSubmissionTarget: Hex;

  public readonly l1TxUtils: L1TxUtils;

  constructor(
    config: TxSenderConfig & PublisherConfig,
    deps: {
      rollupContract: RollupContract;
      l1TxUtils: L1TxUtils;
      proofSubmissionTarget?: EthAddress;
      telemetry?: TelemetryClient;
    },
    bindings?: LoggerBindings,
  ) {
    const telemetry = deps.telemetry ?? getTelemetryClient();

    this.metrics = new ProverNodePublisherMetrics(telemetry, 'ProverNode');
    this.log = createLogger('prover-node:l1-tx-publisher', bindings);

    this.rollupContract = deps.rollupContract;
    this.proofSubmissionTarget = deps.proofSubmissionTarget?.toString() ?? deps.rollupContract.address;
    this.l1TxUtils = deps.l1TxUtils;
  }

  public getRollupContract() {
    return this.rollupContract;
  }

  public getSenderAddress() {
    return this.l1TxUtils.getSenderAddress();
  }

  public async submitEpochProof(args: {
    epochNumber: EpochNumber;
    fromCheckpoint: CheckpointNumber;
    toCheckpoint: CheckpointNumber;
    publicInputs: EpochProofPublicInputs;
    proof: Proof;
    blobOpening: EpochBlobOpening;
    attestations: ViemCommitteeAttestations;
    headers: CheckpointHeader[];
    /** Whether the range covers the whole epoch. Governs whether an already-overtaken proof is still worth sending. */
    kind: 'full' | 'partial';
    /** Wall-clock deadline (proof-submission window end) past which the L1 tx should stop retrying. */
    deadline?: Date;
  }): Promise<SubmitEpochProofResult> {
    const { epochNumber, fromCheckpoint, toCheckpoint, publicInputs } = args;
    const ctx = { epochNumber, fromCheckpoint, toCheckpoint };

    const timer = new Timer();

    // The rollup reverts on a second submission from the same prover for the same epoch and length, so don't
    // spend gas on one. Reachable when re-running an epoch we have already submitted a proof for, which is
    // not a failure: our reward shares for it are already registered. The one exception is a full-epoch proof
    // replacing a non-full registration, which is the only way to get the activity-score increase for the epoch.
    const proverId = EthAddress.fromField(publicInputs.proverId);
    const length = toCheckpoint - fromCheckpoint + 1;
    const [registered, registeredFullEpoch] = await Promise.all([
      this.rollupContract.getHasSubmittedProof(epochNumber, length, proverId),
      this.rollupContract.getHasSubmittedFullEpochProof(epochNumber, length, proverId),
    ]);
    if (registeredFullEpoch || (registered && args.kind === 'partial')) {
      this.log.warn(`Skipping epoch proof submission as prover already submitted a proof for this epoch`, {
        ...ctx,
        proverId,
        length,
      });
      return 'already-submitted';
    }
    if (registered) {
      // L1 did not count the earlier proof as covering the whole epoch when it was submitted, e.g. it was sent
      // while the epoch was still open: our own partial proof, or a third party proving under our prover id.
      // If L1 does not count this proof as full either, the rollup rejects it and this returns 'failed' rather than
      // 'already-submitted'. That is unlikely: a full session only starts once the epoch is complete, and proving a
      // whole epoch takes long enough that the proof lands after the epoch has closed on L1. The remaining case is
      // an under-attested checkpoint of the epoch still pending after our range when we resend. Gas estimation
      // catches the revert before anything is sent.
      this.log.warn(`Resubmitting full epoch proof to replace a non-full registration of the same length`, {
        ...ctx,
        proverId,
        length,
      });
    }

    // Validate epoch proof range and hashes are correct before submitting
    const provenPrefixLength = await this.validateEpochProofSubmission(args);

    let sent = await this.sendSubmitEpochProofTx(args, provenPrefixLength);
    for (let attempt = 1; sent?.receipt.status === 'reverted' && attempt < MAX_SUBMIT_EPOCH_PROOF_ATTEMPTS; attempt++) {
      const gasLimit = await this.getOutOfGasRetryGasLimit(args, provenPrefixLength, sent.gasLimit);
      if (gasLimit === undefined) {
        break;
      }
      this.metrics.recordFailedTx();
      this.log.warn(`Resending epoch proof with a fresh gas limit after it ran out of gas`, {
        ...ctx,
        revertedTxHash: sent.receipt.transactionHash,
        revertedGasLimit: sent.gasLimit,
        gasLimit,
        attempt: attempt + 1,
      });
      sent = await this.sendSubmitEpochProofTx(args, provenPrefixLength, gasLimit);
    }

    if (!sent) {
      this.log.error(`Failed to mine submitEpochProof tx`, undefined, ctx);
      return 'failed';
    }
    const txReceipt = sent.receipt;

    // Tx was mined successfully
    if (txReceipt.status === 'success') {
      const tx = await this.l1TxUtils.getTransactionStats(txReceipt.transactionHash);
      const stats: L1PublishProofStats = {
        gasPrice: txReceipt.effectiveGasPrice,
        gasUsed: txReceipt.gasUsed,
        transactionHash: txReceipt.transactionHash,
        calldataGas: tx!.calldataGas,
        calldataSize: tx!.calldataSize,
        sender: tx!.sender,
        blobDataGas: 0n,
        blobGasUsed: 0n,
        eventName: 'proof-published-to-l1',
      };
      this.log.info(`Published epoch proof to L1 rollup contract`, { ...stats, ...ctx });
      this.metrics.recordSubmitProof(timer.ms(), stats);
      return 'published';
    }

    this.metrics.recordFailedTx();
    this.log.error(`Rollup submitEpochProof tx reverted ${txReceipt.transactionHash}`, undefined, ctx);
    return 'failed';
  }

  private async validateEpochProofSubmission(args: {
    fromCheckpoint: CheckpointNumber;
    toCheckpoint: CheckpointNumber;
    publicInputs: EpochProofPublicInputs;
    proof: Proof;
    blobOpening: EpochBlobOpening;
    attestations: ViemCommitteeAttestations;
    headers: CheckpointHeader[];
    kind: 'full' | 'partial';
  }): Promise<number> {
    const { fromCheckpoint, toCheckpoint, publicInputs, blobOpening, attestations, kind } = args;

    // Check that the checkpoint numbers match the expected epoch to be proven
    const { pending, proven } = await this.rollupContract.getTips();
    // A partial proof shorter than what is already proven earns nothing: rewards go only to provers holding
    // shares in the epoch's longest proven length, which a shorter range can never reach. A full-epoch proof
    // always matches that length, and the rollup accepts any proof whose predecessor is proven, so it still
    // registers our shares once the proven tip has run past this epoch entirely (another prover proving into a
    // later one) and stays worth sending until the epoch's submission window closes.
    if (kind === 'partial' && proven > toCheckpoint) {
      throw new Error(
        `Cannot submit epoch proof for ${fromCheckpoint}-${toCheckpoint} as proven checkpoint is ${proven}`,
      );
    }
    // toCheckpoint can't be greater than pending
    if (toCheckpoint > pending) {
      throw new Error(
        `Cannot submit epoch proof for ${fromCheckpoint}-${toCheckpoint} as proposed checkpoint is ${pending}`,
      );
    }

    // Check the archive for the immediate checkpoint before the epoch
    const checkpointLog = await this.rollupContract.getCheckpoint(CheckpointNumber(fromCheckpoint - 1));
    if (!publicInputs.previousArchiveRoot.equals(checkpointLog.archive)) {
      throw new Error(
        `Previous archive root mismatch: ${publicInputs.previousArchiveRoot.toString()} !== ${checkpointLog.archive.toString()}`,
      );
    }

    // Check the archive for the last checkpoint in the epoch
    const endCheckpointLog = await this.rollupContract.getCheckpoint(toCheckpoint);
    if (!publicInputs.endArchiveRoot.equals(endCheckpointLog.archive)) {
      throw new Error(
        `End archive root mismatch: ${publicInputs.endArchiveRoot.toString()} !== ${endCheckpointLog.archive.toString()}`,
      );
    }

    // The rollup only checks the attestations of the last checkpoint in the range, against the hash it stored
    // when that checkpoint was proposed. Checking it here turns a byte-level divergence into a named error
    // instead of an opaque `Rollup__InvalidAttestations` revert once the tx is mined.
    const submittedAttestationsHash = computeAttestationsHash(attestations);
    if (submittedAttestationsHash !== endCheckpointLog.attestationsHash.toString()) {
      throw new Error(
        `Attestations hash mismatch for checkpoint ${toCheckpoint}: ` +
          `${submittedAttestationsHash} !== ${endCheckpointLog.attestationsHash.toString()}`,
      );
    }

    // The rollup opens the blobs with the point evaluation precompile on (D, 0, 0, E). Checking it here turns a
    // wrong opening into a named error before a transaction is sent.
    if (!verifyEpochBlobOpening(blobOpening)) {
      throw new Error(
        `Epoch blob opening rejected by the point evaluation: D=${bufferToHex(blobOpening.d.compress())} E=${bufferToHex(blobOpening.e.compress())}`,
      );
    }

    // The production rollup advances the proven tip and accounts for rewards atomically. A later proof may
    // advance it further before inclusion; the contract accepts any already-proven prefix, including a shorter one.
    return Math.max(0, proven - fromCheckpoint + 1);
  }

  /**
   * Estimates what submitting the epoch proof would have cost on L1 without actually sending it.
   * Runs the same validation as `submitEpochProof`, encodes the calldata, estimates gas, and records metrics.
   * Used when proof publishing is disabled (e.g. PROVER_NODE_DISABLE_PROOF_PUBLISH=true on mainnet).
   */
  public async analyzeEpochProofSubmission(args: {
    epochNumber: EpochNumber;
    fromCheckpoint: CheckpointNumber;
    toCheckpoint: CheckpointNumber;
    publicInputs: EpochProofPublicInputs;
    proof: Proof;
    blobOpening: EpochBlobOpening;
    attestations: ViemCommitteeAttestations;
    headers: CheckpointHeader[];
    /** Whether the range covers the whole epoch. Governs whether an already-overtaken proof is still worth sending. */
    kind: 'full' | 'partial';
  }): Promise<void> {
    const { epochNumber, fromCheckpoint, toCheckpoint } = args;

    const provenPrefixLength = await this.validateEpochProofSubmission(args);

    const data = this.encodeSubmitEpochProofCalldata(args, provenPrefixLength);
    const senderAddress = this.l1TxUtils.getSenderAddress();

    const [gasLimit, feesPerGas, latestBlock] = await Promise.all([
      this.l1TxUtils.estimateGas(senderAddress.toString() as `0x${string}`, { to: this.proofSubmissionTarget, data }),
      this.l1TxUtils.getFeesPerGas(),
      this.l1TxUtils.client.getBlock({ blockTag: 'latest' }),
    ]);

    const baseFeePerGas = latestBlock.baseFeePerGas ?? 0n;
    const { maxPriorityFeePerGas } = feesPerGas;

    const effectiveFeePerGas = baseFeePerGas + maxPriorityFeePerGas;
    const estimatedTotalFee = gasLimit * effectiveFeePerGas;

    const stats: EstimatedSubmitProofStats = {
      gasLimit,
      baseFeePerGas,
      maxPriorityFeePerGas,
      estimatedTotalFee,
    };

    this.log.info(`Estimated epoch proof submission cost (not submitted)`, {
      epochNumber,
      fromCheckpoint,
      toCheckpoint,
      gasLimit: gasLimit.toString(),
      baseFeePerGas: formatGwei(baseFeePerGas),
      maxPriorityFeePerGas: formatGwei(maxPriorityFeePerGas),
      estimatedTotalFeeEth: formatEther(estimatedTotalFee),
    });

    this.metrics.recordEstimatedSubmitProof(stats);
  }

  private encodeSubmitEpochProofCalldata(
    args: {
      fromCheckpoint: CheckpointNumber;
      toCheckpoint: CheckpointNumber;
      publicInputs: EpochProofPublicInputs;
      proof: Proof;
      blobOpening: EpochBlobOpening;
      attestations: ViemCommitteeAttestations;
      headers: CheckpointHeader[];
    },
    provenPrefixLength: number,
  ): Hex {
    return encodeFunctionData({
      abi: RollupAbi,
      functionName: 'submitEpochRootProof',
      args: [this.getSubmitEpochProofArgs(args, provenPrefixLength)],
    });
  }

  private async sendSubmitEpochProofTx(
    args: {
      fromCheckpoint: CheckpointNumber;
      toCheckpoint: CheckpointNumber;
      deadline?: Date;
      publicInputs: EpochProofPublicInputs;
      proof: Proof;
      blobOpening: EpochBlobOpening;
      attestations: ViemCommitteeAttestations;
      headers: CheckpointHeader[];
    },
    provenPrefixLength: number,
    gasLimit?: bigint,
  ): Promise<{ receipt: TransactionReceipt; gasLimit: bigint } | undefined> {
    const txArgs = [this.getSubmitEpochProofArgs(args, provenPrefixLength)] as const;

    this.log.info(`Submitting epoch proof to L1 rollup contract`, {
      proofSize: args.proof.withoutPublicInputs().length,
      fromCheckpoint: args.fromCheckpoint,
      toCheckpoint: args.toCheckpoint,
      gasLimit,
    });
    const data = encodeFunctionData({
      abi: RollupAbi,
      functionName: 'submitEpochRootProof',
      args: txArgs,
    });
    try {
      const { receipt, state } = await this.l1TxUtils.sendAndMonitorTransaction(
        { to: this.proofSubmissionTarget, data },
        { ...(gasLimit !== undefined && { gasLimit }), txTimeoutAt: args.deadline },
      );
      if (receipt.status !== 'success') {
        const errorMsg = await this.l1TxUtils.tryGetErrorFromRevertedTx(
          data,
          {
            args: [...txArgs],
            functionName: 'submitEpochRootProof',
            abi: RollupAbi,
            address: this.proofSubmissionTarget,
          },
          /*blobInputs*/ undefined,
          /*stateOverride*/ [],
        );
        this.log.error(`Rollup submit epoch proof tx reverted with ${errorMsg ?? 'unknown error'}`, undefined, {
          txHash: receipt.transactionHash,
          gasUsed: receipt.gasUsed,
          gasLimit: state.gasLimit,
        });
      }
      return { receipt, gasLimit: state.gasLimit };
    } catch (err) {
      this.log.error(`Rollup submit epoch proof failed`, err);
      return undefined;
    }
  }

  /**
   * Returns the gas limit to resend a reverted proof tx with, or undefined if it should not be resent.
   *
   * L1 state changes between our estimate and inclusion can raise the proof's gas cost without invalidating it. A
   * receipt does not say why a tx reverted, so a proof is resent only if a fresh estimate at the latest state succeeds
   * and asks for more gas than the reverted tx had: a revert the rollup would repeat fails the estimate, and a revert
   * that was not out of gas gets no larger limit.
   */
  private async getOutOfGasRetryGasLimit(
    args: {
      fromCheckpoint: CheckpointNumber;
      toCheckpoint: CheckpointNumber;
      publicInputs: EpochProofPublicInputs;
      proof: Proof;
      blobOpening: EpochBlobOpening;
      attestations: ViemCommitteeAttestations;
      headers: CheckpointHeader[];
    },
    provenPrefixLength: number,
    revertedGasLimit: bigint,
  ): Promise<bigint | undefined> {
    const data = this.encodeSubmitEpochProofCalldata(args, provenPrefixLength);
    try {
      const gasLimit = await this.l1TxUtils.estimateGas(this.l1TxUtils.getSenderAddress().toString(), {
        to: this.proofSubmissionTarget,
        data,
      });
      return gasLimit > revertedGasLimit ? gasLimit : undefined;
    } catch (err) {
      this.log.warn(`Not resending reverted epoch proof: gas estimation fails at the latest state`, {
        fromCheckpoint: args.fromCheckpoint,
        toCheckpoint: args.toCheckpoint,
        err,
      });
      return undefined;
    }
  }

  private getSubmitEpochProofArgs(
    args: {
      fromCheckpoint: CheckpointNumber;
      toCheckpoint: CheckpointNumber;
      publicInputs: EpochProofPublicInputs;
      proof: Proof;
      blobOpening: EpochBlobOpening;
      attestations: ViemCommitteeAttestations;
      headers: CheckpointHeader[];
    },
    provenPrefixLength: number,
  ) {
    // Returns arguments for EpochProofLib.sol -> submitEpochRootProof()
    const proofHex: Hex = bufferToHex(args.proof.withoutPublicInputs());
    const headers = args.headers.map(header => header.toViem());
    return {
      start: BigInt(args.fromCheckpoint),
      end: BigInt(args.toCheckpoint),
      args: getEpochProofArgs(args.publicInputs),
      provenCheckpointFees: headers
        .slice(0, provenPrefixLength)
        .map(({ coinbase, accumulatedFees }) => ({ coinbase, accumulatedFees })),
      headers: headers.slice(provenPrefixLength),
      attestations: args.attestations,
      blobInputs: getEpochBlobOpeningInputs(args.blobOpening),
      proof: proofHex,
    };
  }
}
