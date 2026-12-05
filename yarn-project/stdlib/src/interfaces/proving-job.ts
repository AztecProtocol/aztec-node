import { EpochNumber, EpochNumberSchema } from '@aztec-labs/foundation/branded-types';
import type { ZodFor } from '@aztec-labs/foundation/schemas';
import { z } from 'zod';

import { EpochZkvmProofInputs, EpochZkvmProofResult } from '../proofs/epoch_zkvm_job.js';
import { LeanVmMergeInputs, LeanVmMergeResult } from '../proofs/leanvm_merge_job.js';
import { ProvingRequestType, ProvingRequestTypeSchema } from '../proofs/proving_request_type.js';

export const ProvingJobInputs = z.discriminatedUnion('type', [
  z.object({ type: z.literal(ProvingRequestType.EPOCH_ZKVM_PROOF), inputs: EpochZkvmProofInputs.schema }),
  z.object({ type: z.literal(ProvingRequestType.LEANVM_MERGE), inputs: LeanVmMergeInputs.schema }),
]);
export type ProvingJobInputs = z.infer<typeof ProvingJobInputs>;

export type ProvingJobInputsMap = {
  [ProvingRequestType.EPOCH_ZKVM_PROOF]: EpochZkvmProofInputs;
  [ProvingRequestType.LEANVM_MERGE]: LeanVmMergeInputs;
};

export function getProvingJobInputClassFor(type: ProvingRequestType): {
  fromBuffer(buffer: Buffer): { toBuffer(): Buffer };
} {
  switch (type) {
    case ProvingRequestType.EPOCH_ZKVM_PROOF:
      return EpochZkvmProofInputs;
    case ProvingRequestType.LEANVM_MERGE:
      return LeanVmMergeInputs;
    default: {
      const _exhaustive: never = type;
      throw new Error(`Cannot find circuit inputs class for proving type ${type}`);
    }
  }
}

export const ProvingJobResult = z.discriminatedUnion('type', [
  z.object({ type: z.literal(ProvingRequestType.EPOCH_ZKVM_PROOF), result: EpochZkvmProofResult.schema }),
  z.object({ type: z.literal(ProvingRequestType.LEANVM_MERGE), result: LeanVmMergeResult.schema }),
]);
export type ProvingJobResult = z.infer<typeof ProvingJobResult>;
export type ProvingJobResultsMap = {
  [ProvingRequestType.EPOCH_ZKVM_PROOF]: EpochZkvmProofResult;
  [ProvingRequestType.LEANVM_MERGE]: LeanVmMergeResult;
};

export const ProvingJobId = z.string();

export type ProofUri = string & z.$brand<'ProvingJobUri'>;
export const ProofUri: ZodFor<ProofUri> = z.string().transform(value => value as ProofUri);

export type ProvingJobId = z.infer<typeof ProvingJobId>;

type ProvingJobShape = {
  id: ProvingJobId;
  type: ProvingRequestType;
  epochNumber: EpochNumber;
  inputsUri: ProofUri;
};

export const ProvingJob: z.ZodType<ProvingJobShape, any> = z.object({
  id: ProvingJobId,
  type: ProvingRequestTypeSchema,
  epochNumber: EpochNumberSchema,
  inputsUri: ProofUri,
});

export const makeProvingJobId = (epochNumber: EpochNumber, type: ProvingRequestType, inputsHash: string) => {
  return `${epochNumber}:${ProvingRequestType[type]}:${inputsHash}`;
};

export const getEpochFromProvingJobId = (id: ProvingJobId): EpochNumber => {
  const components = id.split(':');
  const epochNumber = components.length < 1 ? Number.NaN : parseInt(components[0], 10);
  if (!Number.isSafeInteger(epochNumber) || epochNumber < 0) {
    throw new Error(`Proving Job ID ${id} does not contain valid epoch`);
  }
  return EpochNumber(epochNumber);
};

export type ProvingJob = z.infer<typeof ProvingJob>;

export const ProvingJobFulfilledResult = z.object({
  status: z.literal('fulfilled'),
  value: ProofUri,
});
export type ProvingJobFulfilledResult = z.infer<typeof ProvingJobFulfilledResult>;

export const ProvingJobRejectedResult = z.object({
  status: z.literal('rejected'),
  reason: z.string(),
});
export type ProvingJobRejectedResult = z.infer<typeof ProvingJobRejectedResult>;

/**
 * The result of a job that was cancelled by its producer. Unlike a fulfilled or rejected result it
 * is not truly terminal: re-enqueuing the same job id revives it, so an abort never permanently
 * blocks a proof from being produced.
 */
export const ProvingJobAbortedResult = z.object({
  status: z.literal('aborted'),
});
export type ProvingJobAbortedResult = z.infer<typeof ProvingJobAbortedResult>;

export const ProvingJobSettledResult = z.discriminatedUnion('status', [
  ProvingJobFulfilledResult,
  ProvingJobRejectedResult,
  ProvingJobAbortedResult,
]);
export type ProvingJobSettledResult = z.infer<typeof ProvingJobSettledResult>;

export const ProvingJobStatus = z.discriminatedUnion('status', [
  z.object({ status: z.literal('in-queue') }),
  z.object({ status: z.literal('in-progress') }),
  z.object({ status: z.literal('not-found') }),
  ProvingJobFulfilledResult,
  ProvingJobRejectedResult,
  ProvingJobAbortedResult,
]);
export type ProvingJobStatus = z.infer<typeof ProvingJobStatus>;
