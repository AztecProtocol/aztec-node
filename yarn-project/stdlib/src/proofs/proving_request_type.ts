import type { ZodFor } from '@aztec-labs/foundation/schemas';
import { z } from 'zod';

/**
 * The kinds of proving job the broker queues. A job type is added here together with its input and result schemas
 * in `interfaces/proving-job.ts` and its handler in the proving agent.
 */
export enum ProvingRequestType {
  /** Runs the zkVM epoch program on the input the epoch input builder wrote. */
  EPOCH_ZKVM_PROOF,
  /** One 2-to-1 merge of the epoch's leanVM aggregate (`leanvm-aggregator merge`). */
  LEANVM_MERGE,
}

export const ProvingRequestTypeSchema = z.nativeEnum(ProvingRequestType) as unknown as ZodFor<ProvingRequestType>;
