import { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { type ProofUri, type ProvingJobId, makeProvingJobId } from '@aztec-labs/stdlib/interfaces/server';
import type { ProvingRequestType } from '@aztec-labs/stdlib/proofs';

export function makeRandomProvingJobId(epochNumber?: EpochNumber, type = 0 as ProvingRequestType): ProvingJobId {
  return makeProvingJobId(epochNumber ?? EpochNumber(1), type, randomBytes(8).toString('hex'));
}

export function makeInputsUri(): ProofUri {
  return randomBytes(8).toString('hex') as ProofUri;
}

export function makeOutputsUri(): ProofUri {
  return randomBytes(8).toString('hex') as ProofUri;
}
