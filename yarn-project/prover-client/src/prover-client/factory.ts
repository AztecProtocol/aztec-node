import type {
  ForkMerkleTreeOperations,
  ProvingJobBroker,
  ReadonlyWorldStateAccess,
} from '@aztec-labs/stdlib/interfaces/server';
import { type TelemetryClient, getTelemetryClient } from '@aztec-labs/telemetry-client';

import type { ProverClientConfig } from '../config.js';
import type { EpochInputSource } from '../orchestrator/epoch-zkvm-prover.js';
import { ProverClient } from './prover-client.js';

export function createProverClient(
  config: ProverClientConfig,
  worldState: ForkMerkleTreeOperations & ReadonlyWorldStateAccess,
  broker: ProvingJobBroker,
  telemetry: TelemetryClient = getTelemetryClient(),
  epochInputSource?: EpochInputSource,
) {
  return ProverClient.new(config, worldState, broker, telemetry, epochInputSource);
}
