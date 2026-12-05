import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { times } from '@aztec-labs/foundation/collection';
import type {
  ProvingJob,
  ProvingJobId,
  ProvingJobProducer,
  ProvingJobStatus,
  ServerCircuitProver,
} from '@aztec-labs/stdlib/interfaces/server';
import {
  type EpochZkvmProofInputs,
  EpochZkvmProofResult,
  type LeanVmMergeInputs,
  LeanVmMergeResult,
} from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { createHash } from 'crypto';

import { InlineProofStore, type ProofStore } from '../proving_broker/proof_store/index.js';
import { ProvingAgent } from '../proving_broker/proving_agent.js';
import { ProvingBroker } from '../proving_broker/proving_broker.js';
import { InMemoryBrokerDatabase } from '../proving_broker/proving_broker_database/memory.js';

export class TestBroker implements ProvingJobProducer {
  private broker: ProvingBroker;
  private agents: ProvingAgent[];

  constructor(
    agentCount: number,
    prover: ServerCircuitProver,
    private proofStore: ProofStore = new InlineProofStore(),
    agentPollInterval = 100,
  ) {
    this.broker = new ProvingBroker(new InMemoryBrokerDatabase());
    this.agents = times(
      agentCount,
      () => new ProvingAgent(this.broker, proofStore, prover, undefined, agentPollInterval),
    );
  }

  public async start() {
    await this.broker.start();
    this.agents.forEach(agent => agent.start());
  }

  public async stop() {
    await Promise.all(this.agents.map(agent => agent.stop()));
    await this.broker.stop();
  }

  public getProofStore(): ProofStore {
    return this.proofStore;
  }

  enqueueProvingJob(job: ProvingJob): Promise<ProvingJobStatus> {
    return this.broker.enqueueProvingJob(job);
  }
  getProvingJobStatus(id: ProvingJobId): Promise<ProvingJobStatus> {
    return this.broker.getProvingJobStatus(id);
  }
  cancelProvingJob(id: string): Promise<void> {
    return this.broker.cancelProvingJob(id);
  }

  getCompletedJobs(ids: ProvingJobId[]): Promise<ProvingJobId[]> {
    return this.broker.getCompletedJobs(ids);
  }
}

/** A prover that returns a fake proof of the digest the input expects, without running anything. */
export class MockProver implements ServerCircuitProver {
  public proveEpochZkvm(inputs: EpochZkvmProofInputs): Promise<EpochZkvmProofResult> {
    return Promise.resolve(new EpochZkvmProofResult(Buffer.alloc(0), inputs.expectedDigest, 0));
  }

  /** A fake node: the sha256 of the inputs behind an empty claims block, chained from and to zero. */
  public proveLeanVmMerge(inputs: LeanVmMergeInputs): Promise<LeanVmMergeResult> {
    const node = Buffer.concat([Buffer.alloc(8), createHash('sha256').update(inputs.toBuffer()).digest()]);
    return Promise.resolve(new LeanVmMergeResult(node, Buffer32.ZERO, Buffer32.ZERO, 0));
  }
}
