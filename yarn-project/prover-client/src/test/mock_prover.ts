import { times } from '@aztec-labs/foundation/collection';
import {
  type ProvingJob,
  type ProvingJobId,
  type ProvingJobProducer,
  type ProvingJobStatus,
  type ServerCircuitProver,
} from '@aztec-labs/stdlib/interfaces/server';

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

export class MockProver implements ServerCircuitProver {}
