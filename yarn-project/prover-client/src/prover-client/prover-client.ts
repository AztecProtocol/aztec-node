import type { ACVMConfig, BBConfig } from '@aztec-labs/bb-prover';
import { times } from '@aztec-labs/foundation/collection';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import {
  type ActualProverConfig,
  type EpochProverManager,
  type ForkMerkleTreeOperations,
  type ProvingJobBroker,
  type ProvingJobConsumer,
  type ProvingJobProducer,
  type ReadonlyWorldStateAccess,
  type ServerCircuitProver,
  tryStop,
} from '@aztec-labs/stdlib/interfaces/server';
import { type TelemetryClient, getTelemetryClient } from '@aztec-labs/telemetry-client';

import type { ProverClientConfig } from '../config.js';
import { type EpochInputSource, EpochZkvmProver } from '../orchestrator/epoch-zkvm-prover.js';
import { BrokerCircuitProverFacade } from '../proving_broker/broker_prover_facade.js';
import { InlineProofStore, type ProofStore, createProofStore } from '../proving_broker/proof_store/index.js';
import { ProvingAgent } from '../proving_broker/proving_agent.js';
import { type ZiskExecuteConfig, createZkvmProver } from '../zkvm/index.js';

/**
 * The factory surface that the prover-node's epoch sessions depend on. Implemented by `ProverClient`.
 *
 * A single `BrokerCircuitProverFacade` is owned by `ProverClient`. The broker delivers each completed-job
 * notification exactly once (drained on the first `getCompletedJobs` poll), so multiple facades polling the same
 * broker race and lose notifications.
 */
export interface EpochProverFactory {
  getProverId(): EthAddress;
  createEpochZkvmProver(): EpochZkvmProver;
}

/** Manages proving of epochs relying on a pool of prover agents. */
export class ProverClient implements EpochProverManager, EpochProverFactory {
  private running = false;
  private agents: ProvingAgent[] = [];
  /**
   * The single broker facade shared by every epoch prover created from this client.
   * Constructed lazily on `start()` and torn down on `stop()` — see the comment on
   * `EpochProverFactory` for why a single shared facade is required.
   */
  private facade: BrokerCircuitProverFacade | undefined;

  private constructor(
    private config: ProverClientConfig,
    private worldState: ForkMerkleTreeOperations & ReadonlyWorldStateAccess,
    private orchestratorClient: ProvingJobProducer,
    private proofStore: ProofStore,
    private failedProofStore: ProofStore | undefined,
    private agentClient?: ProvingJobConsumer,
    private telemetry: TelemetryClient = getTelemetryClient(),
    private log: Logger = createLogger('prover-client:tx-prover'),
    private epochInputSource?: EpochInputSource,
  ) {}

  /**
   * Lazy-init the shared facade. The broker delivers each completed-job notification
   * exactly once (drained on the first `getCompletedJobs` poll), so we cannot start
   * a shared facade alongside the per-call facades that `createEpochProver` builds —
   * they would race for notifications and one side would silently drop them. Starting
   * the shared facade only on first use of one of the new factory methods keeps the
   * legacy `createEpochProver` path race-free.
   */
  public getFacade(): BrokerCircuitProverFacade {
    if (!this.running) {
      throw new Error('ProverClient is not running; call start() before using the broker facade.');
    }
    if (!this.facade) {
      this.facade = new BrokerCircuitProverFacade(
        this.orchestratorClient,
        this.proofStore,
        this.failedProofStore,
        undefined,
        this.log.getBindings(),
      );
      this.facade.start();
    }
    return this.facade;
  }

  public createEpochZkvmProver(): EpochZkvmProver {
    return new EpochZkvmProver({
      proverId: this.config.proverId,
      facade: this.epochInputSource ? this.getFacade() : undefined,
      inputSource: this.epochInputSource,
      log: this.log,
    });
  }

  public getProverId(): EthAddress {
    return this.config.proverId;
  }

  async updateProverConfig(config: Partial<ProverClientConfig>): Promise<void> {
    const newConfig = { ...this.config, ...config };

    if (
      newConfig.realProofs !== this.config.realProofs ||
      newConfig.proverAgentCount !== this.config.proverAgentCount
    ) {
      await this.stopAgents();
      await this.createAndStartAgents();
    }

    this.config = newConfig;
  }

  /**
   * Starts the prover instance
   */
  public async start(): Promise<void> {
    if (this.running) {
      return Promise.resolve();
    }

    this.running = true;
    await this.createAndStartAgents();
  }

  /**
   * Stops the prover instance
   */
  public async stop() {
    if (!this.running) {
      return;
    }
    this.running = false;
    await this.stopAgents();
    if (this.facade) {
      await tryStop(this.facade, this.log);
      this.facade = undefined;
    }
    await tryStop(this.orchestratorClient);
  }

  /**
   * Creates a new prover client and starts it
   * @param config - The prover configuration.
   * @param worldState - An instance of the world state
   * @returns An instance of the prover, constructed and started.
   */
  public static async new(
    config: ProverClientConfig,
    worldState: ForkMerkleTreeOperations & ReadonlyWorldStateAccess,
    broker: ProvingJobBroker,
    telemetry: TelemetryClient = getTelemetryClient(),
    epochInputSource?: EpochInputSource,
  ) {
    const proofStore = await createProofStore(config.proofStore);
    const failedProofStore = config.failedProofStore ? await createProofStore(config.failedProofStore) : undefined;
    const prover = new ProverClient(
      config,
      worldState,
      broker,
      proofStore,
      failedProofStore,
      broker,
      telemetry,
      undefined,
      epochInputSource,
    );
    await prover.start();
    return prover;
  }

  public getProvingJobSource(): ProvingJobConsumer {
    if (!this.agentClient) {
      throw new Error('Agent client not provided');
    }

    return this.agentClient;
  }

  private async createAndStartAgents(): Promise<void> {
    if (this.agents.length > 0) {
      throw new Error('Agents already started');
    }

    if (!this.agentClient) {
      throw new Error('Agent client not provided');
    }

    const proofStore = new InlineProofStore();
    const prover = await buildServerCircuitProver(this.config, this.telemetry);
    const bindings = this.log.getBindings();
    this.agents = times(
      this.config.proverAgentCount,
      () =>
        new ProvingAgent(this.agentClient!, proofStore, prover, [], this.config.proverAgentPollIntervalMs, bindings),
    );

    await Promise.all(this.agents.map(agent => agent.start()));
  }

  private async stopAgents() {
    await Promise.all(this.agents.map(agent => agent.stop()));
  }
}

export function buildServerCircuitProver(
  config: Omit<ActualProverConfig, 'enqueueConcurrency'> & ACVMConfig & BBConfig & ZiskExecuteConfig,
  _telemetry: TelemetryClient,
): Promise<ServerCircuitProver> {
  return Promise.resolve(createZkvmProver(config));
}
