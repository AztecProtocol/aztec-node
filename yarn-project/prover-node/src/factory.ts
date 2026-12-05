import type { Archiver } from '@aztec-labs/archiver';
import type { BlobClientInterface } from '@aztec-labs/blob-client/client';
import type { EpochCacheInterface } from '@aztec-labs/epoch-cache';
import { createEthereumChain } from '@aztec-labs/ethereum/chain';
import { makeL1HttpTransport } from '@aztec-labs/ethereum/client';
import { RollupContract } from '@aztec-labs/ethereum/contracts';
import { L1TxUtils } from '@aztec-labs/ethereum/l1-tx-utils';
import { PublisherManager } from '@aztec-labs/ethereum/publisher-manager';
import { loadLeanVmNativeVerifier } from '@aztec-labs/bb-prover/verifier';
import { pick } from '@aztec-labs/foundation/collection';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { DateProvider } from '@aztec-labs/foundation/timer';
import { KeystoreManager } from '@aztec-labs/node-keystore';
import { createL1TxUtilsFromSigners } from '@aztec-labs/node-lib/factories';
import { type ProverClientConfig, type ProverClientUserConfig, createProverClient } from '@aztec-labs/prover-client';
import { createAndStartProvingBroker } from '@aztec-labs/prover-client/broker';
import type { EpochInputSource } from '@aztec-labs/prover-client/orchestrator';
import {
  type ProverPublisherConfig,
  type ProverTxSenderConfig,
  PublisherManagerMetrics,
  getPublisherConfigFromProverConfig,
} from '@aztec-labs/sequencer-client';
import type { ContractDataSource } from '@aztec-labs/stdlib/contract';
import type {
  ITxProvider,
  ProverConfig,
  ProvingJobBroker,
  Service,
  WorldStateSynchronizer,
} from '@aztec-labs/stdlib/interfaces/server';
import { leanVmClientProofAccessor } from '@aztec-labs/stdlib/proofs';
import { L1Metrics, type TelemetryClient, getTelemetryClient } from '@aztec-labs/telemetry-client';
import { createPublicClient } from 'viem';

import type { SpecificProverNodeConfig } from './config.js';
import { EpochInputFeeder, type LeanVmBuilderRoute } from './epoch-builder/feeder.js';
import { SUBMIT_EPOCH_PROOF_REFERENCE_SEND } from './gas_constants.js';
import {
  LeanVmAggInputSource,
  LeanVmAggregator,
  LeanVmNativeInputSource,
  binaryTranscoder,
} from './leanvm-agg/index.js';
import { leanVmProgramLibraryOf } from './leanvm_library.js';
import { ProverNode } from './prover-node.js';
import { ProverPublisherFactory } from './prover-publisher-factory.js';

export type ProverNodeDeps = {
  telemetry?: TelemetryClient;
  log?: Logger;
  archiver: Archiver;
  publisherFactory?: ProverPublisherFactory;
  broker?: ProvingJobBroker;
  l1TxUtils?: L1TxUtils;
  dateProvider?: DateProvider;
  worldStateSynchronizer: WorldStateSynchronizer;
  p2pClient: { getTxProvider(): ITxProvider } & Partial<Service>;
  epochCache: EpochCacheInterface;
  blobClient: BlobClientInterface;
  keyStoreManager?: KeystoreManager;
};

/** Creates a new prover node subsystem given a config and dependencies */
export async function createProverNode(
  userConfig: SpecificProverNodeConfig &
    ProverConfig &
    ProverClientUserConfig &
    ProverPublisherConfig &
    ProverTxSenderConfig,
  deps: ProverNodeDeps,
) {
  const config = { ...userConfig };
  const telemetry = deps.telemetry ?? getTelemetryClient();
  const dateProvider = deps.dateProvider ?? new DateProvider();
  const log = deps.log ?? createLogger('prover');

  const { p2pClient, archiver, keyStoreManager, worldStateSynchronizer } = deps;

  // Extract the prover signers from the key store and verify that we have one.
  await keyStoreManager?.validateSigners();
  const proverSigners = keyStoreManager?.createProverSigners();

  if (proverSigners === undefined) {
    throw new Error('Failed to create prover key store configuration');
  } else if (proverSigners.signers.length === 0) {
    throw new Error('No prover signers found in the key store');
  }

  log.info(`Creating prover with publishers ${proverSigners.signers.map(signer => signer.address.toString()).join()}`);

  // Only consider user provided config if it is valid
  const proverIdInUserConfig = config.proverId === undefined || config.proverId.isZero() ? undefined : config.proverId;

  // ProverId: Take from key store if provided, otherwise from user config if valid, otherwise address of first signer
  const proverId = proverSigners.id ?? proverIdInUserConfig ?? proverSigners.signers[0].address;

  // Now create the prover client configuration from this.
  const proverClientConfig: ProverClientConfig = { ...config, proverId };

  const leanVmLibrary =
    config.proverNodeLeanVmAggregate && config.proverNodeLeanVmTxProof ? leanVmProgramLibraryOf(config, loadLeanVmNativeVerifier) : undefined;
  const leanVmRoute = leanVmLibrary && {
    library: leanVmLibrary,
    aggKeyDir:
      config.proverNodeLeanVmAggKeyDir ??
      (() => {
        throw new Error('PROVER_NODE_LEANVM_AGG_KEY_DIR must be set with PROVER_NODE_LEANVM_TX_PROOF');
      })(),
    vkTreeRoot: config.proverNodeLeanVmVkTreeRoot,
  };
  const epochInputFeeder = await createEpochInputFeeder(
    config,
    proverId,
    archiver,
    worldStateSynchronizer,
    log,
    leanVmRoute,
  );

  const broker = deps.broker ?? (await createAndStartProvingBroker(config, telemetry));

  // The aggregate route: the aggregator's merges go through the prover client's broker facade, which exists once the
  // client runs, and the epoch's input is the builder's with the aggregate in place of the transactions' proofs.
  let leanVmAggregator: LeanVmAggregator | undefined;
  let epochInputSource: EpochInputSource | undefined = epochInputFeeder;
  if (epochInputFeeder && leanVmLibrary) {
    leanVmAggregator = new LeanVmAggregator(() => prover.getFacade(), {}, leanVmClientProofAccessor(leanVmLibrary));
    epochInputSource = new LeanVmNativeInputSource(epochInputFeeder, leanVmAggregator);
  } else if (epochInputFeeder && config.proverNodeLeanVmAggregate) {
    if (!config.proverNodeLeanVmAggInputBuilderBin) {
      throw new Error('PROVER_NODE_LEANVM_AGG_INPUT_BUILDER_BIN must be set with PROVER_NODE_LEANVM_AGGREGATE');
    }
    leanVmAggregator = new LeanVmAggregator(() => prover.getFacade());
    epochInputSource = new LeanVmAggInputSource(
      epochInputFeeder,
      leanVmAggregator,
      binaryTranscoder(config.proverNodeLeanVmAggInputBuilderBin),
    );
  }

  const prover = await createProverClient(
    proverClientConfig,
    worldStateSynchronizer,
    broker,
    telemetry,
    epochInputSource,
  );

  const { l1RpcUrls: rpcUrls, l1ChainId: chainId } = config;
  const chain = createEthereumChain(rpcUrls, chainId);

  const publicClient = createPublicClient({
    chain: chain.chainInfo,
    transport: makeL1HttpTransport(config.l1RpcUrls, { timeout: config.l1HttpTimeoutMS }),
    pollingInterval: config.viemPollingIntervalMS,
  });

  const rollupContract = new RollupContract(publicClient, config.rollupAddress.toString());

  const l1TxUtils = deps.l1TxUtils
    ? [deps.l1TxUtils]
    : await createL1TxUtilsFromSigners(
        publicClient,
        proverSigners.signers,
        { ...config, scope: 'prover' },
        { telemetry, logger: log.createChild('l1-tx-utils'), dateProvider },
      );

  // Create a funder L1TxUtils from the keystore funding account (if configured)
  const fundingSigner = keyStoreManager?.createFundingSigner();
  let funderL1TxUtils: L1TxUtils | undefined;
  if (fundingSigner) {
    const [funder] = await createL1TxUtilsFromSigners(
      publicClient,
      [fundingSigner],
      { ...config, scope: 'prover' },
      { telemetry, logger: log.createChild('l1-tx-utils:funder'), dateProvider },
    );
    funderL1TxUtils = funder;
  }

  const publisherFactory =
    deps.publisherFactory ??
    new ProverPublisherFactory(config, {
      rollupContract,
      proofSubmissionTarget: config.proofSubmissionTargetAddress,
      publisherManager: new PublisherManager(l1TxUtils, getPublisherConfigFromProverConfig(config), {
        bindings: log.getBindings(),
        funder: funderL1TxUtils,
        metrics: new PublisherManagerMetrics(telemetry, 'prover'),
        referenceSend: config.proverNodeDisableProofPublish ? undefined : SUBMIT_EPOCH_PROOF_REFERENCE_SEND,
      }),
      telemetry,
    });

  const proverNodeConfig = {
    ...pick(
      config,
      'proverNodeMaxPendingJobs',
      'proverNodeMaxParallelBlocksPerEpoch',
      'proverNodePollingIntervalMs',
      'proverNodeEpochProvingDelayMs',
      'txGatheringMaxParallelRequests',
      'txGatheringIntervalMs',
      'txGatheringTimeoutMs',
      'proverNodeFailedEpochStore',
      'proverNodeDisableProofPublish',
      'proverNodeDisableFullEpochProving',
      'proverNodeEpochProof',
      'proverNodeEpochBuilderBin',
      'proverNodeLeanVmAggregate',
      'dataDirectory',
      'l1ChainId',
      'rollupVersion',
    ),
  };

  const l1Metrics = new L1Metrics(telemetry.getMeter('ProverNodeL1Metrics'), publicClient, l1TxUtils.length, 'prover');

  // Extract the shared delayer from the first L1TxUtils instance (all instances share the same delayer)
  const delayer = l1TxUtils[0]?.delayer;

  return new ProverNode(
    prover,
    publisherFactory,
    archiver,
    archiver,
    archiver,
    worldStateSynchronizer,
    p2pClient,
    rollupContract,
    l1Metrics,
    proverNodeConfig,
    telemetry,
    delayer,
    dateProvider,
    epochInputFeeder,
    leanVmAggregator,
  );
}

/** Creates and starts the epoch input feeder when the node's epoch proofs run through the epoch input builder. */
async function createEpochInputFeeder(
  config: Pick<SpecificProverNodeConfig, 'proverNodeEpochProof' | 'proverNodeEpochBuilderBin'>,
  proverId: EthAddress,
  archiver: Pick<Archiver, 'getL1Constants'> & ContractDataSource,
  worldState: Pick<WorldStateSynchronizer, 'getCommitted' | 'syncImmediate'>,
  log: Logger,
  leanVm?: LeanVmBuilderRoute,
): Promise<EpochInputFeeder | undefined> {
  if (config.proverNodeEpochProof !== 'zkvm') {
    return undefined;
  }
  if (!config.proverNodeEpochBuilderBin) {
    throw new Error("PROVER_NODE_EPOCH_BUILDER_BIN must be set when PROVER_NODE_EPOCH_PROOF is 'zkvm'");
  }
  const feeder = new EpochInputFeeder(
    { binary: config.proverNodeEpochBuilderBin, proverId, leanVm },
    { worldState, contractDataSource: archiver, l1Constants: await archiver.getL1Constants(), log },
  );
  await feeder.start();
  return feeder;
}

