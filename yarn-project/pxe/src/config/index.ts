import {
  type ConfigMappingsType,
  booleanConfigHelper,
  enumConfigHelper,
  getConfigFromMappings,
  numberConfigHelper,
  parseBooleanEnv,
} from '@aztec-labs/foundation/config';
import { getEnv } from '@aztec-labs/foundation/config/env';
import { type ChainConfig, chainConfigMappings } from '@aztec-labs/stdlib/config';
import { type DataStoreConfig, dataConfigMappings } from '@aztec-labs/stdlib/kv-store';

export { getPackageInfo } from './package_info.js';
export * from '../hooks/index.js';

/**
 * Configuration settings for the prover factory
 */
export interface KernelProverConfig {
  /** Whether we are running with real proofs */
  proverEnabled?: boolean;
  /**
   * Which backend proves a tx in `proveTx`: `chonk` runs the private kernel loop (bb ChonkProof); `zkvm` runs one
   * leanVM execute+prove of the tx program and attaches a LeanVmTxProof. Simulation always uses the kernel path.
   */
  proverBackend?: ProverBackend;
  /**
   * zkVM backend: where the tx program's zkDSL source is (a file path on servers, a URL in browsers); it is read and
   * passed to `loadProgram` as text. Required when `proverBackend` is `zkvm` unless the entrypoint is given the source.
   */
  zkvmTxProgram?: string;
  /**
   * zkVM backend: the ZK size class the tx is proved in (leanVM-bake `zk_class::CLASSES`, 1 = c20, 2 = c21; the node's
   * default policy admits these). 0: an unclassed plain proof, for nodes with `LEANVM_ALLOW_ANY_PROOF=1` only.
   */
  zkvmSizeClass?: number;
  /** zkVM backend: the tx program's bytecode padding, log2 (the node's programs file `minLog` for it). */
  zkvmMinLog?: number;
  /** zkVM backend: log2 of the inverse FRI rate passed to prove (package default when unset). */
  zkvmLogInvRate?: number;
  /** zkVM backend: verify the proof locally before returning it. */
  zkvmVerifyAfterProve?: boolean;
  /**
   * zkVM backend: the statement binding of the nodes the tx goes to. `strict` (default) refuses statement values >=
   * the BN254 modulus (spec S1). `digest-only` emits them reduced mod r in `Tx.data` (and logs them), for nodes in
   * `LEANVM_STATEMENT_BINDING=digest-only` (with `LEANVM_ALLOW_DIGEST_ONLY=1`) until client hashes are on pq1-fr.
   * Never on a network.
   */
  zkvmStatementBinding?: ZkVmStatementBinding;
  /**
   * zkVM backend: the TxStatement version the tx program commits to. `v1a` (default) for gen.py's hand-written
   * programs; `v3` for rev 4 programs, whose statement is built from the kernel public inputs and the block header
   * the host session gives. It must match the program: the guest's public input is the digest of that statement.
   */
  zkvmStatementVersion?: ZkVmStatementVersion;
  /**
   * zkVM backend: `tx` proves the tx program only. `compiled-call` also proves the compiled program of one private call
   * (`zkvmCompiledCallSelector`) and checks PXE-side that its public input is the ACIR_PUBLIC digest of the simulated
   * PCPI; without a tx program, proving stops after that check (nodes take only v1a tx proofs). `compiled-tx` proves
   * the tx with the Noir->leanVM compiler's composed program of the simulated calls (`options.zkvm.compiledTx`); the
   * proof commits to the v1a statement the PXE builds from its own simulation. Prototype.
   */
  zkvmMode?: ZkVmMode;
  /**
   * zkVM compiled-tx mode: `<artifact name>.<function name>` of calls left out of the composed program (with their
   * callees); their effects are then not in the tx. E.g. `HandshakeRegistry.non_interactive_handshake`.
   */
  zkvmCompiledTxStub?: string[];
  /** zkVM compiled-call mode: selector (hex) of the call to prove, e.g. Token `transfer((Field),u128)`. */
  zkvmCompiledCallSelector?: string;
}

/** Modes of the zkVM backend. */
export const ZKVM_MODES = ['tx', 'compiled-call', 'compiled-tx'] as const;
/** See {@link KernelProverConfig.zkvmMode}. */
export type ZkVmMode = (typeof ZKVM_MODES)[number];

/** Statement bindings the zkVM backend can build `Tx.data` for. */
export const ZKVM_STATEMENT_BINDINGS = ['strict', 'digest-only'] as const;
/** See {@link KernelProverConfig.zkvmStatementBinding}. */
export type ZkVmStatementBinding = (typeof ZKVM_STATEMENT_BINDINGS)[number];

/**
 * TxStatement versions the zkVM backend can prove: `v1a` for gen.py's hand-written tx programs, `v3` for rev 4 tx
 * programs (leanVM-bake docs/vm-rev4/E-interface.md §3b).
 */
export const ZKVM_STATEMENT_VERSIONS = ['v1a', 'v3'] as const;
/** See {@link KernelProverConfig.zkvmStatementVersion}. */
export type ZkVmStatementVersion = (typeof ZKVM_STATEMENT_VERSIONS)[number];

/** Tx proving backends of the PXE. */
export const PROVER_BACKENDS = ['chonk', 'zkvm'] as const;
/** A tx proving backend of the PXE. */
export type ProverBackend = (typeof PROVER_BACKENDS)[number];

/**
 * Configuration settings for the block synchronizer.
 */
export interface BlockSynchronizerConfig {
  /** Maximum amount of blocks to pull from the stream in one request when synchronizing */
  l2BlockBatchSize: number;
  /** Which chain tip to sync to (proposed, checkpointed, proven, finalized) */
  syncChainTip?: 'proposed' | 'checkpointed' | 'proven' | 'finalized';
  /**
   * Whether PXE should automatically sync with the node before each operation (simulate, prove, profile,
   * execute utility, get private events, update contract). When disabled, callers (e.g. wallets) are
   * responsible for calling `pxe.sync()` explicitly
   */
  autoSync: boolean;
}

/**
 * Configuration settings for the contract sync service.
 */
export interface ContractSyncConfig {
  /**
   * Whether PXE speculatively syncs contracts it predicts will follow the one requested, running them concurrently
   * with it instead of waiting for execution to reach them. When enabled, repeated flows sync faster, but a wrong
   * prediction spends unnecessary node requests syncing contracts the operation never uses.
   *
   * Experimental, off by default.
   */
  concurrentContractSyncEnabled: boolean;
}

/** Message delivery policy. */
export interface MessagingConfig {
  /**
   * pq1-fr: refuse unconstrained delivery to a recipient with no registered post-quantum public key instead of falling
   * back to a random secret (which raises a `Pq1frRecipientUnregistered` warning). The fallback trusts the node's
   * answer that the recipient has no key; with this set, a node that withholds the registry's logs blocks the send
   * rather than making the message undiscoverable.
   */
  requireRecipientRegistration?: boolean;
}

export type PXEConfig = KernelProverConfig &
  DataStoreConfig &
  ChainConfig &
  BlockSynchronizerConfig &
  ContractSyncConfig &
  MessagingConfig;

export type CliPXEOptions = {
  /** Custom Aztec Node URL to connect to  */
  nodeUrl?: string;
};

export const pxeConfigMappings: ConfigMappingsType<PXEConfig> = {
  ...dataConfigMappings,
  ...chainConfigMappings,
  l2BlockBatchSize: {
    env: 'PXE_L2_BLOCK_BATCH_SIZE',
    ...numberConfigHelper(50),
    description: 'Maximum amount of blocks to pull from the stream in one request when synchronizing',
  },
  // TODO: We're losing this feature in moving to bb.js api.
  // Reimplement it as a setting that dumps the msgpack data on the bb.js backend if needed.
  // bbSkipCleanup: {
  //   env: 'BB_SKIP_CLEANUP',
  //   description: 'True to skip cleanup of temporary files for debugging purposes',
  //   ...booleanConfigHelper(),
  // },
  proverEnabled: {
    env: 'PXE_PROVER_ENABLED',
    description: 'Enable real proofs',
    ...booleanConfigHelper(true),
  },
  proverBackend: {
    env: 'PXE_PROVER_BACKEND',
    description: 'Tx proving backend: chonk (private kernel loop) or zkvm (leanVM tx program, prototype)',
    ...enumConfigHelper([...PROVER_BACKENDS], 'chonk'),
  },
  zkvmTxProgram: {
    env: 'PXE_ZKVM_TX_PROGRAM',
    description: 'zkVM backend: path or URL of the leanVM tx program',
  },
  zkvmSizeClass: {
    env: 'PXE_ZKVM_SIZE_CLASS',
    description: 'zkVM backend: ZK size class id the tx is proved in (1 = c20, 2 = c21; 0 = unclassed plain proof)',
    ...numberConfigHelper(1),
  },
  zkvmMinLog: {
    env: 'PXE_ZKVM_MIN_LOG',
    description: "zkVM backend: the tx program's bytecode padding, log2 (the node programs file's minLog)",
    ...numberConfigHelper(0),
  },
  zkvmLogInvRate: {
    env: 'PXE_ZKVM_LOG_INV_RATE',
    description: 'zkVM backend: log2 inverse FRI rate (package default when unset)',
    parseEnv: (val: string) => Number(val),
  },
  requireRecipientRegistration: {
    env: 'PXE_REQUIRE_RECIPIENT_REGISTRATION',
    description:
      'pq1-fr: refuse unconstrained delivery to a recipient with no registered post-quantum public key instead of using a random secret',
    ...booleanConfigHelper(false),
  },
  zkvmVerifyAfterProve: {
    env: 'PXE_ZKVM_VERIFY_AFTER_PROVE',
    description: 'zkVM backend: verify the proof locally before returning it',
    ...booleanConfigHelper(false),
  },
  zkvmStatementBinding: {
    env: 'PXE_ZKVM_STATEMENT_BINDING',
    description: 'zkVM backend: strict (refuse statement values >= r) or digest-only (emit them reduced; prototype)',
    ...enumConfigHelper([...ZKVM_STATEMENT_BINDINGS], 'strict'),
  },
  zkvmStatementVersion: {
    env: 'PXE_ZKVM_STATEMENT_VERSION',
    description: "zkVM backend: the tx program's TxStatement version, v1a (gen.py programs) or v3 (rev 4 programs)",
    ...enumConfigHelper([...ZKVM_STATEMENT_VERSIONS], 'v1a'),
  },
  zkvmMode: {
    env: 'PXE_ZKVM_MODE',
    description:
      'zkVM backend: tx (tx program), compiled-call (also prove one compiled call, PXE-side check) or compiled-tx (the compiler composes the simulated calls into the tx program); prototype',
    ...enumConfigHelper([...ZKVM_MODES], 'tx'),
  },
  zkvmCompiledCallSelector: {
    env: 'PXE_ZKVM_COMPILED_CALL_SELECTOR',
    description: 'zkVM compiled-call mode: function selector (hex) of the call to prove',
  },
  zkvmCompiledTxStub: {
    env: 'PXE_ZKVM_COMPILED_TX_STUB',
    description:
      'zkVM compiled-tx mode: comma-separated Contract.function labels of calls left out of the composed program',
    parseEnv: (val: string) =>
      val
        .split(',')
        .map(s => s.trim())
        .filter(s => s.length > 0),
    defaultValue: [],
  },
  syncChainTip: {
    env: 'PXE_SYNC_CHAIN_TIP',
    description: 'Which chain tip to sync to (proposed, checkpointed, proven, finalized)',
    ...enumConfigHelper(['proposed', 'checkpointed', 'proven', 'finalized'], 'proposed'),
  },
  autoSync: {
    env: 'PXE_AUTO_SYNC',
    description:
      'Whether PXE syncs with the node automatically before each operation. Disable to let the caller (e.g. a wallet) drive syncs explicitly via pxe.sync().',
    ...booleanConfigHelper(true),
  },
  concurrentContractSyncEnabled: {
    env: 'PXE_CONCURRENT_CONTRACT_SYNC_ENABLED',
    description:
      'Whether PXE speculatively syncs contracts it predicts will follow the one requested, running them concurrently with it. Repeated flows sync faster, but a wrong prediction spends unnecessary node requests. Experimental, off by default.',
    ...booleanConfigHelper(false),
  },
};

/**
 * Creates an instance of PXEConfig out of environment variables using sensible defaults for integration testing if not set.
 */
export function getPXEConfig(): PXEConfig {
  return getConfigFromMappings<PXEConfig>(pxeConfigMappings);
}

export const pxeCliConfigMappings: ConfigMappingsType<CliPXEOptions> = {
  nodeUrl: {
    env: 'AZTEC_NODE_URL',
    description: 'Custom Aztec Node URL to connect to',
  },
};

export const allPxeConfigMappings: ConfigMappingsType<CliPXEOptions & PXEConfig> = {
  ...pxeConfigMappings,
  ...pxeCliConfigMappings,
  ...dataConfigMappings,
  proverEnabled: {
    env: 'PXE_PROVER_ENABLED',
    parseEnv: (val: string) => parseBooleanEnv(val) || !!getEnv().NETWORK,
    description: 'Enable real proofs',
    isBoolean: true,
    defaultValue: true,
  },
};

/**
 * Creates an instance of CliPxeOptions out of environment variables
 */
export function getCliPXEOptions(): CliPXEOptions & PXEConfig {
  const pxeConfig = getPXEConfig();
  const cliOptions = getConfigFromMappings<CliPXEOptions>(pxeCliConfigMappings);
  return {
    ...pxeConfig,
    ...cliOptions,
    proverEnabled: pxeConfig.proverEnabled,
  };
}
