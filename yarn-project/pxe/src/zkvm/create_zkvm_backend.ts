import type { Logger } from '@aztec-labs/foundation/log';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { protocolContractsHash } from '@aztec-labs/protocol-contracts';
import { FunctionSelector } from '@aztec-labs/stdlib/abi';

import type { KernelProverConfig } from '../config/index.js';
import type { ZkVmCompiledCallBackend, ZkVmCompiledCallModule } from './compiled_call.js';
import type { ZkVmTxComposer } from './compiled_tx.js';
import type { ZkVmBackend } from './prove_tx_zkvm.js';
import { type ZkVmModule, ZkVmPackageTxProver, type ZkVmTxHostFactory } from './zkvm_tx_prover.js';

/** zkVM wiring an entrypoint takes from its caller. */
export type ZkVmCreationOptions = {
  /** The `@aztec/zkvm` build to use. Server entrypoints import the package when omitted; browser ones require it. */
  module?: ZkVmModule;
  /** The PXE oracle bridge answering the guest's host calls. */
  hostFactory: ZkVmTxHostFactory;
  /** The tx program's zkDSL source (text or UTF-8 bytes), instead of reading `config.zkvmTxProgram`. */
  program?: string | Uint8Array;
  /** Compiled-call mode (`zkvmMode: 'compiled-call'`): lowers and proves the target call's compiled program. */
  compiledCall?: ZkVmCompiledCallModule;
  /** Compiled-tx mode (`zkvmMode: 'compiled-tx'`): composes the simulated calls into the tx program. */
  compiledTx?: ZkVmTxComposer;
};

function compiledCallBackend(
  config: KernelProverConfig,
  options: ZkVmCreationOptions | undefined,
  only: boolean,
): ZkVmCompiledCallBackend | undefined {
  if (config.zkvmMode !== 'compiled-call') {
    return undefined;
  }
  if (!options?.compiledCall) {
    throw new Error(`PXE zkvmMode 'compiled-call' needs options.zkvm.compiledCall (the compiled-call module)`);
  }
  if (!config.zkvmCompiledCallSelector) {
    throw new Error(`PXE zkvmMode 'compiled-call' needs config.zkvmCompiledCallSelector`);
  }
  return {
    module: options.compiledCall,
    target: { selector: FunctionSelector.fromString(config.zkvmCompiledCallSelector) },
    logInvRate: config.zkvmLogInvRate,
    verifyAfterProve: config.zkvmVerifyAfterProve,
    only,
  };
}

/** The tx prover of a compiled-call-only backend: never reached, since proving stops after the compiled call. */
const NO_TX_PROVER: ZkVmBackend['prover'] = {
  prove: () => Promise.reject(new Error('no zkVM tx program configured')),
};
/** The host factory of a compiled-call-only backend (never opened, as above). */
const NO_TX_HOST: ZkVmBackend['hostFactory'] = {
  open: () => Promise.reject(new Error('no zkVM tx program configured')),
};

/** Builds the PXE's zkVM backend, or returns undefined when `config.proverBackend` is not `zkvm`. */
export async function createZkVmBackend(
  config: KernelProverConfig,
  options: ZkVmCreationOptions | undefined,
  loadModule: (() => Promise<ZkVmModule>) | undefined,
  log: Logger,
  /** Reads `config.zkvmTxProgram` (a file path on servers, a URL in browsers) into the program source. */
  readProgram?: (location: string) => Promise<string | Uint8Array>,
): Promise<ZkVmBackend | undefined> {
  if (config.proverBackend !== 'zkvm') {
    return undefined;
  }
  if (config.zkvmMode === 'compiled-tx') {
    if (!options?.compiledTx) {
      throw new Error(`PXE zkvmMode 'compiled-tx' needs options.zkvm.compiledTx (the compiler's tx composer)`);
    }
    let zkvm = options.module;
    if (!zkvm) {
      if (!loadModule) {
        throw new Error(`PXE proverBackend 'zkvm' needs options.zkvm.module in this environment`);
      }
      zkvm = await loadModule();
    }
    // The composed program replaces the tx program and its host session: no tx program or host factory is used.
    return {
      prover: NO_TX_PROVER,
      hostFactory: options.hostFactory ?? NO_TX_HOST,
      statementBinding: config.zkvmStatementBinding,
      compiledTx: {
        composer: options.compiledTx,
        zkvm,
        stub: config.zkvmCompiledTxStub ?? [],
        sizeClass: config.zkvmSizeClass ?? 0,
        minLog: config.zkvmMinLog,
        logInvRate: config.zkvmLogInvRate,
        verifyAfterProve: config.zkvmVerifyAfterProve,
        protocolContractsHash,
        vkTreeRoot: getVKTreeRoot(),
      },
    };
  }
  const compiledOnly =
    config.zkvmMode === 'compiled-call' && options?.program === undefined && config.zkvmTxProgram === undefined;
  if (compiledOnly) {
    return {
      prover: NO_TX_PROVER,
      hostFactory: options?.hostFactory ?? NO_TX_HOST,
      statementBinding: config.zkvmStatementBinding,
      compiledCall: compiledCallBackend(config, options, true),
    };
  }
  if (!options?.hostFactory) {
    throw new Error(`PXE proverBackend 'zkvm' needs options.zkvm.hostFactory (the PXE oracle bridge)`);
  }
  // The package's loadProgram takes the source itself, so a configured location is read here.
  let program = options.program;
  if (program === undefined && config.zkvmTxProgram !== undefined) {
    if (!readProgram) {
      throw new Error(`PXE proverBackend 'zkvm' cannot read ${config.zkvmTxProgram} here: pass options.zkvm.program`);
    }
    program = await readProgram(config.zkvmTxProgram);
  }
  if (program === undefined) {
    throw new Error(`PXE proverBackend 'zkvm' needs config.zkvmTxProgram or options.zkvm.program`);
  }
  let zkvm = options.module;
  if (!zkvm) {
    if (!loadModule) {
      throw new Error(`PXE proverBackend 'zkvm' needs options.zkvm.module in this environment`);
    }
    zkvm = await loadModule();
  }
  const prover = new ZkVmPackageTxProver(
    zkvm,
    {
      program,
      sizeClass: config.zkvmSizeClass ?? 1,
      minLog: config.zkvmMinLog,
      logInvRate: config.zkvmLogInvRate,
      verifyAfterProve: config.zkvmVerifyAfterProve,
      statementVersion: config.zkvmStatementVersion,
    },
    log,
  );
  return {
    prover,
    hostFactory: options.hostFactory,
    statementBinding: config.zkvmStatementBinding,
    compiledCall: compiledCallBackend(config, options, false),
  };
}
