import type { Logger } from '@aztec-labs/foundation/log';

import type { KernelProverConfig } from '../config/index.js';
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
  return { prover, hostFactory: options.hostFactory, statementBinding: config.zkvmStatementBinding };
}
