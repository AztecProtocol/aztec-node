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
  /** The tx program bytes, instead of loading `config.zkvmTxProgram`. */
  program?: Uint8Array;
};

/** Builds the PXE's zkVM backend, or returns undefined when `config.proverBackend` is not `zkvm`. */
export async function createZkVmBackend(
  config: KernelProverConfig,
  options: ZkVmCreationOptions | undefined,
  loadModule: (() => Promise<ZkVmModule>) | undefined,
  log: Logger,
): Promise<ZkVmBackend | undefined> {
  if (config.proverBackend !== 'zkvm') {
    return undefined;
  }
  if (!options?.hostFactory) {
    throw new Error(`PXE proverBackend 'zkvm' needs options.zkvm.hostFactory (the PXE oracle bridge)`);
  }
  const program = options.program ?? config.zkvmTxProgram;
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
      logInvRate: config.zkvmLogInvRate,
      verifyAfterProve: config.zkvmVerifyAfterProve,
    },
    log,
  );
  return { prover, hostFactory: options.hostFactory };
}
