import { optional } from '@aztec-labs/foundation/schemas';
import type { FieldsOf } from '@aztec-labs/foundation/types';
import { z } from 'zod';

import { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { ChonkProof } from '../proofs/chonk_proof.js';
import { LeanVmTxProof } from '../proofs/leanvm_tx_proof.js';
import type { OffchainEffect } from './offchain_effect.js';
import {
  PrivateExecutionResult,
  collectOffchainEffects,
  collectSortedContractClassLogs,
} from './private_execution_result.js';
import { type ProvingStats, ProvingTimingsSchema } from './profiling.js';
import type { PxeWarning } from './pxe_warning.js';
import { Tx } from './tx.js';
import type { TxHash } from './tx_hash.js';

export class TxProvingResult {
  constructor(
    public privateExecutionResult: PrivateExecutionResult,
    public publicInputs: PrivateKernelTailCircuitPublicInputs,
    public chonkProof: ChonkProof,
    public stats?: ProvingStats,
    /** leanVM client proof when the tx was proven on the zkVM backend; `chonkProof` is then empty. */
    public leanVmProof: LeanVmTxProof = LeanVmTxProof.empty(),
  ) {}

  getTxHash(): Promise<TxHash> {
    // Equivalent to `(await this.toTx()).txHash` but skips walking the execution result tree to collect logs.
    return Tx.computeTxHash({ data: this.publicInputs });
  }

  async toTx(): Promise<Tx> {
    const contractClassLogs = collectSortedContractClassLogs(this.privateExecutionResult);

    return await Tx.create({
      data: this.publicInputs,
      chonkProof: this.chonkProof,
      leanVmProof: this.leanVmProof,
      contractClassLogFields: contractClassLogs,
      publicFunctionCalldata: this.privateExecutionResult.publicFunctionCalldata,
    });
  }

  getOffchainEffects(): OffchainEffect[] {
    return collectOffchainEffects(this.privateExecutionResult);
  }

  /** Warnings PXE raised during private execution (see {@link PxeWarning}). */
  getWarnings(): PxeWarning[] {
    return this.privateExecutionResult.warnings;
  }

  static get schema() {
    return z
      .object({
        privateExecutionResult: PrivateExecutionResult.schema,
        publicInputs: PrivateKernelTailCircuitPublicInputs.schema,
        chonkProof: ChonkProof.schema,
        leanVmProof: LeanVmTxProof.schema.optional(),
        timings: optional(ProvingTimingsSchema),
      })
      .transform(TxProvingResult.from);
  }

  static from(fields: Omit<FieldsOf<TxProvingResult>, 'leanVmProof'> & { leanVmProof?: LeanVmTxProof }) {
    return new TxProvingResult(
      fields.privateExecutionResult,
      fields.publicInputs,
      fields.chonkProof,
      undefined,
      fields.leanVmProof,
    );
  }

  static async random() {
    return new TxProvingResult(
      await PrivateExecutionResult.random(),
      PrivateKernelTailCircuitPublicInputs.empty(),
      ChonkProof.empty(),
    );
  }
}
