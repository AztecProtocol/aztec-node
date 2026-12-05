import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import type { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import {
  type LeanVmKernelStub,
  type LeanVmReducedField,
  type LeanVmTxProof,
  leanVmStatementToKernel,
} from '@aztec-labs/stdlib/proofs';
import type { BlockHeader, PrivateExecutionResult, TxExecutionRequest } from '@aztec-labs/stdlib/tx';

import {
  type CompiledCallProofOutput,
  type ZkVmCompiledCallBackend,
  ZkVmCompiledCallOnlyError,
  proveCompiledCallOfTx,
} from './compiled_call.js';
import type { ZkVmTxHostFactory, ZkVmTxProofOutput, ZkVmTxProver } from './zkvm_tx_prover.js';

/** What the PXE needs to prove txs on the zkVM backend. */
export type ZkVmBackend = {
  prover: ZkVmTxProver;
  hostFactory: ZkVmTxHostFactory;
  /** Overrides the statement's stand-in protocol contracts hash in the kernel layout (default: the statement's). */
  protocolContractsHash?: Fr;
  /** `digest-only`: statement values >= r are emitted reduced instead of refused (see `zkvmStatementBinding`). */
  statementBinding?: 'strict' | 'digest-only';
  /** Compiled-call mode: also prove the compiled program of one call and check its PCPI binding PXE-side. */
  compiledCall?: ZkVmCompiledCallBackend;
};

/** Output of {@link proveTxWithZkVm}. */
export type ZkVmTxProvingOutput = {
  publicInputs: PrivateKernelTailCircuitPublicInputs;
  proof: LeanVmTxProof;
  /** Kernel fields the statement does not determine (filled by stubs). */
  stubbed: LeanVmKernelStub[];
  /** Statement values >= r emitted reduced (digest-only binding only; a strict node refuses the tx on these). */
  reduced: LeanVmReducedField[];
  cycles: number;
  timings: ZkVmTxProofOutput['timings'];
  /** The compiled-call proof, in compiled-call mode. */
  compiledCall?: CompiledCallProofOutput;
};

/**
 * Proves a tx on the zkVM: opens a host session over the PXE's stores, runs one execute+prove of the tx program, and
 * rebuilds the private kernel tail public inputs from the proven v1a statement (spec S1). The statement and the kernel
 * are built from the same values and checked with `statementMatchesKernel`, as the node does in strict binding.
 */
export async function proveTxWithZkVm(
  backend: ZkVmBackend,
  args: {
    txRequest: TxExecutionRequest;
    privateExecutionResult: PrivateExecutionResult;
    anchorBlockHeader: BlockHeader;
  },
): Promise<ZkVmTxProvingOutput> {
  let compiledCall: CompiledCallProofOutput | undefined;
  if (backend.compiledCall) {
    compiledCall = await proveCompiledCallOfTx(backend.compiledCall, args.privateExecutionResult);
    if (backend.compiledCall.only) {
      throw new ZkVmCompiledCallOnlyError(compiledCall);
    }
  }
  const host = await backend.hostFactory.open(args);
  const { proof, statement, cycles, timings } = await backend.prover.prove(host);
  const { publicInputs, stubbed, reduced } = leanVmStatementToKernel(statement, {
    anchorBlockHeader: args.anchorBlockHeader,
    vkTreeRoot: getVKTreeRoot(),
    protocolContractsHash: backend.protocolContractsHash,
    outOfRange: backend.statementBinding === 'digest-only' ? 'reduce' : 'refuse',
  });
  return { publicInputs, proof, stubbed, reduced, cycles, timings, compiledCall };
}
