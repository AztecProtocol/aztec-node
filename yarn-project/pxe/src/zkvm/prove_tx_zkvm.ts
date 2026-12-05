import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import type { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import {
  type LeanVmKernelStub,
  type LeanVmReducedField,
  type LeanVmTxProof,
  leanVmStatementToKernel,
  parseLeanVmStatementV3,
  statementV3MatchesKernel,
} from '@aztec-labs/stdlib/proofs';
import type { BlockHeader, PrivateExecutionResult, TxExecutionRequest } from '@aztec-labs/stdlib/tx';

import {
  type CompiledCallProofOutput,
  type ZkVmCompiledCallBackend,
  ZkVmCompiledCallOnlyError,
  proveCompiledCallOfTx,
} from './compiled_call.js';
import { type CompiledTxReport, type ZkVmCompiledTxBackend, proveCompiledTx } from './compiled_tx.js';
import type { ZkVmPxeContext } from './pxe_host_api.js';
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
  /** Compiled-tx mode: the tx is proven with the compiler's composed program of the simulated calls. */
  compiledTx?: ZkVmCompiledTxBackend;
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
  /** The compose/prove report, in compiled-tx mode. */
  compiledTx?: CompiledTxReport;
};

/**
 * Proves a tx on the zkVM: opens a host session over the PXE's stores and runs one execute+prove of the tx program.
 * For a v1a program the private kernel tail public inputs are rebuilt from the proven statement (spec S1), from the
 * same values and checked with `statementMatchesKernel`, as the node does in strict binding. For a v3 program they are
 * the host's, which the statement was built from, and are checked against the proven statement bytes with
 * `statementV3MatchesKernel`, as the node does.
 */
export async function proveTxWithZkVm(
  backend: ZkVmBackend,
  args: {
    txRequest: TxExecutionRequest;
    privateExecutionResult: PrivateExecutionResult;
    anchorBlockHeader: BlockHeader;
    pxe?: ZkVmPxeContext;
  },
): Promise<ZkVmTxProvingOutput> {
  if (backend.compiledTx) {
    const { proof, statement, report } = await proveCompiledTx(backend.compiledTx, args);
    const { publicInputs, stubbed, reduced } = leanVmStatementToKernel(statement, {
      anchorBlockHeader: args.anchorBlockHeader,
      vkTreeRoot: backend.compiledTx.vkTreeRoot,
      outOfRange: backend.statementBinding === 'digest-only' ? 'reduce' : 'refuse',
    });
    const { execute, prove, verify } = report.timings;
    return {
      publicInputs,
      proof,
      stubbed,
      reduced,
      cycles: report.cycles,
      timings: { execute, prove, verify },
      compiledTx: report,
    };
  }
  let compiledCall: CompiledCallProofOutput | undefined;
  if (backend.compiledCall) {
    compiledCall = await proveCompiledCallOfTx(backend.compiledCall, args.privateExecutionResult);
    if (backend.compiledCall.only) {
      throw new ZkVmCompiledCallOnlyError(compiledCall);
    }
  }
  const host = await backend.hostFactory.open(args);
  const { proof, proved, cycles, timings } = await backend.prover.prove(host);
  if (proved.version === 'v3') {
    const mismatches = statementV3MatchesKernel(parseLeanVmStatementV3(proof.statement), proved.publicInputs);
    if (mismatches.length > 0) {
      throw new Error(`zkVM v3 statement disagrees with the kernel public inputs: ${mismatches.join(', ')}`);
    }
    return { publicInputs: proved.publicInputs, proof, stubbed: [], reduced: [], cycles, timings, compiledCall };
  }
  const { publicInputs, stubbed, reduced } = leanVmStatementToKernel(proved.statement, {
    anchorBlockHeader: args.anchorBlockHeader,
    vkTreeRoot: getVKTreeRoot(),
    protocolContractsHash: backend.protocolContractsHash,
    outOfRange: backend.statementBinding === 'digest-only' ? 'reduce' : 'refuse',
  });
  return { publicInputs, proof, stubbed, reduced, cycles, timings, compiledCall };
}
