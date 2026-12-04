import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import type { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { type LeanVmKernelStub, type LeanVmTxProof, leanVmStatementToKernel } from '@aztec-labs/stdlib/proofs';
import type { BlockHeader, PrivateExecutionResult, TxExecutionRequest } from '@aztec-labs/stdlib/tx';

import type { ZkVmTxHostFactory, ZkVmTxProofOutput, ZkVmTxProver } from './zkvm_tx_prover.js';

/** What the PXE needs to prove txs on the zkVM backend. */
export type ZkVmBackend = {
  prover: ZkVmTxProver;
  hostFactory: ZkVmTxHostFactory;
  /** Overrides the statement's stand-in protocol contracts hash in the kernel layout (default: the statement's). */
  protocolContractsHash?: Fr;
};

/** Output of {@link proveTxWithZkVm}. */
export type ZkVmTxProvingOutput = {
  publicInputs: PrivateKernelTailCircuitPublicInputs;
  proof: LeanVmTxProof;
  /** Kernel fields the statement does not determine (filled by stubs). */
  stubbed: LeanVmKernelStub[];
  cycles: number;
  timings: ZkVmTxProofOutput['timings'];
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
  const host = await backend.hostFactory.open(args);
  const { proof, statement, cycles, timings } = await backend.prover.prove(host);
  const { publicInputs, stubbed } = leanVmStatementToKernel(statement, {
    anchorBlockHeader: args.anchorBlockHeader,
    vkTreeRoot: getVKTreeRoot(),
    protocolContractsHash: backend.protocolContractsHash,
  });
  return { publicInputs, proof, stubbed, cycles, timings };
}
