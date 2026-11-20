import type { NESTED_RECURSIVE_ROLLUP_HONK_PROOF_LENGTH } from '@aztec-labs/constants';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { getVkData } from '@aztec-labs/noir-protocol-circuits-types/server/vks';
import type { PublicInputsAndRecursiveProof } from '@aztec-labs/stdlib/interfaces/server';
import { ProofData } from '@aztec-labs/stdlib/proofs';
import {
  type BaseRollupHints,
  PrivateBaseRollupHints,
  PrivateTxBaseRollupPrivateInputs,
  PublicBaseRollupHints,
  PublicChonkVerifierPublicInputs,
  PublicTxBaseRollupPrivateInputs,
} from '@aztec-labs/stdlib/rollup';
import type { CircuitName } from '@aztec-labs/stdlib/stats';
import type { AppendOnlyTreeSnapshot, MerkleTreeId } from '@aztec-labs/stdlib/trees';
import type { ProcessedTx } from '@aztec-labs/stdlib/tx';

import {
  getChonkProofFromTx,
  getPublicChonkVerifierPrivateInputsFromTx,
  toProofData,
} from './block-building-helpers.js';

/**
 * Helper class to manage the proving cycle of a transaction
 * This includes the public chonk verifier of a transaction with public calls
 * Also stores the inputs to the base rollup for this transaction and the tree snapshots
 */
export class TxProvingState {
  private publicChonkVerifier?: PublicInputsAndRecursiveProof<
    PublicChonkVerifierPublicInputs,
    typeof NESTED_RECURSIVE_ROLLUP_HONK_PROOF_LENGTH
  >;

  constructor(
    public readonly processedTx: ProcessedTx,
    private readonly baseRollupHints: BaseRollupHints,
    public readonly treeSnapshots: Map<MerkleTreeId, AppendOnlyTreeSnapshot>,
    private readonly proverId: Fr,
  ) {}

  get isPublic() {
    return !!this.processedTx.avmProvingRequest;
  }

  public ready() {
    return !this.isPublic || !!this.publicChonkVerifier;
  }

  public getPublicChonkVerifierPrivateInputs() {
    return getPublicChonkVerifierPrivateInputsFromTx(this.processedTx, this.proverId);
  }

  public getBaseRollupTypeAndInputs() {
    if (this.isPublic) {
      return {
        rollupType: 'rollup-tx-base-public' satisfies CircuitName,
        inputs: this.#getPublicBaseInputs(),
      };
    } else {
      return {
        rollupType: 'rollup-tx-base-private' satisfies CircuitName,
        inputs: this.#getPrivateBaseInputs(),
      };
    }
  }

  public setPublicChonkVerifierProof(
    publicChonkVerifierProofAndVk: PublicInputsAndRecursiveProof<
      PublicChonkVerifierPublicInputs,
      typeof NESTED_RECURSIVE_ROLLUP_HONK_PROOF_LENGTH
    >,
  ) {
    this.publicChonkVerifier = publicChonkVerifierProofAndVk;
  }

  #getPrivateBaseInputs() {
    if (!(this.baseRollupHints instanceof PrivateBaseRollupHints)) {
      throw new Error('Mismatched base rollup hints, expected private base rollup hints');
    }

    const privateTailProofData = new ProofData(
      this.processedTx.data.toPrivateToRollupKernelCircuitPublicInputs(),
      getChonkProofFromTx(this.processedTx),
      getVkData('HidingKernelToRollup'),
    );

    return new PrivateTxBaseRollupPrivateInputs(privateTailProofData, this.baseRollupHints);
  }

  #getPublicBaseInputs() {
    if (!this.processedTx.avmProvingRequest) {
      throw new Error('Should create private base rollup for a tx without public calls.');
    }
    if (!this.publicChonkVerifier) {
      throw new Error('Tx not ready for proving base rollup: public chonk verifier proof undefined');
    }
    if (!(this.baseRollupHints instanceof PublicBaseRollupHints)) {
      throw new Error('Mismatched base rollup hints, expected public base rollup hints');
    }

    const publicChonkVerifierProofData = toProofData(this.publicChonkVerifier);

    return new PublicTxBaseRollupPrivateInputs(
      publicChonkVerifierProofData,
      this.processedTx.avmProvingRequest.inputs.publicInputs,
      this.baseRollupHints,
    );
  }
}
