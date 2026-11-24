import { CHONK_PROOF_LENGTH, HIDING_KERNEL_IO_PUBLIC_INPUTS_SIZE } from '@aztec-labs/constants';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Proof, RecursiveProof } from '@aztec-labs/stdlib/proofs';
import { VerificationKeyAsFields } from '@aztec-labs/stdlib/vks';
import { Buffer } from 'buffer';

export async function proofBytesToRecursiveProof(
  proofAsFields: Uint8Array[],
  vkBytes: Uint8Array,
): Promise<RecursiveProof<typeof CHONK_PROOF_LENGTH>> {
  const vk = await VerificationKeyAsFields.fromFrBuffer(Buffer.from(vkBytes));
  const numCustomPublicInputs = vk.numPublicInputs - HIDING_KERNEL_IO_PUBLIC_INPUTS_SIZE;
  // Convert Uint8Array fields to Fr instances
  const fields = proofAsFields.map(f => Fr.fromBuffer(Buffer.from(f)));

  // Slice off custom public inputs from the beginning.
  const fieldsWithoutPublicInputs = fields.slice(numCustomPublicInputs);

  // Convert fields to binary buffer
  const proofBuffer = Buffer.concat(proofAsFields.slice(numCustomPublicInputs));

  // Create Proof directly (not using fromBuffer which expects different format)
  const proof = new Proof(proofBuffer, numCustomPublicInputs);
  return new RecursiveProof(fieldsWithoutPublicInputs, proof, true, CHONK_PROOF_LENGTH);
}
