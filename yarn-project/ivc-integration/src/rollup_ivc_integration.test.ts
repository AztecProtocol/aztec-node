import { AztecClientBackend, Barretenberg } from '@aztec-foundation/bb.js';

import { CHONK_PROOF_LENGTH, CHONK_VK_LENGTH_IN_FIELDS, ULTRA_VK_LENGTH_IN_FIELDS } from '@aztec-labs/constants';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { RecursiveProof } from '@aztec-labs/stdlib/proofs';
import { VerificationKeyAsFields } from '@aztec-labs/stdlib/vks';
import { jest } from '@jest/globals';
import path from 'path';
import { fileURLToPath } from 'url';

import MockHidingJson from '../artifacts/mock_hiding.json' with { type: 'json' };
import { getWorkingDirectory } from './bb_working_directory.js';
import { proofBytesToRecursiveProof, proveRollupHonk } from './prove_native.js';
import type { KernelPublicInputs } from './types/index.js';
import {
  MockRollupTxBasePrivateCircuit,
  MockRollupTxBasePublicCircuit,
  MockRollupTxMergeCircuit,
  generateTestingIVCStack,
  mapRecursiveProofToNoir,
  mapVerificationKeyToNoir,
  witnessGenMockPublicBaseCircuit,
  witnessGenMockRollupRootCircuit,
  witnessGenMockRollupTxBasePrivateCircuit,
  witnessGenMockRollupTxMergeCircuit,
} from './witgen.js';

/* eslint-disable camelcase */

jest.setTimeout(150_000);

const logger = createLogger('ivc-integration:test:rollup-native');

describe('Rollup IVC Integration', () => {
  let bbBinaryPath: string;

  let chonkProof: RecursiveProof<typeof CHONK_PROOF_LENGTH>;

  let clientIVCPublicInputs: KernelPublicInputs;
  let workingDirectory: string;

  beforeAll(async () => {
    const barretenberg = await Barretenberg.initSingleton({
      threads: 16,
      // logger: (m: string) => logger.info(m),
    });

    bbBinaryPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../../labs-aztec-toolchain/bin', 'bb');

    // Create a client IVC proof using the new AztecClientBackend API
    const [bytecodes, witnessStack, tailPublicInputs, vks, circuitKinds] = await generateTestingIVCStack(1, 0);
    clientIVCPublicInputs = tailPublicInputs;

    const backend = new AztecClientBackend(bytecodes, barretenberg, [], circuitKinds);
    const { proofFields: proofAsFields, vk: vkBytes } = await backend.prove(witnessStack, vks);
    chonkProof = await proofBytesToRecursiveProof(proofAsFields, vkBytes);
  });

  beforeEach(async () => {
    workingDirectory = await getWorkingDirectory('bb-rollup-ivc-integration-');
  });

  it('Should be able to generate a proof of a 3 transaction rollup', async () => {
    // Use the pre-generated standalone vk to verify the proof recursively.
    const ivcVk = await VerificationKeyAsFields.fromKey(
      MockHidingJson.verificationKey.fields.map((str: string) => Fr.fromHexString(str)),
    );

    const privateBaseRollupWitnessResult = await witnessGenMockRollupTxBasePrivateCircuit({
      chonk_proof_data: {
        public_inputs: clientIVCPublicInputs,
        proof: mapRecursiveProofToNoir(chonkProof),
        vk_data: mapVerificationKeyToNoir(ivcVk, CHONK_VK_LENGTH_IN_FIELDS),
      },
    });

    const privateBaseProof = await proveRollupHonk(
      'MockRollupTxBasePrivateCircuit',
      bbBinaryPath,
      workingDirectory,
      MockRollupTxBasePrivateCircuit,
      privateBaseRollupWitnessResult.witness,
      logger,
    );

    const privateBaseRollupData = {
      base_or_merge_public_inputs: privateBaseRollupWitnessResult.publicInputs,
      proof: mapRecursiveProofToNoir(privateBaseProof.proof),
      vk: mapVerificationKeyToNoir(privateBaseProof.verificationKey.keyAsFields, ULTRA_VK_LENGTH_IN_FIELDS),
    };

    const publicBaseRollupWitnessResult = await witnessGenMockPublicBaseCircuit({
      chonk_proof_data: {
        public_inputs: clientIVCPublicInputs,
        proof: mapRecursiveProofToNoir(chonkProof),
        vk_data: mapVerificationKeyToNoir(ivcVk, CHONK_VK_LENGTH_IN_FIELDS),
      },
    });

    const publicBaseProof = await proveRollupHonk(
      'MockRollupTxBasePublicCircuit',
      bbBinaryPath,
      workingDirectory,
      MockRollupTxBasePublicCircuit,
      publicBaseRollupWitnessResult.witness,
      logger,
    );

    const publicBaseRollupData = {
      base_or_merge_public_inputs: publicBaseRollupWitnessResult.publicInputs,
      proof: mapRecursiveProofToNoir(publicBaseProof.proof),
      vk: mapVerificationKeyToNoir(publicBaseProof.verificationKey.keyAsFields, ULTRA_VK_LENGTH_IN_FIELDS),
    };

    const mergeWitnessResult = await witnessGenMockRollupTxMergeCircuit({
      a: privateBaseRollupData,
      b: publicBaseRollupData,
    });

    const mergeProof = await proveRollupHonk(
      'MockRollupTxMergeCircuit',
      bbBinaryPath,
      workingDirectory,
      MockRollupTxMergeCircuit,
      mergeWitnessResult.witness,
      logger,
    );

    const mergeRollupData = {
      base_or_merge_public_inputs: mergeWitnessResult.publicInputs,
      proof: mapRecursiveProofToNoir(mergeProof.proof),
      vk: mapVerificationKeyToNoir(mergeProof.verificationKey.keyAsFields, ULTRA_VK_LENGTH_IN_FIELDS),
    };

    const rootWitnessResult = await witnessGenMockRollupRootCircuit({ a: privateBaseRollupData, b: mergeRollupData });

    // Three transactions are aggregated
    expect(rootWitnessResult.publicInputs.accumulated).toEqual('0x03');

    // This step takes something like 4 minutes, since it needs to actually prove and remove the IPA claims.
    // Commenting it out for now due to CI speed issues.
    // await proveKeccakHonk(
    //   'MockRollupRootCircuit',
    //   bbBinaryPath,
    //   workingDirectory,
    //   MockRollupRootCircuit,
    //   rootWitnessResult.witness,
    //   logger,
    // );
  }, 300_000);
});
