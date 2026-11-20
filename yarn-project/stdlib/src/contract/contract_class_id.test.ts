import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { elapsed } from '@aztec-labs/foundation/timer';
import { Buffer } from 'buffer';

import { FunctionSelector } from '../abi/function_selector.js';
import { getBenchmarkContractArtifact, getTestContractArtifact, getTokenContractArtifact } from '../tests/fixtures.js';
import { getContractClassFromArtifact } from './contract_class.js';
import { computeContractClassId, computePublicBytecodeCommitment } from './contract_class_id.js';
import type { ContractClass } from './interfaces/contract_class.js';

describe('ContractClass', () => {
  describe('getContractClassId', () => {
    it('calculates the contract class id', async () => {
      const contractClass: ContractClass = {
        version: 1,
        artifactHash: Fr.fromHexString('0x1234'),
        packedBytecode: Buffer.from('123456789012345678901234567890', 'hex'),
        privateFunctions: [{ selector: FunctionSelector.fromString('0x12345678'), vkHash: Fr.fromHexString('0x1234') }],
      };
      const contractClassId = await computeContractClassId(contractClass);
      expect(contractClassId.toString()).toMatchInlineSnapshot(
        `"0x16777dcb1f527ba18908427092933a552ee732c5c7d1ed6658a212ffc550f23b"`,
      );
    });

    it('calculates the bytecode commitment and the class id of the test vector shared with Noir, C++ and Rust', async () => {
      const packedBytecode = Buffer.from(times(300, i => (7 * i + 3) % 256));

      const publicBytecodeCommitment = computePublicBytecodeCommitment(packedBytecode);
      const contractClassId = await computeContractClassId({
        artifactHash: Fr.fromHexString('0xa11ce'),
        privateFunctionsRoot: Fr.fromHexString('0xb0b'),
        publicBytecodeCommitment,
      });

      expect(publicBytecodeCommitment).toEqual(
        Fr.fromHexString('0xb81dfb8c7874d6ae26a777cc9f5834820d7614750982a7e2237d847cae25f4'),
      );
      expect(contractClassId).toEqual(
        Fr.fromHexString('0x068a9ef81fff9fea058de0cd1dea0fef6c41d0452e78ed8ed301892db6921343'),
      );
    });

    it('calculates the contract class id for a real contract artifact', async () => {
      const artifacts = [getBenchmarkContractArtifact(), getTokenContractArtifact(), getTestContractArtifact()];
      const logger = createLogger('stdlib:contract_class_id:test');

      for (const artifact of artifacts) {
        const contractClass = await getContractClassFromArtifact(artifact);

        const [ms, contractClassId] = await elapsed(computeContractClassId(contractClass));
        logger.info(`Computed contract class id ${contractClassId} in ${ms}ms`);

        expect(contractClassId.toString()).toHaveLength(66); // 0x + 64 hex chars
        expect(contractClassId.toBigInt()).toBeGreaterThan(0n);
      }
    });
  });
});
