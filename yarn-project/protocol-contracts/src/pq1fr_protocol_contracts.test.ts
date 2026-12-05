import {
  CONTRACT_CLASS_REGISTRY_CONTRACT_ADDRESS,
  CONTRACT_INSTANCE_REGISTRY_CONTRACT_ADDRESS,
  MAX_PROTOCOL_CONTRACTS,
} from '@aztec-labs/constants';
import { makeTuple } from '@aztec-labs/foundation/array';
import { setProtocolHashScheme } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import {
  computeContractAddressFromInstance,
  computeInitializationHash,
  getContractClassFromArtifact,
} from '@aztec-labs/stdlib/contract';
import { siloNullifier } from '@aztec-labs/stdlib/hash';
import { PqPublicKeys, PublicKeys } from '@aztec-labs/stdlib/keys';
import { ProtocolContracts } from '@aztec-labs/stdlib/tx';
import { readFileSync } from 'fs';

import { makeProtocolContract } from './make_protocol_contract.js';
import * as data from './protocol_contract_data.js';
import { ProtocolContractArtifact } from './provider/bundle.js';
import { getPathToFixture } from './tests/fixtures.js';

/** `vectors.json` → `genesis_canonical` from `aztec_state/pq1fr` (SPEC rev 3 §8, computed by `genesis.py`). */
type GenesisCanonical = {
  protocol_contracts: {
    name: string;
    magic_address: number;
    artifact_hash: string;
    public_bytecode_commitment: string;
    private_functions: [string, string][];
    private_functions_root: string;
    class_id: string;
    derived_address: string;
    class_nullifier: string;
    instance_nullifier: string;
  }[];
  protocol_nullifiers: string[];
  derived_addresses: string[];
  protocol_contracts_hash: string;
};

const G: GenesisCanonical = JSON.parse(readFileSync(getPathToFixture('pq1fr_genesis_canonical.json'), 'utf8'));

describe('pq1-fr protocol contracts (SPEC §8)', () => {
  beforeEach(() => setProtocolHashScheme('pq1fr'));
  afterEach(() => setProtocolHashScheme(undefined));

  it('the stdlib derives the canonical class ids, addresses, nullifiers and protocol contracts hash', async () => {
    const classRegistry = AztecAddress.fromBigIntUnsafe(BigInt(CONTRACT_CLASS_REGISTRY_CONTRACT_ADDRESS));
    const instanceRegistry = AztecAddress.fromBigIntUnsafe(BigInt(CONTRACT_INSTANCE_REGISTRY_CONTRACT_ADDRESS));
    const list = makeTuple(MAX_PROTOCOL_CONTRACTS, () => AztecAddress.zero());
    const nullifiers: Fr[] = [];

    expect(G.protocol_contracts.map(c => c.name).sort()).toEqual([...data.protocolContractNames].sort());
    for (const expected of G.protocol_contracts) {
      const name = expected.name as data.ProtocolContractName;
      const artifact = ProtocolContractArtifact[name];
      const contractClass = await getContractClassFromArtifact(artifact);
      expect(contractClass.artifactHash.toString()).toBe(expected.artifact_hash);
      expect(contractClass.publicBytecodeCommitment.toString()).toBe(expected.public_bytecode_commitment);
      expect(contractClass.privateFunctions.map(f => [f.selector.toField().toString(), f.vkHash.toString()])).toEqual(
        expected.private_functions,
      );
      expect(contractClass.privateFunctionsRoot.toString()).toBe(expected.private_functions_root);
      expect(contractClass.id.toString()).toBe(expected.class_id);

      const magic = AztecAddress.fromBigIntUnsafe(BigInt(expected.magic_address));
      const publicKeys = PublicKeys.default();
      expect(publicKeys).toBeInstanceOf(PqPublicKeys);
      expect(publicKeys.isEmpty()).toBe(true);
      const initializationHash = await computeInitializationHash(
        artifact.functions.find(f => f.name === 'constructor'),
        [],
      );
      expect(initializationHash).toEqual(Fr.ZERO);
      const address = await computeContractAddressFromInstance({
        version: 2,
        originalContractClassId: contractClass.id,
        initializationHash,
        immutablesHash: Fr.ZERO,
        publicKeys,
        salt: new Fr(1),
        deployer: magic,
      });
      expect(address.toString()).toBe(expected.derived_address);
      list[expected.magic_address - 1] = address;

      const classNullifier = await siloNullifier(classRegistry, contractClass.id);
      const instanceNullifier = await siloNullifier(instanceRegistry, magic.toField());
      expect(classNullifier.toString()).toBe(expected.class_nullifier);
      expect(instanceNullifier.toString()).toBe(expected.instance_nullifier);
      nullifiers.push(classNullifier, instanceNullifier);
    }

    expect(list.map(a => a.toString())).toEqual(G.derived_addresses);
    expect((await new ProtocolContracts(list).hash()).toString()).toBe(G.protocol_contracts_hash);
    nullifiers.sort((a, b) => (a.toBigInt() < b.toBigInt() ? -1 : 1));
    expect(nullifiers.map(n => n.toString())).toEqual(G.protocol_nullifiers);
  });

  it('protocol_contract_data.ts generated under AZTEC_PROTOCOL_HASH=pq1fr holds the canonical values', () => {
    const generatedScheme: string = data.ProtocolContractDataHashScheme;
    if (generatedScheme !== 'pq1fr') {
      // The generated file follows the scheme of the last `yarn generate`; the default build is Poseidon2.
      expect(() => makeProtocolContract('FeeJuice', ProtocolContractArtifact.FeeJuice)).toThrow(/generated for/);
      return;
    }
    for (const expected of G.protocol_contracts) {
      const name = expected.name as data.ProtocolContractName;
      expect(data.ProtocolContractClassId[name].toString()).toBe(expected.class_id);
      expect(data.ProtocolContractDerivedAddress[name].toString()).toBe(expected.derived_address);
      expect(data.ProtocolContractClassIdPreimage[name].privateFunctionsRoot.toString()).toBe(
        expected.private_functions_root,
      );
      const contract = makeProtocolContract(name, ProtocolContractArtifact[name]);
      expect(contract.instance.publicKeys).toBeInstanceOf(PqPublicKeys);
      expect(contract.address.toBigInt()).toBe(BigInt(expected.magic_address));
    }
    expect(data.ProtocolContractsList.derivedAddresses.map(a => a.toString())).toEqual(G.derived_addresses);
    expect(data.protocolContractsHash.toString()).toBe(G.protocol_contracts_hash);
    expect(data.ProtocolContractGenesisNullifiers.map(n => n.toString())).toEqual(G.protocol_nullifiers);
  });
});
