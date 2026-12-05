import {
  PQ1FR_DOMAINS,
  PQ1FR_INF,
  PQ1FR_MASK,
  PQ1FR_PREFIX,
  type Pq1frDomain,
  type Pq1frTree,
  pq1frGenesisIndexedLeaves,
  pq1frHashBigInt,
  pq1frKey,
  pq1frMlkemSeed,
  pq1frNullifierLeafHash,
  pq1frRaw,
  pq1frRootFromPath,
  pq1frTreeRoot,
  pq1frZeroHashes,
  setProtocolHashScheme,
} from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';

import { FunctionSelector } from '../abi/function_selector.js';
import { AztecAddress } from '../aztec-address/index.js';
import { computePartialAddress } from '../contract/contract_address.js';
import { computeContractClassId } from '../contract/contract_class_id.js';
import { computePrivateFunctionsRoot } from '../contract/private_function.js';
import { NullifierLeaf, NullifierLeafPreimage } from '../trees/nullifier_leaf.js';
import { PublicDataTreeLeaf, PublicDataTreeLeafPreimage } from '../trees/public_data_leaf.js';
import {
  computeL1ToL2MerkleHash,
  computeNoteHashMerkleHash,
  computeNoteHashNonce,
  computeNullifierMerkleHash,
  computePublicDataMerkleHash,
  computePublicDataTreeLeafSlot,
  computeUniqueNoteHash,
  computeVarArgsHash,
  hashNullifierLeafPreimage,
  siloNoteHash,
  siloNullifier,
} from './hash.js';
import { deriveStorageSlotInMap } from './map_slot.js';
import {
  pq1frComputeContractAddress,
  pq1frComputeContractClassId,
  pq1frComputeNoteHashNonce,
  pq1frComputePrivateFunctionsRoot,
  pq1frComputePublicDataTreeLeafSlot,
  pq1frComputePublicKeysHash,
  pq1frComputeUniqueNoteHash,
  pq1frDerivePublicKeys,
  pq1frDeriveStorageSlotInMap,
  pq1frHash,
  pq1frMakeUniqueNoteHash,
  pq1frMerkleHash,
  pq1frSiloNoteHash,
  pq1frSiloNullifier,
} from './pq1fr.js';

type Vectors = {
  prefix: string;
  truncation_mask: string;
  INF: string;
  keys: Record<string, string>;
  H: { domain: string; inputs: string[]; out: string; raw_blake3?: string }[];
  trees: Record<
    string,
    {
      height: number;
      Z1: string;
      Z2: string;
      empty_root: string;
      root_leaves_1_2_3: string;
      genesis_prefill?: number;
      genesis_root?: string;
      genesis_leaf_last?: string;
    }
  >;
  note_hash_path: { leaves: string[]; index: number; siblings: string[]; root: string };
  silo: Record<string, string | number>;
  contract: {
    functions: [string, string][];
    private_functions_root: string;
    artifact_hash: string;
    public_bytecode_commitment: string;
    class_id: string;
    sk: string;
    public_keys: Record<string, string>;
    public_keys_hash: string;
    salt: string;
    initialization_hash: string;
    deployer: string;
    immutables_hash: string;
    address: string;
  };
};

const V: Vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/pq1fr_vectors.json', import.meta.url)), 'utf8'),
);

const big = (h: string | number) => BigInt(h);
const fr = (h: string | number) => new Fr(BigInt(h));
const hex = (v: bigint) => `0x${v.toString(16).padStart(64, '0')}`;
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('pq1-fr', () => {
  afterEach(() => setProtocolHashScheme(undefined));

  it('constants', () => {
    expect(V.prefix).toBe(PQ1FR_PREFIX);
    expect(big(V.truncation_mask)).toBe(PQ1FR_MASK);
    expect(big(V.INF)).toBe(PQ1FR_INF);
    expect(PQ1FR_INF).toBe(Fr.MODULUS - 1n);
  });

  it('every domain key', () => {
    // the vectors name every domain the TS table has, and no other
    expect(Object.keys(V.keys).sort()).toEqual(Object.keys(PQ1FR_DOMAINS).sort());
    expect(Object.keys(V.keys).length).toBe(42);
    for (const [domain, key] of Object.entries(V.keys)) {
      expect([domain, toHex(pq1frKey(domain as Pq1frDomain))]).toEqual([domain, key]);
    }
  });

  it('every H vector (outputs and untruncated digests)', () => {
    for (const { domain, inputs, out, raw_blake3: raw } of V.H) {
      const values = inputs.map(big);
      expect([domain, hex(pq1frHashBigInt(domain as Pq1frDomain, values))]).toEqual([domain, out]);
      expect(
        pq1frHash(
          domain as Pq1frDomain,
          values.map(v => new Fr(v)),
        ).toString(),
      ).toBe(out);
      if (raw) {
        expect([domain, toHex(pq1frRaw(domain as Pq1frDomain, values))]).toEqual([domain, raw]);
      }
    }
    // the H list covers every domain, an empty args list, a two-chunk args list and a tail-sentinel nullifier leaf
    expect(new Set(V.H.map(h => h.domain)).size).toBe(42);
    expect(V.H.length).toBe(45);
  });

  it('rejects non-canonical inputs and wrong arities', () => {
    expect(() => pq1frHashBigInt('SECRET_HASH', [Fr.MODULUS])).toThrow(/canonical/);
    expect(() => pq1frHashBigInt('SILOED_NULLIFIER', [1n])).toThrow(/takes 2/);
    // pq1fr.rs hashes an empty variable-length list (the keyed hash of no bytes), except FUNCTION_ARGS/RETURNS
    expect(hex(pq1frHashBigInt('NOTE_HASH', []))).toBe(
      '0x186681a62ac549dbf3f61274415e282cc82e1b9ace9fc733672ec1831850575d',
    );
    expect(pq1frHashBigInt('FUNCTION_RETURNS', [])).toBe(0n);
  });

  it('every tree: Z1, Z2, empty root, root of [1,2,3], genesis roots', () => {
    for (const [tree, t] of Object.entries(V.trees)) {
      const name = tree as Pq1frTree;
      const z = pq1frZeroHashes(name);
      expect(z.length).toBe(t.height + 1);
      expect([tree, hex(z[1]), hex(z[2]), hex(z[t.height])]).toEqual([tree, t.Z1, t.Z2, t.empty_root]);
      expect([tree, hex(pq1frTreeRoot(name, [1n, 2n, 3n]))]).toEqual([tree, t.root_leaves_1_2_3]);
      if (t.genesis_root) {
        const leaves = pq1frGenesisIndexedLeaves(name as 'NULLIFIER' | 'PUBLIC_DATA', t.genesis_prefill);
        expect([tree, hex(leaves[leaves.length - 1])]).toEqual([tree, t.genesis_leaf_last]);
        expect([tree, hex(pq1frTreeRoot(name, leaves))]).toEqual([tree, t.genesis_root]);
      }
    }
  });

  it('note hash sibling path', () => {
    const p = V.note_hash_path;
    const leaf = big(p.leaves[p.index]);
    expect(hex(pq1frRootFromPath('NOTE_HASH', leaf, BigInt(p.index), p.siblings.map(big)))).toBe(p.root);
    expect(hex(pq1frTreeRoot('NOTE_HASH', p.leaves.map(big)))).toBe(p.root);
  });

  it('siloing chain', () => {
    const s = V.silo;
    const contract = new AztecAddress(fr(s.contract));
    expect(pq1frSiloNoteHash(contract, fr(s.inner_note_hash)).toString()).toBe(s.siloed_note_hash);
    expect(pq1frComputeNoteHashNonce(fr(s.first_nullifier), s.index as number).toString()).toBe(s.nonce);
    expect(pq1frComputeUniqueNoteHash(fr(s.nonce), fr(s.siloed_note_hash)).toString()).toBe(s.unique_note_hash);
    expect(
      pq1frMakeUniqueNoteHash(contract, fr(s.inner_note_hash), fr(s.first_nullifier), s.index as number).toString(),
    ).toBe(s.unique_note_hash);
    expect(pq1frSiloNullifier(contract, fr(s.inner_nullifier)).toString()).toBe(s.siloed_nullifier);
    expect(pq1frComputePublicDataTreeLeafSlot(contract, fr(s.storage_slot)).toString()).toBe(s.leaf_slot);
    expect(pq1frDeriveStorageSlotInMap(fr(s.storage_slot), { toField: () => contract.toField() }).toString()).toBe(
      s.map_slot_99_key_caddr,
    );
  });

  it('contract class id, public keys and address', () => {
    const c = V.contract;
    const fns = c.functions.map(([selector, programId]) => ({ selector: fr(selector), programId: fr(programId) }));
    // reverse the input to check the selector sort
    const root = pq1frComputePrivateFunctionsRoot([...fns].reverse());
    expect(root.toString()).toBe(c.private_functions_root);
    const classId = pq1frComputeContractClassId({
      artifactHash: fr(c.artifact_hash),
      privateFunctionsRoot: root,
      publicBytecodeCommitment: fr(c.public_bytecode_commitment),
    });
    expect(classId.toString()).toBe(c.class_id);

    const ek = Uint8Array.from({ length: 1184 }, (_, i) => (7 * i) & 0xff);
    const keys = pq1frDerivePublicKeys(fr(c.sk), ek);
    const pk = c.public_keys;
    expect(
      [keys.npkHash, keys.ivpkHash, keys.ovpkHash, keys.tpkHash, keys.mspkHash, keys.fallbackHash].map(String),
    ).toEqual([pk.npk_hash, pk.ivpk_hash, pk.ovpk_hash, pk.tpk_hash, pk.mspk_hash, pk.fallback_hash]);
    expect(pq1frComputePublicKeysHash(keys).toString()).toBe(c.public_keys_hash);

    const address = pq1frComputeContractAddress(
      {
        salt: fr(c.salt),
        initializationHash: fr(c.initialization_hash),
        deployer: new AztecAddress(fr(c.deployer)),
        immutablesHash: fr(c.immutables_hash),
        originalContractClassId: classId,
      },
      keys,
    );
    expect(address.toString()).toBe(c.address);
  });

  it('ML-KEM seed is the untruncated 64-byte XOF of MASTER_SECRET(sk, 5)', () => {
    const seed = pq1frMlkemSeed(fr(V.contract.sk));
    expect(seed.length).toBe(64);
    expect(toHex(seed.subarray(0, 32))).toBe(toHex(pq1frRaw('MASTER_SECRET', [big(V.contract.sk), 5n])));
  });

  it('the scheme switch routes the stdlib functions to pq1-fr', async () => {
    setProtocolHashScheme('pq1fr');
    const s = V.silo;
    const contract = new AztecAddress(fr(s.contract));
    expect((await siloNoteHash(contract, fr(s.inner_note_hash))).toString()).toBe(s.siloed_note_hash);
    expect((await computeNoteHashNonce(fr(s.first_nullifier), s.index as number)).toString()).toBe(s.nonce);
    expect((await computeUniqueNoteHash(fr(s.nonce), fr(s.siloed_note_hash))).toString()).toBe(s.unique_note_hash);
    expect((await siloNullifier(contract, fr(s.inner_nullifier))).toString()).toBe(s.siloed_nullifier);
    expect((await computePublicDataTreeLeafSlot(contract, fr(s.storage_slot))).toString()).toBe(s.leaf_slot);
    expect((await deriveStorageSlotInMap(fr(s.storage_slot), contract)).toString()).toBe(s.map_slot_99_key_caddr);
    expect((await computeVarArgsHash([])).toString()).toBe(Fr.ZERO.toString());
    const args = V.H.find(h => h.domain === 'FUNCTION_ARGS' && h.inputs.length === 40)!;
    expect((await computeVarArgsHash(args.inputs.map(fr))).toString()).toBe(args.out);

    for (const [tree, fn] of [
      ['NOTE_HASH', computeNoteHashMerkleHash],
      ['NULLIFIER', computeNullifierMerkleHash],
      ['PUBLIC_DATA', computePublicDataMerkleHash],
      ['L1_TO_L2', computeL1ToL2MerkleHash],
    ] as const) {
      expect([tree, (await fn(Fr.ZERO, Fr.ZERO)).toString()]).toEqual([tree, V.trees[tree].Z1]);
      expect((await fn(new Fr(5n), new Fr(6n))).toString()).toBe(
        pq1frMerkleHash(tree, new Fr(5n), new Fr(6n)).toString(),
      );
    }

    const nullifierLeaf = V.H.find(
      h => h.domain === 'NULLIFIER_LEAF' && h.inputs[1] === '0x' + (2).toString(16).padStart(64, '0'),
    )!;
    const [n, next, nextIdx] = nullifierLeaf.inputs.map(big);
    const preimage = new NullifierLeafPreimage(new NullifierLeaf(new Fr(n)), new Fr(next), nextIdx);
    expect((await hashNullifierLeafPreimage(preimage)).toString()).toBe(nullifierLeaf.out);
    expect(hex(pq1frNullifierLeafHash(n, next, nextIdx))).toBe(nullifierLeaf.out);

    const pdLeaf = V.H.find(h => h.domain === 'PUBLIC_DATA_LEAF')!;
    const [slot, value, nextSlot, pdNextIdx] = pdLeaf.inputs.map(big);
    const pdPreimage = new PublicDataTreeLeafPreimage(
      new PublicDataTreeLeaf(new Fr(slot), new Fr(value)),
      new Fr(nextSlot),
      pdNextIdx,
    );
    expect((await pdPreimage.hash()).toString()).toBe(pdLeaf.out);
  });

  it('the default scheme is unchanged (Poseidon2)', async () => {
    const contract = new AztecAddress(new Fr(2));
    const poseidon = await siloNoteHash(contract, new Fr(1));
    // the inline snapshot of hash.test.ts ('computes unique siloed note hash')
    expect(poseidon.toString()).toBe('0x1986a4bea3eddb1fff917d629a13e10f63f514f401bdd61838c6b475db949169');
    setProtocolHashScheme('pq1fr');
    expect((await siloNoteHash(contract, new Fr(1))).toString()).toBe(
      pq1frSiloNoteHash(contract, new Fr(1)).toString(),
    );
  });

  it('the scheme switch routes contract class id, function tree and partial address to pq1-fr', async () => {
    setProtocolHashScheme('pq1fr');
    const c = V.contract;
    const fns = c.functions.map(([selector, programId]) => ({
      selector: FunctionSelector.fromField(fr(selector)),
      vkHash: fr(programId),
    }));
    const root = await computePrivateFunctionsRoot([...fns].reverse());
    expect(root.toString()).toBe(c.private_functions_root);
    const classId = await computeContractClassId({
      artifactHash: fr(c.artifact_hash),
      privateFunctionsRoot: root,
      publicBytecodeCommitment: fr(c.public_bytecode_commitment),
    });
    expect(classId.toString()).toBe(c.class_id);
    const partial = await computePartialAddress({
      originalContractClassId: classId,
      salt: fr(c.salt),
      initializationHash: fr(c.initialization_hash),
      deployer: new AztecAddress(fr(c.deployer)),
      immutablesHash: fr(c.immutables_hash),
    });
    const address = pq1frHash('CONTRACT_ADDRESS', [fr(c.public_keys_hash), partial]);
    expect(address.toString()).toBe(c.address);
  });

  it('the AZTEC_PROTOCOL_HASH environment variable selects the scheme', async () => {
    const prev = process.env.AZTEC_PROTOCOL_HASH;
    try {
      process.env.AZTEC_PROTOCOL_HASH = 'pq1fr';
      const s = V.silo;
      const contract = new AztecAddress(fr(s.contract));
      expect((await siloNullifier(contract, fr(s.inner_nullifier))).toString()).toBe(s.siloed_nullifier);
      process.env.AZTEC_PROTOCOL_HASH = 'bogus';
      await expect(async () => await siloNullifier(contract, fr(s.inner_nullifier))).rejects.toThrow(/Unknown/);
    } finally {
      if (prev === undefined) {
        delete process.env.AZTEC_PROTOCOL_HASH;
      } else {
        process.env.AZTEC_PROTOCOL_HASH = prev;
      }
    }
  });
});

describe('pq1-fr addresses', () => {
  afterEach(() => setProtocolHashScheme(undefined));

  it('have no address point under pq1-fr, and keep it under Poseidon2', async () => {
    setProtocolHashScheme('poseidon2');
    const address = await AztecAddress.random();
    await expect(address.toAddressPoint()).resolves.toBeDefined();
    setProtocolHashScheme('pq1fr');
    await expect(address.toAddressPoint()).rejects.toThrow('pq1-fr addresses are hashes');
  });
});
