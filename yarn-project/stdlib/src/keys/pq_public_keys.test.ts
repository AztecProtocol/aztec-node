import { pq1frHash, pq1frIvpkHash, setProtocolHashScheme } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { ml_kem768 as mlKem768 } from '@noble/post-quantum/ml-kem.js';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';

import { computeInnerAuthWitHash, computeOuterAuthWitHash } from '../auth_witness/auth_witness.js';
import { deserializeFromMessagePack, serializeWithMessagePack } from '../avm/message_pack.js';
import { AztecAddress } from '../aztec-address/index.js';
import { CompleteAddress } from '../contract/complete_address.js';
import { computeContractAddressFromInstance, computePartialAddress } from '../contract/contract_address.js';
import { contractInstanceFromPlainObject } from '../contract/interfaces/contract_instance.js';
import { DelayedPublicMutableValues } from '../delayed_public_mutable/delayed_public_mutable_values.js';
import { ScheduledDelayChange } from '../delayed_public_mutable/scheduled_delay_change.js';
import { ScheduledValueChange } from '../delayed_public_mutable/scheduled_value_change.js';
import { pq1frDerivePublicKeys } from '../hash/pq1fr.js';
import { ProtocolContracts } from '../tx/protocol_contracts.js';
import {
  computeAddress,
  computePq1frAppNullifierSecretKey,
  computePq1frPublicKeys,
  deriveAccountPublicKeys,
  deriveKeys,
  derivePq1frKeys,
  derivePq1frMasterSecret,
} from './derivation.js';
import { PqPublicKeys, PublicKeys } from './public_keys.js';

type Vectors = {
  H: { domain: string; inputs: string[]; out: string }[];
  contract: {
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
  readFileSync(fileURLToPath(new URL('../hash/fixtures/pq1fr_vectors.json', import.meta.url)), 'utf8'),
);
const C = V.contract;
const fr = (h: string | number) => new Fr(BigInt(h));
const vector = (domain: string) => V.H.find(h => h.domain === domain)!;

// Values from aztec_state/pq1fr/pq1fr.py for the `contract` vector's sk and address (not in vectors.json).
const NSK_M = '0x0b338726cb6bdca0e60bd9b3f3d64c12776ad1c263763933995768b7e097613f';
const NSK_APP_OF_VECTOR_ADDRESS = '0x0d8e609a07b1547eaa3775c4009763cabf437a569fefd543f9b0631ca1dabbad';
const ZERO_KEYS_HASH = '0x0ddead2a3b1bf9f761a3d522171658bc6cabbb173577247e5017a30b442cfb4a';

/** The `contract` vector's keys: sk 0x5ec2e7 and the stand-in ek `(7 i) & 0xff`. */
function vectorKeys(): PqPublicKeys {
  const ek = Uint8Array.from({ length: 1184 }, (_, i) => (7 * i) & 0xff);
  const k = pq1frDerivePublicKeys(fr(C.sk), ek);
  return new PqPublicKeys(k.npkHash, k.ivpkHash, k.ovpkHash, k.tpkHash, k.mspkHash, k.fallbackHash);
}

const vectorInstance = (publicKeys: PublicKeys) => ({
  version: 2 as const,
  salt: fr(C.salt),
  initializationHash: fr(C.initialization_hash),
  deployer: new AztecAddress(fr(C.deployer)),
  immutablesHash: fr(C.immutables_hash),
  originalContractClassId: fr(C.class_id),
  currentContractClassId: fr(C.class_id),
  publicKeys,
});

describe('pq1-fr public keys and address (SPEC §4)', () => {
  // Start every test from Poseidon2 explicitly, so the file passes whatever AZTEC_PROTOCOL_HASH says.
  beforeEach(() => setProtocolHashScheme('poseidon2'));
  afterEach(() => setProtocolHashScheme(undefined));

  it('PqPublicKeys holds the six key hashes of the vector and hashes them with PUBLIC_KEYS_HASH', async () => {
    const keys = vectorKeys();
    const pk = C.public_keys;
    expect(keys.toFields().map(String)).toEqual([
      pk.npk_hash,
      pk.ivpk_hash,
      pk.ovpk_hash,
      pk.tpk_hash,
      pk.mspk_hash,
      pk.fallback_hash,
    ]);
    expect((await keys.hash()).toString()).toBe(C.public_keys_hash);
  });

  it('master secrets, key hashes and nsk_app follow MASTER_SECRET / NPK_M / OVPK_M / TPK_M / MSPK_M / NSK_APP', () => {
    const sk = fr(C.sk);
    const nskM = derivePq1frMasterSecret(sk, 'nsk');
    expect(nskM.toString()).toBe(NSK_M);
    const ek = Uint8Array.from({ length: 1184 }, (_, i) => (7 * i) & 0xff);
    const keys = computePq1frPublicKeys(
      {
        nskM,
        ovskM: derivePq1frMasterSecret(sk, 'ovsk'),
        tskM: derivePq1frMasterSecret(sk, 'tsk'),
        msskM: derivePq1frMasterSecret(sk, 'mssk'),
      },
      ek,
    );
    expect(keys.equals(vectorKeys())).toBe(true);
    expect(computePq1frAppNullifierSecretKey(nskM, new AztecAddress(fr(C.address))).toString()).toBe(
      NSK_APP_OF_VECTOR_ADDRESS,
    );
  });

  it('derivePq1frKeys derives the ML-KEM pair from MASTER_SECRET(sk, 5) and hashes its ek into ivpkMHash', () => {
    const keys = derivePq1frKeys(fr(C.sk));
    const pk = C.public_keys;
    // every key hash but ivpk depends only on sk
    expect(
      [keys.publicKeys.npkMHash, keys.publicKeys.ovpkMHash, keys.publicKeys.tpkMHash, keys.publicKeys.mspkMHash].map(
        String,
      ),
    ).toEqual([pk.npk_hash, pk.ovpk_hash, pk.tpk_hash, pk.mspk_hash]);
    expect(keys.masterNullifierSecretKey.toString()).toBe(NSK_M);
    const ek = keys.postQuantumKeyPair.publicKey.toBuffer();
    expect(ek.length).toBe(1184);
    expect(keys.publicKeys.ivpkMHash).toEqual(pq1frIvpkHash(ek));
    // deterministic, and a working ML-KEM pair
    expect(derivePq1frKeys(fr(C.sk)).postQuantumKeyPair.publicKey.toBuffer()).toEqual(ek);
    const { cipherText, sharedSecret } = mlKem768.encapsulate(ek);
    expect(Buffer.from(mlKem768.decapsulate(cipherText, keys.postQuantumKeyPair.secretKey))).toEqual(
      Buffer.from(sharedSecret),
    );
  });

  it('computeAddress, the contract address and CompleteAddress reproduce the vector address under the switch', async () => {
    setProtocolHashScheme('pq1fr');
    const keys = vectorKeys();
    const partialAddress = await computePartialAddress(vectorInstance(keys));
    expect((await computeAddress(keys, partialAddress)).toString()).toBe(C.address);
    expect((await computeContractAddressFromInstance(vectorInstance(keys))).toString()).toBe(C.address);

    const complete = await CompleteAddress.create(new AztecAddress(fr(C.address)), keys, partialAddress);
    expect((await CompleteAddress.fromPublicKeysAndPartialAddress(keys, partialAddress)).equals(complete)).toBe(true);
    expect(complete.toBuffer().length).toBe(CompleteAddress.SIZE_IN_BYTES);
    expect(CompleteAddress.SIZE_IN_BYTES).toBe(32 * 8);
    const decoded = await CompleteAddress.fromString(complete.toString());
    expect(decoded.publicKeys).toBeInstanceOf(PqPublicKeys);
    expect(decoded.equals(complete)).toBe(true);
    expect(complete.toReadableString()).toContain(`IvpkM hash: ${C.public_keys.ivpk_hash}`);
    await expect(
      CompleteAddress.create(new AztecAddress(fr(C.address)), keys, partialAddress.add(Fr.ONE)),
    ).rejects.toThrow(/cannot be derived/);
  });

  it('CompleteAddress from a secret key uses the pq1-fr keys under the switch', async () => {
    setProtocolHashScheme('pq1fr');
    const sk = fr(C.sk);
    const partialAddress = new Fr(42);
    const complete = await CompleteAddress.fromSecretKeyAndPartialAddress(sk, partialAddress);
    const expected = derivePq1frKeys(sk).publicKeys;
    expect(complete.publicKeys.equals(expected)).toBe(true);
    expect(complete.address).toEqual(
      new AztecAddress(pq1frHash('CONTRACT_ADDRESS', [await expected.hash(), partialAddress])),
    );
    expect(await deriveAccountPublicKeys(sk)).toEqual(expected);
    expect(await CompleteAddress.random()).toBeInstanceOf(CompleteAddress);
  });

  it('the Grumpkin key paths refuse to run under the switch', async () => {
    setProtocolHashScheme('pq1fr');
    expect(() => deriveKeys(new Fr(1))).toThrow(/derivePq1frKeys/);
    setProtocolHashScheme('poseidon2');
    const { publicKeys } = await deriveKeys(new Fr(1));
    setProtocolHashScheme('pq1fr');
    await expect(computeAddress(publicKeys, new Fr(1))).rejects.toThrow(/needs PqPublicKeys/);
  });

  it('has no ivpk_m point', () => {
    const keys = vectorKeys();
    expect(() => keys.ivpkM).toThrow(/no ivpk_m point/);
    expect(Object.keys(keys)).not.toContain('ivpkM');
  });

  it('default keys are six zero hashes under the switch and unchanged otherwise', async () => {
    expect(PublicKeys.default()).not.toBeInstanceOf(PqPublicKeys);
    setProtocolHashScheme('pq1fr');
    const keys = PublicKeys.default();
    expect(keys).toBeInstanceOf(PqPublicKeys);
    expect(keys.isEmpty()).toBe(true);
    // SPEC §8.2: no empty-keys special case, the zero keys are hashed
    expect((await keys.hash()).toString()).toBe(ZERO_KEYS_HASH);
    expect(await PublicKeys.random()).toBeInstanceOf(PqPublicKeys);
  });

  it('serializes as six fields: buffer, fields and the instance registry event length', () => {
    setProtocolHashScheme('pq1fr');
    const keys = vectorKeys();
    expect(keys.toBuffer().length).toBe(6 * 32);
    expect(keys.toFields().length).toBe(6);
    expect(PublicKeys.fromBuffer(keys.toBuffer()).equals(keys)).toBe(true);
    expect(PublicKeys.fromString(keys.toString()).equals(keys)).toBe(true);
    expect(PublicKeys.fromFields(keys.toFields()).equals(keys)).toBe(true);
    // ContractInstancePublishedEvent log: tag, then address, version, salt, class id, init hash, immutables hash, the
    // keys and the deployer: 14 fields (SPEC §8.6), one fewer than with the ivpk_m point
    expect(1 + 6 + keys.toFields().length + 1).toBe(14);
  });

  it('JSON, plain objects and msgpack use the key ivpkMHash, independent of the switch', () => {
    const keys = vectorKeys();
    const json = JSON.parse(jsonStringify(keys));
    expect(Object.keys(json)).toContain('ivpkMHash');
    expect(Object.keys(json)).not.toContain('ivpkM');
    const parsed = PublicKeys.schema.parse(json);
    expect(parsed).toBeInstanceOf(PqPublicKeys);
    expect(parsed.equals(keys)).toBe(true);

    const encoded = deserializeFromMessagePack(serializeWithMessagePack({ publicKeys: keys }));
    expect(Object.keys(encoded.publicKeys)).toEqual([
      'npkMHash',
      'ivpkMHash',
      'ovpkMHash',
      'tpkMHash',
      'mspkMHash',
      'fbpkMHash',
    ]);
    expect(PublicKeys.fromPlainObject(encoded.publicKeys).equals(keys)).toBe(true);
    const instance = contractInstanceFromPlainObject({ ...vectorInstance(keys), publicKeys: encoded.publicKeys });
    expect(instance.publicKeys).toBeInstanceOf(PqPublicKeys);
  });

  it('the Grumpkin PublicKeys keeps its shape', async () => {
    const keys = await PublicKeys.random();
    expect(keys).not.toBeInstanceOf(PqPublicKeys);
    expect(PublicKeys.schema.parse(JSON.parse(jsonStringify(keys))).equals(keys)).toBe(true);
    const encoded = deserializeFromMessagePack(serializeWithMessagePack({ publicKeys: keys }));
    expect(Object.keys(encoded.publicKeys)).toContain('ivpkM');
    expect(keys.equals(vectorKeys())).toBe(false);
  });
});

describe('pq1-fr authwit, DelayedPublicMutable and protocol contracts hashes', () => {
  // Start every test from Poseidon2 explicitly, so the file passes whatever AZTEC_PROTOCOL_HASH says.
  beforeEach(() => setProtocolHashScheme('poseidon2'));
  afterEach(() => setProtocolHashScheme(undefined));

  it('authwit inner and outer hashes match the AUTHWIT_INNER / AUTHWIT_OUTER vectors under the switch', async () => {
    const inner = vector('AUTHWIT_INNER');
    const outer = vector('AUTHWIT_OUTER');
    const poseidonInner = await computeInnerAuthWitHash(inner.inputs.map(fr));
    setProtocolHashScheme('pq1fr');
    expect((await computeInnerAuthWitHash(inner.inputs.map(fr))).toString()).toBe(inner.out);
    expect(poseidonInner.toString()).not.toBe(inner.out);
    const [consumer, chainId, version, innerHash] = outer.inputs.map(fr);
    expect((await computeOuterAuthWitHash(new AztecAddress(consumer), chainId, version, innerHash)).toString()).toBe(
      outer.out,
    );
  });

  it('DelayedPublicMutableValues.hash is DPM_VALUES over its fields under the switch', async () => {
    const values = new DelayedPublicMutableValues(
      new ScheduledValueChange([new Fr(5)], [new Fr(6)], 29n),
      new ScheduledDelayChange(5n, 7n, 6n),
    );
    const poseidon = await values.hash();
    setProtocolHashScheme('pq1fr');
    const pq = await values.hash();
    expect(pq).toEqual(pq1frHash('DPM_VALUES', values.toFields()));
    expect(pq).not.toEqual(poseidon);
  });

  it('ProtocolContracts.hash matches the PROTOCOL_CONTRACTS vector under the switch', async () => {
    const v = vector('PROTOCOL_CONTRACTS');
    const contracts = new ProtocolContracts(v.inputs.map(x => new AztecAddress(fr(x))) as any);
    const poseidon = await contracts.hash();
    setProtocolHashScheme('pq1fr');
    expect((await contracts.hash()).toString()).toBe(v.out);
    expect(poseidon.toString()).not.toBe(v.out);
  });
});
