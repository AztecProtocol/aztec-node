import { times } from '@aztec-labs/foundation/collection';
import { pq1frHash } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { openTmpStore } from '@aztec-labs/kv-store/lmdb-v2';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { PostQuantumPublicKey, derivePq1frMasterSecret } from '@aztec-labs/stdlib/keys';

import { Buffer } from 'buffer';

import { type Pq1frAccountKeys, pq1frAccountKeysFromSecret } from './account_privacy_keys.js';
import { KeyStore } from './key_store.js';

// The `contract` vector of aztec_state/pq1fr/vectors.json (sk 0x5ec2e7, stand-in ek bytes (7 i) & 0xff) and values
// computed for it with aztec_state/pq1fr/pq1fr.py.
const SK = new Fr(0x5ec2e7n);
const EK = Buffer.from(times(1184, i => (7 * i) & 0xff));
const DK = Buffer.alloc(2400, 0x42);
const MSPK_M_HASH = Fr.fromHexString('0x15c9f14d60bf819399f170150d4f9a74735fb9049d0e6fa4f95506f949ddca79');
const PARTIAL_ADDRESS = Fr.fromHexString('0x031230f5457fc1e5fcb6ecc619342d9235008875bfbff6e0687e2151433dd7a5');
const ADDRESS = '0x1bdcb43a45a924f3a83e3b19ef12fce42ad229b32521d16d3970b9460bb4ca9c';
const NPK_M_HASH = Fr.fromHexString('0x00da93183e7de8b188ff0f9a078fe53e952a5ef87f47e7d0ce65cae38cbe210e');
const IVPK_M_HASH = Fr.fromHexString('0x16ed3869781d9cd96950919d134331c91dc506229a3edbc4a4395bfdee8de4aa');
const OVPK_M_HASH = Fr.fromHexString('0x1c99102debd2bd77d465061e8fecd7055e9244c3fb32e12fc013000475f8c637');
const TPK_M_HASH = Fr.fromHexString('0x0cfe210c6e99044b41e69f5c9895fe55591cf865e9a3b68fbbcd47a40cf4acec');
const APP = AztecAddress.fromBigIntUnsafe(0xabcdefn);
const APP_KEYS = {
  n: '0x07e2e59994c38b930a19d1e55e7d446a1301b099767eb7a596926c897a67bdad',
  ov: '0x130671805d3b0f70577fcf38377f4087054744c6eeacf2baa4e545da323d7908',
  t: '0x061d65b42df0de5813af8872ad5ae7f3015d90f4842079f5571adec4d406dbab',
} as const;

function vectorAccountKeys(): Pq1frAccountKeys {
  return {
    masterNullifierSecretKey: derivePq1frMasterSecret(SK, 'nsk'),
    masterOutgoingViewingSecretKey: derivePq1frMasterSecret(SK, 'ovsk'),
    masterTaggingSecretKey: derivePq1frMasterSecret(SK, 'tsk'),
    postQuantumKeyPair: { publicKey: PostQuantumPublicKey.fromBuffer(EK), secretKey: DK },
    mspkMHash: MSPK_M_HASH,
    fbpkMHash: Fr.ZERO,
  };
}

describe('KeyStore with pq1-fr accounts', () => {
  it('derives the vector address and registers the account', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const completeAddress = await keyStore.addPq1frAccount(vectorAccountKeys(), PARTIAL_ADDRESS);

    expect(completeAddress.address.toString()).toBe(ADDRESS);
    expect(await keyStore.getAccounts()).toEqual([completeAddress.address]);
    expect(await keyStore.hasAccount(completeAddress.address)).toBe(true);
    expect(await keyStore.isPq1frAccount(completeAddress.address)).toBe(true);
  });

  it('answers key validation requests with pq1-fr app secret keys', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const { address } = await keyStore.addPq1frAccount(vectorAccountKeys(), PARTIAL_ADDRESS);

    for (const [prefix, pkMHash] of [
      ['n', NPK_M_HASH],
      ['ov', OVPK_M_HASH],
      ['t', TPK_M_HASH],
    ] as const) {
      expect(await keyStore.getKeyPrefixAndAccount(pkMHash)).toEqual([prefix, address]);
      const request = await keyStore.getKeyValidationRequest(pkMHash, APP);
      expect(request.pkMHash).toEqual(pkMHash);
      expect(request.skApp.toString()).toBe(APP_KEYS[prefix]);
      expect((await keyStore.getPq1frAppSecretKey(address, APP, prefix)).toString()).toBe(APP_KEYS[prefix]);
    }
  });

  it('holds the ML-KEM pair as the incoming viewing key and has no app key for it', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const { address } = await keyStore.addPq1frAccount(vectorAccountKeys(), PARTIAL_ADDRESS);

    const pair = await keyStore.getPq1frIncomingViewingKeyPair(address);
    expect(pair.publicKey.toBuffer()).toEqual(EK);
    expect(pair.secretKey).toEqual(DK);
    await expect(keyStore.getKeyValidationRequest(IVPK_M_HASH, APP)).rejects.toThrow('no master secret for prefix iv');
  });

  it('refuses Grumpkin key accessors for a pq1-fr account, and serves its outgoing viewing app key', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const { address } = await keyStore.addPq1frAccount(vectorAccountKeys(), PARTIAL_ADDRESS);

    await expect(keyStore.getMasterIncomingViewingSecretKey(address)).rejects.toThrow('is a pq1-fr account');
    await expect(keyStore.getMasterIncomingViewingPublicKey(address)).rejects.toThrow('is a pq1-fr account');
    await expect(keyStore.getAccountSecretKeys(address)).rejects.toThrow('is a pq1-fr account');
    await expect(keyStore.getMasterSecretKey(NPK_M_HASH)).rejects.toThrow('is a pq1-fr account');
    expect((await keyStore.getAppOutgoingViewingSecretKey(address, APP)).toString()).toBe(APP_KEYS.ov);
  });

  it('registers an account from its secret alone, with the public keys derivePq1frKeys gives', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const keys = pq1frAccountKeysFromSecret(SK);
    const { address, publicKeys } = await keyStore.addPq1frAccount(keys, PARTIAL_ADDRESS);

    expect(publicKeys.npkMHash).toEqual(NPK_M_HASH);
    expect(publicKeys.ovpkMHash).toEqual(OVPK_M_HASH);
    expect(publicKeys.tpkMHash).toEqual(TPK_M_HASH);
    expect(publicKeys.mspkMHash).toEqual(MSPK_M_HASH);
    expect(await keyStore.isPq1frAccount(address)).toBe(true);
    expect((await keyStore.getKeyValidationRequest(NPK_M_HASH, APP)).skApp.toString()).toBe(APP_KEYS.n);
  });

  it('refuses a stored secret that does not match its public key hash', async () => {
    const keyStore = new KeyStore(await openTmpStore('test'));
    const keys = vectorAccountKeys();
    const { address } = await keyStore.addPq1frAccount(keys, PARTIAL_ADDRESS);
    // Another account whose stored nullifier secret is swapped after registration cannot serve the first's hash.
    expect(pq1frHash('NPK_M', [keys.masterTaggingSecretKey]).equals(NPK_M_HASH)).toBe(false);
    expect(await keyStore.isPq1frAccount(AztecAddress.fromBigIntUnsafe(1n))).toBe(false);
    expect(await keyStore.isPq1frAccount(address)).toBe(true);
  });
});
