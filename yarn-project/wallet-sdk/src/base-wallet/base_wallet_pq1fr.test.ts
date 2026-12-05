import type { Account } from '@aztec-labs/aztec.js/account';
import type { AztecNode } from '@aztec-labs/aztec.js/node';
import type { Aliased } from '@aztec-labs/aztec.js/wallet';
import { setProtocolHashScheme } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar } from '@aztec-labs/foundation/curves/grumpkin';
import { type PXE, pq1frAccountKeysFromSecret } from '@aztec-labs/pxe/server';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { type CompleteAddress, SerializableContractInstance, computePartialAddress } from '@aztec-labs/stdlib/contract';
import { deriveKeys } from '@aztec-labs/stdlib/keys';
import { type MockProxy, mock } from 'jest-mock-extended';

import { BaseWallet } from './base_wallet.js';

class BasicWallet extends BaseWallet {
  constructor(pxe: PXE, node: AztecNode) {
    super(pxe, node);
  }

  protected override getAccountFromAddress(_address: AztecAddress): Promise<Account> {
    throw new Error('Method not implemented.');
  }

  override getAccounts(): Promise<Aliased<AztecAddress>[]> {
    throw new Error('Method not implemented.');
  }
}

describe('BaseWallet.registerContract account keys', () => {
  let pxe: MockProxy<PXE>;
  let wallet: BasicWallet;
  const secret = new Fr(0x5ec2e7n);

  const setUp = async () => {
    pxe = mock<PXE>();
    wallet = new BasicWallet(pxe, mock<AztecNode>());
    const instance = (await SerializableContractInstance.random()).withAddress(await AztecAddress.random());
    pxe.registerContract.mockResolvedValue(instance.address);
    const completeAddress = { address: instance.address } as CompleteAddress;
    pxe.registerAccount.mockResolvedValue(completeAddress);
    pxe.registerPq1frAccount.mockResolvedValue(completeAddress);
    return instance;
  };

  afterEach(() => setProtocolHashScheme(undefined));

  it('registers a pq1-fr account from its secret under AZTEC_PROTOCOL_HASH=pq1fr, without deriveKeys', async () => {
    setProtocolHashScheme('pq1fr');
    const instance = await setUp();
    expect(() => deriveKeys(secret)).toThrow(/derivePq1frKeys/);

    await wallet.registerContract(instance, undefined, secret);

    expect(pxe.registerAccount).not.toHaveBeenCalled();
    expect(pxe.registerPq1frAccount).toHaveBeenCalledTimes(1);
    const [keys, partialAddress] = pxe.registerPq1frAccount.mock.calls[0];
    const expected = pq1frAccountKeysFromSecret(secret);
    expect(keys.masterNullifierSecretKey).toEqual(expected.masterNullifierSecretKey);
    expect(keys.masterOutgoingViewingSecretKey).toEqual(expected.masterOutgoingViewingSecretKey);
    expect(keys.masterTaggingSecretKey).toEqual(expected.masterTaggingSecretKey);
    expect(keys.mspkMHash).toEqual(expected.mspkMHash);
    expect(keys.fbpkMHash).toEqual(expected.fbpkMHash);
    expect(keys.postQuantumKeyPair.publicKey.toBuffer()).toEqual(expected.postQuantumKeyPair.publicKey.toBuffer());
    // The pq1-fr partial address (SPEC §4), not the Poseidon2 one.
    expect(partialAddress).toEqual(await computePartialAddress(instance));
    setProtocolHashScheme('poseidon2');
    expect(partialAddress).not.toEqual(await computePartialAddress(instance));
  });

  it('refuses Grumpkin master secret keys under pq1fr', async () => {
    setProtocolHashScheme('pq1fr');
    const instance = await setUp();
    const grumpkin = {
      masterNullifierHidingSecretKey: GrumpkinScalar.random(),
      masterIncomingViewingSecretKey: GrumpkinScalar.random(),
      masterOutgoingViewingSecretKey: GrumpkinScalar.random(),
      masterTaggingSecretKey: GrumpkinScalar.random(),
      masterMessageSigningSecretKey: GrumpkinScalar.random(),
      masterFallbackSecretKey: GrumpkinScalar.random(),
    };
    await expect(wallet.registerContract(instance, undefined, grumpkin)).rejects.toThrow(
      /registered from its secret key/,
    );
    expect(pxe.registerPq1frAccount).not.toHaveBeenCalled();
    expect(pxe.registerAccount).not.toHaveBeenCalled();
  });

  it('keeps deriveKeys and registerAccount on the default scheme', async () => {
    setProtocolHashScheme('poseidon2');
    const instance = await setUp();

    await wallet.registerContract(instance, undefined, secret);

    expect(pxe.registerPq1frAccount).not.toHaveBeenCalled();
    expect(pxe.registerAccount).toHaveBeenCalledTimes(1);
    const [keys, partialAddress] = pxe.registerAccount.mock.calls[0];
    expect(keys).toEqual(await deriveKeys(secret));
    expect(partialAddress).toEqual(await computePartialAddress(instance));
  });

  it('throws when the registered account address is not the instance address', async () => {
    setProtocolHashScheme('pq1fr');
    const instance = await setUp();
    pxe.registerPq1frAccount.mockResolvedValue({ address: await AztecAddress.random() } as CompleteAddress);
    await expect(wallet.registerContract(instance, undefined, secret)).rejects.toThrow(/does not match/);
  });
});
