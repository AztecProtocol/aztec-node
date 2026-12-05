import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { SerializableContractInstance } from '@aztec-labs/stdlib/contract';
import { PqPublicKeys } from '@aztec-labs/stdlib/keys';

import { serializeContractInstance } from './cdb_ipc_server.js';

describe('cdb_ipc_server', () => {
  it('serializes the complete public keys shape expected by the C++ AVM', async () => {
    const instance = (await SerializableContractInstance.random()).withAddress(await AztecAddress.random());

    const serialized = serializeContractInstance(instance);
    const publicKeys = serialized.publicKeys as Record<string, Buffer | Record<string, Buffer>>;

    expect(publicKeys).toEqual({
      npkMHash: instance.publicKeys.npkMHash.toBuffer(),
      ivpkM: {
        x: instance.publicKeys.ivpkM.x.toBuffer(),
        y: instance.publicKeys.ivpkM.y.toBuffer(),
      },
      ovpkMHash: instance.publicKeys.ovpkMHash.toBuffer(),
      tpkMHash: instance.publicKeys.tpkMHash.toBuffer(),
      mspkMHash: instance.publicKeys.mspkMHash.toBuffer(),
      fbpkMHash: instance.publicKeys.fbpkMHash.toBuffer(),
    });
  });

  it('serializes pq1-fr public keys with ivpkMHash in place of the ivpkM point', async () => {
    const keys = await PqPublicKeys.random();
    const base = (await SerializableContractInstance.random()).withAddress(await AztecAddress.random());
    const serialized = serializeContractInstance({ ...base, publicKeys: keys });

    expect(serialized.publicKeys).toEqual({
      npkMHash: keys.npkMHash.toBuffer(),
      ivpkMHash: keys.ivpkMHash.toBuffer(),
      ovpkMHash: keys.ovpkMHash.toBuffer(),
      tpkMHash: keys.tpkMHash.toBuffer(),
      mspkMHash: keys.mspkMHash.toBuffer(),
      fbpkMHash: keys.fbpkMHash.toBuffer(),
    });
  });
});
