import { LeanVmProgramLibrary } from '@aztec-labs/stdlib/proofs';
import type { Tx } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';

import { leanVmMessage } from './messages.js';

describe('leanVmMessage', () => {
  const ids = [Buffer.alloc(32, 1), Buffer.alloc(32, 2), Buffer.alloc(32, 3)];
  const library = new LeanVmProgramLibrary(ids);
  const statement = Buffer.from('a v1a statement');
  const tx = (leanVmProof: unknown) => ({ leanVmProof, getTxHash: () => '0xabc' }) as unknown as Tx;

  it("carries the transaction's statement and its program's library index", () => {
    const message = leanVmMessage(tx({ programId: ids[2], statement, proof: Buffer.from([1]) }), library);
    expect(message).toEqual({ program: 2, statement });
  });

  it('refuses a transaction without a leanVM proof, or of a program the library does not hold', () => {
    expect(() => leanVmMessage(tx(undefined), library)).toThrow(/carries no leanVM proof/);
    expect(() => leanVmMessage(tx({ programId: ids[0], statement, proof: Buffer.alloc(0) }), library)).toThrow(
      /carries no leanVM proof/,
    );
    expect(() =>
      leanVmMessage(tx({ programId: Buffer.alloc(32, 9), statement, proof: Buffer.from([1]) }), library),
    ).toThrow(/not in the library/);
  });
});
