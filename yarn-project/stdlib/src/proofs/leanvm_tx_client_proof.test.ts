import { Buffer } from 'buffer';
import { Buffer32 } from '@aztec-labs/foundation/buffer';

import { LeanVmClientProof, LeanVmTxStatement } from './leanvm_merge_job.js';
import {
  LeanVmProgramLibrary,
  blake3Keyed,
  digestV1a,
  leanVmClientProofAccessor,
  leanVmClientProofFromTx,
} from './leanvm_tx_client_proof.js';

/** gen.py's pq1-fr transfer a (one input note): its TxStatement v1a and the D node_verifier computes. */
const STATEMENT_A = Buffer.from(
  '415a5051010000000000000000000000c25e0ae39718b17b955203789fca0fd75035758d2b66a88e58aa99f8248b4106697a000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000808d5b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080c6a47e8d030000000000000000000000000000000000000000000000000000000000000000000000000000000000925c2aaf53d1c2701f1f42ebbe3bec30e6d6c01b6f08a90c4bf50f051dbb6510cc58a9b079e82fa98af696a7ecef53f7540924d19b77b9ab0c0f88dfa210260a0000000000000000000000000000000020600000000000000000000000000000f0882217fdb1e2a2e1657584ec7378b812570f5da55de45b2cf2dbf9a295460f00000000000000000000000000000000cc8d2bfbacded0877296bd1bc60e2cc88c2cdf501e4816b5fc56ebc31d0173100200000000000000000000000000000014ba1b1fb8c5caba46dc55b6b29e2e8a2edbde3b4328179976ca2302f189b20fe1b0407034f85366e89e4dec461e5eaca992076e87c558bdc90efb67579a361a02000000000000000000000000000000062eb919071c94f1f0f70a865926722c59de5dabb83559c210f3e76a102d831e310c785edd852d681bb96d09abcac6f3e6e4c0abab9bf699777713eeab68e51c000000000000000000000000000000000100000000000000000000000000000001000000000000000000000000000000c7f2b0cf30405ac7ce4bb71b7e5c85075029c5963a8b103ed0cc41a3e1fdc90e00000000000000000000000000000000',
  'hex',
);
const D_A = '3d598d64cf338de642539541146254299524c0e6864750a807116da53fc78d56';

describe('leanVM client proofs from the node transaction', () => {
  it('BLAKE3 keyed hash matches the reference at chunk and block boundaries', () => {
    const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
    const data = Buffer.from(Array.from({ length: 3075 }, (_, i) => i % 251));
    const vectors: [number, string][] = [
      [0, '73492b19995d71cdb1e9d74decc09809eb732f1b00bc95c27cb15f9dd4d6478f'],
      [1, 'd08b45c6b127ee94f3f8527a0b82a5f80be1695a0eaec6022e772c0eb95a7e8b'],
      [64, 'cfaf838ff320e0d87301dcba02b1a4bb397d65119f57403df2817a51d4025f9b'],
      [65, 'd8a45528bfa93a0d9b7bf4c840b68f64af0b9ad3d0bbd6c1421c2a4cf1cdf3b4'],
      [1024, 'f45a9249a627fdf1fcf13c0e6376f6a9a9b2056d6e1b5693a4b119a3453665f9'],
      [1025, '82223147a9b804a0c3f9a921b8d8aee250d1a51bb76be72152e6d5e8f27349b3'],
      [2048, '636bfa717d4f9fc3e59da9b2e5cce6a2b78eb70469c0fce49da38b5419892423'],
      [3075, 'aea27f25760f81ddf1cdb6675d882aab8194bea31c8c22a722a5fe513277b02c'],
    ];
    for (const [n, expected] of vectors) {
      expect([n, blake3Keyed(key, data.subarray(0, n)).toString('hex')]).toEqual([n, expected]);
    }
  });

  it("computes a real v1a statement's D as node_verifier does", () => {
    expect(digestV1a(STATEMENT_A).toString('hex')).toEqual(D_A);
    const flipped = Buffer.from(STATEMENT_A);
    flipped[500] ^= 1;
    expect(digestV1a(flipped).toString('hex')).not.toEqual(D_A);
    expect(() => digestV1a(STATEMENT_A.subarray(0, 400))).toThrow();
  });

  it("maps the node's Tx.leanVmProof to the aggregator's client proof by the library's program index", () => {
    const ids = [Buffer.alloc(32, 0xa0), Buffer.alloc(32, 0xa1)];
    const library = LeanVmProgramLibrary.fromHexList(ids.map(id => '0x' + id.toString('hex')).join(','));
    const vmProof = Buffer.from([1, 2, 3]);
    const tx = { leanVmProof: { programId: ids[1], statement: STATEMENT_A, proof: vmProof } };
    const proof = leanVmClientProofFromTx(tx, library)!;
    expect(proof.statement.equals(new LeanVmTxStatement(1, Buffer32.fromString(D_A)))).toBe(true);
    expect(proof.proof).toEqual(vmProof);
    expect(leanVmClientProofFromTx({ leanVmProof: { ...tx.leanVmProof, proof: Buffer.alloc(0) } }, library)).toBe(
      undefined,
    );
    expect(leanVmClientProofFromTx({}, library)).toBeUndefined();
    expect(() =>
      leanVmClientProofFromTx({ leanVmProof: { ...tx.leanVmProof, programId: Buffer.alloc(32, 7) } }, library),
    ).toThrow(/not in the aggregate's library/);
  });

  it('builds a library from key indexes, which may skip other roles, and refuses repeats', () => {
    const a = Buffer.alloc(32, 1);
    const b = Buffer.alloc(32, 2);
    const lib = LeanVmProgramLibrary.fromIndexed([
      { index: 0, id: a },
      { index: 3, id: b },
    ]);
    expect(lib.indexOf(b)).toBe(3);
    expect(lib.indexOf(Buffer.alloc(32, 9))).toBeUndefined();
    expect(lib.equals(LeanVmProgramLibrary.fromHexList(`${a.toString('hex')}`))).toBe(false);
    expect(LeanVmProgramLibrary.fromIndexed([{ index: 0, id: a }]).equals(LeanVmProgramLibrary.fromHexList(a.toString('hex')))).toBe(true);
    expect(() => LeanVmProgramLibrary.fromIndexed([{ index: 0, id: a }, { index: 1, id: a }])).toThrow('repeats');
    expect(() => LeanVmProgramLibrary.fromIndexed([{ index: 0, id: a }, { index: 0, id: b }])).toThrow('repeats');
    expect(() => LeanVmProgramLibrary.fromIndexed([{ index: 255, id: a }])).toThrow('0 to 254');
  });

  it('keeps the stub field without a library', () => {
    const stub = new LeanVmClientProof(new LeanVmTxStatement(0, Buffer32.fromString(D_A)), Buffer.from([9]));
    expect(leanVmClientProofAccessor(undefined)({ leanVmClientProof: stub })).toBe(stub);
    expect(
      leanVmClientProofAccessor(undefined)({
        leanVmProof: { programId: Buffer.alloc(32), statement: STATEMENT_A, proof: Buffer.from([1]) },
      }),
    ).toBeUndefined();
  });
});
