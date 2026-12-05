import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { Buffer } from 'buffer';

import {
  LeanVmClientProof,
  LeanVmMergeInputs,
  LeanVmMergeResult,
  LeanVmTxStatement,
  getLeanVmClientProof,
} from './leanvm_merge_job.js';

const statement = (kind: number, byte: number) => new LeanVmTxStatement(kind, new Buffer32(Buffer.alloc(32, byte)));

describe('LEANVM_MERGE job', () => {
  it('round-trips a merge of client proofs and its prefix', () => {
    const inputs = LeanVmMergeInputs.ofClients(
      [
        new LeanVmClientProof(statement(1, 9), Buffer.from('a proof')),
        new LeanVmClientProof(statement(0, 8), Buffer.alloc(0)),
      ],
      [statement(0, 1), statement(1, 2)],
    );
    const back = LeanVmMergeInputs.fromBuffer(inputs.toBuffer());
    expect(back.isLeaf).toBe(true);
    expect(back.toBuffer().equals(inputs.toBuffer())).toBe(true);
    expect(back.clients[0].proof.toString()).toBe('a proof');
    expect(back.prefix.map(s => s.kind)).toEqual([0, 1]);
  });

  it('round-trips a merge of merges', () => {
    const inputs = LeanVmMergeInputs.ofMerges(Buffer.from('left'), Buffer.from('right node'));
    const back = LeanVmMergeInputs.fromBuffer(inputs.toBuffer());
    expect(back.isLeaf).toBe(false);
    expect(back.merges.map(m => m.toString())).toEqual(['left', 'right node']);
  });

  it('refuses a level-1 merge of no or three clients', () => {
    const c = new LeanVmClientProof(statement(0, 1), Buffer.alloc(1));
    expect(() => LeanVmMergeInputs.ofClients([], [])).toThrow();
    expect(() => LeanVmMergeInputs.ofClients([c, c, c], [])).toThrow();
  });

  it('round-trips a result and reads the aggregate proof out of its node file', () => {
    const claims = Buffer.from('claims');
    const length = Buffer.alloc(8);
    length.writeBigUInt64LE(BigInt(claims.length));
    const node = Buffer.concat([length, claims, Buffer.from('the proof')]);
    const result = new LeanVmMergeResult(node, Buffer32.ZERO, new Buffer32(Buffer.alloc(32, 5)), 123);
    const back = LeanVmMergeResult.fromBuffer(result.toBuffer());
    expect(back.cycles).toBe(123);
    expect(back.chainOut.equals(result.chainOut)).toBe(true);
    expect(back.aggregateProof().toString()).toBe('the proof');
  });

  it('reads a client proof only from a tx that carries one', () => {
    const proof = new LeanVmClientProof(statement(0, 1), Buffer.alloc(1));
    expect(getLeanVmClientProof({ leanVmClientProof: proof })).toBe(proof);
    expect(getLeanVmClientProof({})).toBeUndefined();
  });
});
