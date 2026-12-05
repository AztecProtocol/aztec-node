import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { Tx } from '../tx/tx.js';
import { LEANVM_MAX_PROOF_BYTES, LEANVM_TX_PROOF_VERSION, LeanVmTxProof } from './leanvm_tx_proof.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm');

function realProof(): LeanVmTxProof {
  return new LeanVmTxProof(
    LEANVM_TX_PROOF_VERSION,
    0,
    Buffer.alloc(32, 7),
    readFileSync(join(FIXTURES, 'txA.stmt')),
    readFileSync(join(FIXTURES, 'txA.zk.proof')),
  );
}

describe('LeanVmTxProof', () => {
  it('round-trips a real leanVM tx proof', () => {
    const p = realProof();
    const buf = p.toBuffer();
    expect(buf.length).toBe(p.getSize());
    expect(LeanVmTxProof.fromBuffer(buf).equals(p)).toBe(true);
  });

  it('carries the leanVM proof with its protocol version 5 header', () => {
    // leanVM PROTOCOL_VERSION 5: every proof starts with PROOF_MAGIC "LVMp" and the version (u32 LE); the node's
    // verifier refuses a proof without it (or naming another version) at decode.
    for (const f of ['txA.zk.proof', 'txA.plain.proof']) {
      const proof = LeanVmTxProof.fromBuffer(
        new LeanVmTxProof(
          LEANVM_TX_PROOF_VERSION,
          0,
          Buffer.alloc(32, 7),
          readFileSync(join(FIXTURES, 'txA.stmt')),
          readFileSync(join(FIXTURES, f)),
        ).toBuffer(),
      ).proof;
      expect(proof.subarray(0, 4).toString('latin1')).toBe('LVMp');
      expect(proof.readUInt32LE(4)).toBe(5);
    }
  });

  it('round-trips the empty placeholder', () => {
    const e = LeanVmTxProof.empty();
    expect(e.isEmpty()).toBe(true);
    expect(LeanVmTxProof.fromBuffer(e.toBuffer()).isEmpty()).toBe(true);
  });

  it('refuses oversized lengths before reading them', () => {
    const buf = realProof().toBuffer();
    const proofLenAt = 1 + 1 + 32 + 4 + readFileSync(join(FIXTURES, 'txA.stmt')).length;
    buf.writeUInt32BE(LEANVM_MAX_PROOF_BYTES + 1, proofLenAt);
    expect(() => LeanVmTxProof.fromBuffer(buf)).toThrow('too large');
    expect(
      () => new LeanVmTxProof(1, 0, Buffer.alloc(32), Buffer.alloc(0), Buffer.alloc(LEANVM_MAX_PROOF_BYTES + 1)),
    ).toThrow();
  });

  it('refuses unknown versions and short program ids', () => {
    const buf = realProof().toBuffer();
    buf[0] = 9;
    expect(() => LeanVmTxProof.fromBuffer(buf)).toThrow('version');
    expect(() => new LeanVmTxProof(1, 0, Buffer.alloc(31), Buffer.alloc(0), Buffer.alloc(0))).toThrow('32 bytes');
  });

  it('travels inside a Tx, through serialization, JSON and the split proof store', async () => {
    const base = Tx.random();
    const tx = new Tx(
      base.txHash,
      base.data,
      base.chonkProof,
      base.contractClassLogFields,
      base.publicFunctionCalldata,
      realProof(),
    );
    const back = Tx.fromBuffer(tx.toBuffer());
    expect(back.leanVmProof.equals(tx.leanVmProof)).toBe(true);
    expect(back.toBuffer()).toEqual(tx.toBuffer());

    const stripped = tx.withoutProof();
    expect(stripped.leanVmProof.isEmpty()).toBe(true);
    const joined = Tx.fromBuffers(stripped.toBuffer(), tx.proofsToBuffer());
    expect(joined.toBuffer()).toEqual(tx.toBuffer());

    // A proof store written before leanVM proofs existed holds only the Chonk proof.
    const legacy = Tx.fromBuffers(stripped.toBuffer(), tx.chonkProof.toBuffer());
    expect(legacy.leanVmProof.isEmpty()).toBe(true);

    const fromJson = await Tx.schema.parseAsync(JSON.parse(jsonStringify(tx)));
    expect(fromJson.leanVmProof.equals(tx.leanVmProof)).toBe(true);

    expect(Tx.clone(tx).leanVmProof.equals(tx.leanVmProof)).toBe(true);
    // A real ZK tx with its proof fits the raised gossip limit (1 MB) and not the old one by much.
    expect(tx.getSize()).toBeLessThan(1024 * 1024);
  });
});
