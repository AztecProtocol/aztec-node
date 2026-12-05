import { times } from '@aztec-labs/foundation/collection';
import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { MAX_TX_SIZE_KB } from '../p2p/constants.js';
import { Tx } from '../tx/tx.js';
import {
  LEANVM_MAX_PROOF_BYTES,
  LEANVM_MAX_STATEMENT_BYTES,
  LEANVM_TX_PROOF_VERSION,
  LeanVmTxProof,
} from './leanvm_tx_proof.js';
import { encodeLeanVmStatementV3, parseLeanVmStatementV3 } from './leanvm_statement_v3.js';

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

  it('round-trips every statement version with a real proof and every size class, inside a Tx', () => {
    const v2 = JSON.parse(readFileSync(join(FIXTURES, 'e_vectors.json'), 'utf8'));
    const v3 = JSON.parse(readFileSync(join(FIXTURES, 'e_vectors_v3.json'), 'utf8'));
    const statements = [
      readFileSync(join(FIXTURES, 'txA.stmt')),
      Buffer.from(v2.enc_head + v2.enc_groups, 'hex'),
      Buffer.from(v3.v3.statement, 'hex'),
      Buffer.from(v3.corpus.s2.statement, 'hex'),
      Buffer.from(v3.corpus.s3.statement, 'hex'),
    ];
    const proof = readFileSync(join(FIXTURES, 'txA.zk.proof'));
    const base = Tx.random();
    for (const statement of statements) {
      for (const sizeClass of [0, 1, 2, 11]) {
        const p = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, sizeClass, Buffer.alloc(32, 7), statement, proof);
        expect(LeanVmTxProof.fromBuffer(p.toBuffer()).equals(p)).toBe(true);
        const tx = new Tx(
          base.txHash,
          base.data,
          base.chonkProof,
          base.contractClassLogFields,
          base.publicFunctionCalldata,
          p,
        );
        expect(Tx.fromBuffer(tx.toBuffer()).leanVmProof.equals(p)).toBe(true);
      }
    }
  });

  it('takes a v3 statement with every group at its cap, and a Tx with it and a heavy proof fits the gossip limit', () => {
    const s = parseLeanVmStatementV3(
      Buffer.from(JSON.parse(readFileSync(join(FIXTURES, 'e_vectors_v3.json'), 'utf8')).v3.statement, 'hex'),
    );
    const f = (i: number) => BigInt(i + 1);
    const call = (i: number) => ({ msgSender: f(i), contract: f(i), isStatic: false, calldataHash: f(i) });
    const log = (i: number) => times(16, j => f(i * 16 + j));
    const l2l1 = (i: number) => ({ recipient: f(i), content: f(i), sender: f(i) });
    const n = <T>(k: number, g: (i: number) => T, off: number) => times(k, i => g(i + off));
    s.effects = {
      noteHashes: [n(64, f, 0), n(64, f, 100)],
      nullifiers: [n(64, f, 200), n(64, f, 300)],
      logs: [n(64, log, 0), n(64, log, 100)],
      l2ToL1: [n(8, l2l1, 0), n(8, l2l1, 10)],
      calls: [n(32, call, 0), n(32, call, 40)],
      teardown: [call(99)],
      classLogs: [{ value: 7n, length: 1234, address: 8n }],
    };
    const full = encodeLeanVmStatementV3(s);
    expect(parseLeanVmStatementV3(full).effects.logs[1]).toHaveLength(64);
    expect(full.length).toBeLessThanOrEqual(LEANVM_MAX_STATEMENT_BYTES);
    const p = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, 2, Buffer.alloc(32, 7), full, Buffer.alloc(450_000, 1));
    expect(LeanVmTxProof.fromBuffer(p.toBuffer()).equals(p)).toBe(true);
    expect(p.getSize()).toBeLessThan(MAX_TX_SIZE_KB * 1024 - 100_000);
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
