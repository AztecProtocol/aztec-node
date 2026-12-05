import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import {
  LEANVM_KEY_PREFIX_V1,
  LEANVM_TX_PROOF_VERSION,
  LeanVmTxProof,
  encodeLeanVmStatementV1a,
  encodeLeanVmStatementV2,
  encodeLeanVmStatementV3,
  leanVmStatementFromKernel,
  leanVmStatementV2FromKernel,
  leanVmStatementV3FromKernel,
} from '@aztec-labs/stdlib/proofs';
import { Tx } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import {
  type LeanVmNativeVerifier,
  LeanVmVerifier,
  leanVmProofSizeClass,
  leanVmVerifierConfigFromEnv,
  loadLeanVmNativeVerifier,
} from './leanvm_verifier.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '../../../stdlib/src/proofs/fixtures/leanvm');
const PROGRAM_ID = Buffer.alloc(32, 0xaa);

/** A tx whose leanVM statement is built from its own kernel public inputs (so strict binding holds). */
function txWithStatement(mutateStatement?: (stmt: Buffer) => void): Tx {
  const base = Tx.random();
  base.data.forRollup!.end.noteHashes[0] = new Fr(42n);
  const stmt = encodeLeanVmStatementV1a(
    leanVmStatementFromKernel(base.data, { anchorHeaderHash: 1n, kernelId: 2n, classRegistryPublicDataRoot: 3n }),
  );
  mutateStatement?.(stmt);
  const proof = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, 1, PROGRAM_ID, stmt, Buffer.alloc(1000, 1));
  return new Tx(
    base.txHash,
    base.data,
    base.chonkProof,
    base.contractClassLogFields,
    base.publicFunctionCalldata,
    proof,
  );
}

/** A tx carrying a v2 statement built from its own kernel public inputs; `mutateTx` then changes the tx only. */
function txWithV2Statement(mutateTx?: (tx: Tx) => void): Tx {
  const base = Tx.random();
  const end = base.data.forRollup!.end;
  end.nullifiers[0] = new Fr(41n);
  end.nullifiers[1] = new Fr(42n);
  const stmt = encodeLeanVmStatementV2(
    leanVmStatementV2FromKernel(base.data, { anchorHash: 1n, kernelId: 2n }, LEANVM_KEY_PREFIX_V1),
  );
  const proof = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, 1, PROGRAM_ID, stmt, Buffer.alloc(1000, 1));
  const tx = new Tx(
    base.txHash,
    base.data,
    base.chonkProof,
    base.contractClassLogFields,
    base.publicFunctionCalldata,
    proof,
  );
  mutateTx?.(tx);
  return tx;
}

/** A tx carrying a v3 statement built from its own kernel public inputs; `mutateTx` then changes the tx only. */
function txWithV3Statement(mutateTx?: (tx: Tx) => void): Tx {
  const base = Tx.random();
  const end = base.data.forRollup!.end;
  end.nullifiers[0] = new Fr(41n);
  end.nullifiers[1] = new Fr(42n);
  base.data.expirationTimestamp = 1_800_000_000n;
  const stmt = encodeLeanVmStatementV3(
    leanVmStatementV3FromKernel(
      base.data,
      times(25, i => BigInt(i + 1)),
    ),
  );
  const proof = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, 1, PROGRAM_ID, stmt, Buffer.alloc(1000, 1));
  const tx = new Tx(
    base.txHash,
    base.data,
    base.chonkProof,
    base.contractClassLogFields,
    base.publicFunctionCalldata,
    proof,
  );
  mutateTx?.(tx);
  return tx;
}

/**
 * Bytes laid out as a version 5 leanVM proof's head: `LVMp`, u32 version, u32 stream length, then 16-byte stream
 * elements; the rate scalar (element 10) announces `class` (ZK flag 2, lane set 1 above it). The body is filler.
 */
function proofAnnouncingClass(cls: number, version = 5): Buffer {
  const n = 40;
  const b = Buffer.alloc(12 + 16 * n + 64, 7);
  b.write('LVMp', 0, 'ascii');
  b.writeUInt32LE(version, 4);
  b.writeUInt32LE(n, 8);
  b.writeBigUInt64LE(1n, 12 + 16 * 10);
  b.writeBigUInt64LE(2n | (BigInt(cls) << 8n) | (1n << 48n), 12 + 16 * 10 + 8);
  return b;
}

/** `tx` with its leanVM proof replaced: same statement and program, the given wrapper sizeClass and proof bytes. */
function withProof(tx: Tx, sizeClass: number, proof: Buffer): Tx {
  const p = tx.leanVmProof;
  return new Tx(
    tx.txHash,
    tx.data,
    tx.chonkProof,
    tx.contractClassLogFields,
    tx.publicFunctionCalldata,
    new LeanVmTxProof(p.version, sizeClass, p.programId, p.statement, proof),
  );
}

function mockNative(ok = true) {
  const calls: Buffer[] = [];
  const native: LeanVmNativeVerifier = {
    loadProgram: () => PROGRAM_ID,
    programIds: () => [PROGRAM_ID],
    statementDigest: () => [Buffer.alloc(32), Buffer.alloc(32)],
    verify: (_id, statement) => {
      calls.push(statement);
      return Promise.resolve(
        ok ? { ok, digest: Buffer.alloc(32), durationMs: 1 } : { ok, error: 'refused', durationMs: 1 },
      );
    },
  };
  return { native, calls };
}

function programsFile(): string {
  const dir = mkdtempSync(join(tmpdir(), 'leanvm-'));
  writeFileSync(join(dir, 'p.py'), 'unused by the mock');
  return dir;
}

describe('leanVmVerifierConfigFromEnv', () => {
  const base = { LEANVM_VERIFIER_ADDON: 'a.node', LEANVM_PROGRAMS_FILE: 'p.json' };

  it('is strict by default and refuses digest-only without the test opt-in', () => {
    expect(leanVmVerifierConfigFromEnv(base)?.leanVmStatementBinding).toBe('strict');
    expect(() => leanVmVerifierConfigFromEnv({ ...base, LEANVM_STATEMENT_BINDING: 'digest-only' })).toThrow(
      'LEANVM_ALLOW_DIGEST_ONLY',
    );
    const ok = leanVmVerifierConfigFromEnv({
      ...base,
      LEANVM_STATEMENT_BINDING: 'digest-only',
      LEANVM_ALLOW_DIGEST_ONLY: '1',
    });
    expect(ok?.leanVmStatementBinding).toBe('digest-only');
    expect(leanVmVerifierConfigFromEnv({})).toBeUndefined();
  });
});

describe('LeanVmVerifier (mock native verifier)', () => {
  it('accepts a tx whose statement agrees with its public inputs and whose proof verifies', async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    expect((await v.verifyProof(txWithStatement())).valid).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it('refuses a tx whose statement disagrees with its public inputs, before verifying the proof', async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    // Flip a byte of the first note hash (head is 26 cells, then the note hash count, then the hash).
    const tx = txWithStatement(stmt => (stmt[27 * 16] ^= 1));
    expect((await v.verifyProof(tx)).valid).toBe(false);
    expect(calls).toHaveLength(0);
  });

  it('refuses a tx with no leanVM proof or an unparseable statement', async () => {
    const { native } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    expect((await v.verifyProof(Tx.random())).valid).toBe(false);
    expect((await v.verifyProof(txWithStatement(stmt => (stmt[0] ^= 1)))).valid).toBe(false);
  });

  it('accepts a v2 statement whose effect chains the node rebuilds from the tx', async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    expect((await v.verifyProof(txWithV2Statement())).valid).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it('refuses a v2 statement when the tx carries other effects, before verifying the proof', async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    const swapped = txWithV2Statement(tx => {
      const n = tx.data.forRollup!.end.nullifiers;
      [n[0], n[1]] = [n[1], n[0]];
    });
    const dropped = txWithV2Statement(tx => (tx.data.forRollup!.end.nullifiers[1] = Fr.ZERO));
    expect((await v.verifyProof(swapped)).valid).toBe(false);
    expect((await v.verifyProof(dropped)).valid).toBe(false);
    expect(calls).toHaveLength(0);
  });

  it('binds a v3 statement item by item, before verifying the proof', async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    expect((await v.verifyProof(txWithV3Statement())).valid).toBe(true);
    const swapped = txWithV3Statement(tx => {
      const n = tx.data.forRollup!.end.nullifiers;
      [n[0], n[1]] = [n[1], n[0]];
    });
    expect((await v.verifyProof(swapped)).valid).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it('refuses the fr1 key set with an addon that cannot switch keys', () => {
    const { native } = mockNative(true);
    expect(() =>
      LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile(), 'strict', 'fr1'),
    ).toThrow('fr1');
  });

  it('refuses what the native verifier refuses', async () => {
    const { native } = mockNative(false);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [1] }], programsFile());
    expect((await v.verifyProof(txWithStatement())).valid).toBe(false);
  });

  it('reads the size class a proof announces from its rate scalar', () => {
    expect(leanVmProofSizeClass(proofAnnouncingClass(12))).toBe(12);
    expect(leanVmProofSizeClass(proofAnnouncingClass(0))).toBe(0);
    // Not a version 5 proof (another version, no header, too short): left to the native verifier.
    expect(leanVmProofSizeClass(proofAnnouncingClass(12, 3))).toBeUndefined();
    expect(leanVmProofSizeClass(Buffer.alloc(1000, 1))).toBeUndefined();
    expect(leanVmProofSizeClass(proofAnnouncingClass(12).subarray(0, 100))).toBeUndefined();
  });

  it("refuses a tx whose sizeClass field is not the proof's size class, before verifying the proof", async () => {
    const { native, calls } = mockNative(true);
    const v = LeanVmVerifier.fromNative(native, [{ source: 'p.py', classes: [12, 13] }], programsFile());
    const tx = txWithStatement();
    expect((await v.verifyProof(withProof(tx, 12, proofAnnouncingClass(12)))).valid).toBe(true);
    expect(calls).toHaveLength(1);
    // A class-12 proof labelled 13 (the W3d strict finding), labelled 0, and a class-13 proof labelled 12.
    expect((await v.verifyProof(withProof(tx, 13, proofAnnouncingClass(12)))).valid).toBe(false);
    expect((await v.verifyProof(withProof(tx, 0, proofAnnouncingClass(12)))).valid).toBe(false);
    expect((await v.verifyProof(withProof(tx, 12, proofAnnouncingClass(13)))).valid).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it('refuses a program whose id is not the expected one', () => {
    const { native } = mockNative(true);
    expect(() =>
      LeanVmVerifier.fromNative(
        native,
        [{ source: 'p.py', classes: [1], expectedId: '00'.repeat(32) }],
        programsFile(),
      ),
    ).toThrow('expected');
  });
});

// The real native verifier on a real gen.py tx (leanVM-bake aztec_rollup/pq_flow.py txA). Runs when
// LEANVM_VERIFIER_ADDON points at a build of leanVM-bake `node_verifier_napi` and LEANVM_ALLOW_ANY_PROOF=1 (the
// fixture proofs carry no size class). Digest-only binding: txA's values are full 256-bit BLAKE3 (pre pq1-fr), so they
// cannot match a kernel's Fr values.
const addon = process.env.LEANVM_VERIFIER_ADDON;
(addon ? describe : describe.skip)('LeanVmVerifier (native, real txA proof)', () => {
  const stmt = readFileSync(join(FIXTURES, 'txA.stmt'));
  const zk = readFileSync(join(FIXTURES, 'txA.zk.proof'));
  let verifier: LeanVmVerifier;
  let programId: Buffer;

  beforeAll(() => {
    const native = loadLeanVmNativeVerifier(addon!);
    programId = native.loadProgram(readFileSync(join(FIXTURES, 'txA.py'), 'utf8'), 0, []);
    verifier = LeanVmVerifier.fromNative(native, [{ source: 'txA.py', classes: [] }], FIXTURES, 'digest-only');
  });

  const tx = (proof: Buffer, statement = stmt, id = programId) => {
    const base = Tx.random();
    const p = new LeanVmTxProof(LEANVM_TX_PROOF_VERSION, 0, id, statement, proof);
    return new Tx(base.txHash, base.data, base.chonkProof, base.contractClassLogFields, base.publicFunctionCalldata, p);
  };

  it('accepts the valid proof', async () => {
    const r = await verifier.verifyProof(tx(zk));
    expect(r.valid).toBe(true);
    expect(r.durationMs).toBeGreaterThan(0);
  });

  it('refuses a flipped proof byte, a flipped statement byte and an unknown program', async () => {
    const badProof = Buffer.from(zk);
    badProof[zk.length >> 1] ^= 0x10;
    const badStmt = Buffer.from(stmt);
    badStmt[16 * 30] ^= 1;
    const badId = Buffer.from(programId);
    badId[0] ^= 1;
    expect((await verifier.verifyProof(tx(badProof))).valid).toBe(false);
    expect((await verifier.verifyProof(tx(zk, badStmt))).valid).toBe(false);
    expect((await verifier.verifyProof(tx(zk, stmt, badId))).valid).toBe(false);
  });

  it('verifies concurrently off the event loop', async () => {
    const results = await Promise.all(times(8, () => verifier.verifyProof(tx(zk))));
    expect(results.every(r => r.valid)).toBe(true);
  });
});
