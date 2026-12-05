import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { BlockHeader } from '../tx/block_header.js';
import {
  type LeanVmStatementV1a,
  encodeLeanVmStatementV1a,
  leanVmStatementFromKernel,
  parseLeanVmStatementV1a,
  statementMatchesKernel,
} from './leanvm_statement.js';
import {
  LEANVM_STATEMENT_K_EFF,
  LEANVM_STATEMENT_K_TX,
  leanVmPublicInput,
  leanVmStatementDigest,
} from './leanvm_statement_digest.js';
import { LeanVmKernelMapError, leanVmStatementToKernel } from './leanvm_statement_to_kernel.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm');

function statement(): LeanVmStatementV1a {
  return {
    anchorHeaderHash: 7n,
    chainId: 31337n,
    version: 1n,
    gasLimits: { da: 0n, l2: 2_000_000n },
    teardownGasLimits: { da: 0n, l2: 0n },
    maxFeesPerGas: { da: 0n, l2: 20n },
    maxPriorityFeesPerGas: { da: 0n, l2: 0n },
    kernelId: 99n,
    protocolContractsHash: 1234n,
    gasUsed: { da: 0n, l2: 600n },
    feePayer: 0xabcdefn,
    expirationTimestamp: 1_800_000_000n,
    classRegistryPublicDataRoot: 5n,
    noteHashes: [11n, 12n],
    nullifiers: [21n, 22n, 23n],
    l2ToL1MsgCount: 0,
    privateLogs: [[31n, 32n, 33n]],
    contractClassLogCount: 0,
  };
}

describe('leanVmStatementDigest', () => {
  it('derives the gen.py keys', () => {
    expect(LEANVM_STATEMENT_K_TX.toString('hex')).toBe(
      'c666554bec2bcf578b7156c36775713bffe561fc760a92181ea6ce098141576f',
    );
    expect(LEANVM_STATEMENT_K_EFF.toString('hex')).toBe(
      'feda2d3e165aa292ebea5ece34629cd55d5aeaf74f42128e84d12b4255f281f9',
    );
  });

  it('reproduces E and D of the txA fixture (the public input its proof was made against)', () => {
    const stmt = readFileSync(join(FIXTURES, 'txA.stmt'));
    const ref = JSON.parse(readFileSync(join(FIXTURES, 'txA.statement.json'), 'utf8'));
    const first = leanVmStatementDigest(stmt);
    expect(first.E).toBe(BigInt(ref.E));
    expect(first.D).toBe(BigInt(ref.D));
    expect(leanVmStatementDigest(stmt).D).toBe(first.D);
    expect(leanVmPublicInput(first.D)).toEqual([first.D & ((1n << 128n) - 1n), first.D >> 128n]);
  });

  it('reproduces gen.py stmt_digest on a synthetic encoding', () => {
    const cell = (v: bigint) => {
      const b = Buffer.alloc(16);
      b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
      b.writeBigUInt64LE(v >> 64n, 8);
      return b;
    };
    const head = [0x151505a41n, ...times(25, i => BigInt(i + 1))];
    const effects = [2n, 11n, 12n, 13n, 14n, 1n, 21n, 22n, 0n, 1n, 2n, 31n, 32n, 33n, 34n, 0n];
    const { E, D } = leanVmStatementDigest(Buffer.concat([...head, ...effects].map(cell)));
    expect(E).toBe(0x20bd0fc106b604aed19f0aa76102ad9215957eb1c267c57cdd0312f7e33ed51dn);
    expect(D).toBe(0x940e0706bb2f992a81f2872c02e16bae4bc57babe379f8decd1d715875870bc1n);
  });
});

describe('leanVmStatementToKernel', () => {
  const ctx = { anchorBlockHeader: BlockHeader.empty(), vkTreeRoot: Fr.ZERO };

  it('builds kernel public inputs the node binding check accepts, and back to the same statement', () => {
    const s = statement();
    const { publicInputs, stubbed } = leanVmStatementToKernel(s, ctx);
    expect(statementMatchesKernel(s, publicInputs)).toEqual([]);
    expect(stubbed).toContain('vkTreeRoot');
    const back = leanVmStatementFromKernel(publicInputs, {
      anchorHeaderHash: s.anchorHeaderHash,
      kernelId: s.kernelId,
      classRegistryPublicDataRoot: s.classRegistryPublicDataRoot,
    });
    expect(encodeLeanVmStatementV1a(back)).toEqual(encodeLeanVmStatementV1a(s));
  });

  it('refuses a value at or above the BN254 modulus', () => {
    expect(() => leanVmStatementToKernel({ ...statement(), noteHashes: [Fr.MODULUS] }, ctx)).toThrow(
      LeanVmKernelMapError,
    );
  });

  it('refuses the txA fixture until client hashes are on pq1-fr', () => {
    const s = parseLeanVmStatementV1a(readFileSync(join(FIXTURES, 'txA.stmt')));
    expect(() => leanVmStatementToKernel(s, ctx)).toThrow(LeanVmKernelMapError);
  });

  it('reduces values >= r when asked, lists them, and strict binding then fails exactly on those fields', () => {
    const s = { ...statement(), noteHashes: [11n, Fr.MODULUS + 5n], privateLogs: [[31n, Fr.MODULUS]] };
    const { publicInputs, reduced } = leanVmStatementToKernel(s, { ...ctx, outOfRange: 'reduce' });
    expect(reduced).toEqual([
      { field: 'noteHashes[1]', statement: Fr.MODULUS + 5n, kernel: 5n },
      { field: 'privateLogs[0].fields[1]', statement: Fr.MODULUS, kernel: 0n },
    ]);
    expect(statementMatchesKernel(s, publicInputs)).toEqual(['noteHashes', 'privateLogs']);
  });

  it('reduces every out-of-range value of the txA fixture and nothing else disagrees', () => {
    const s = parseLeanVmStatementV1a(readFileSync(join(FIXTURES, 'txA.stmt')));
    const { publicInputs, reduced } = leanVmStatementToKernel(s, { ...ctx, outOfRange: 'reduce' });
    expect(reduced.length).toBeGreaterThan(0);
    const names = new Set(reduced.map(r => r.field.replace(/\[.*$/, '')));
    expect(new Set(statementMatchesKernel(s, publicInputs))).toEqual(names);
  });
});
