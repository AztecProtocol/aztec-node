import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { AztecAddress } from '../aztec-address/index.js';
import { Gas } from '../gas/gas.js';
import { GasFees } from '../gas/gas_fees.js';
import { GasSettings } from '../gas/gas_settings.js';
import { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { PrivateLog } from '../logs/private_log.js';
import { TxContext } from '../tx/tx_context.js';
import {
  LEANVM_STATEMENT_CELL,
  LEANVM_STATEMENT_HEAD_CELLS,
  type LeanVmStatementV1a,
  encodeLeanVmStatementV1a,
  leanVmStatementFromKernel,
  parseLeanVmStatementV1a,
  statementMatchesKernel,
} from './leanvm_statement.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm');

function statement(): LeanVmStatementV1a {
  return {
    anchorHeaderHash: 7n,
    chainId: 31337n,
    version: 1n,
    gasLimits: { da: 1_000_000n, l2: 2_000_000n },
    teardownGasLimits: { da: 0n, l2: 0n },
    maxFeesPerGas: { da: 10n, l2: 20n },
    maxPriorityFeesPerGas: { da: 1n, l2: 2n },
    kernelId: 99n,
    protocolContractsHash: 1234n,
    gasUsed: { da: 500n, l2: 600n },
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

/** Kernel public inputs (private-only tx) carrying the same values as `statement()`. */
function kernelFor(s: LeanVmStatementV1a): PrivateKernelTailCircuitPublicInputs {
  const data = PrivateKernelTailCircuitPublicInputs.empty();
  data.constants.txContext = new TxContext(
    s.chainId,
    s.version,
    new GasSettings(
      new Gas(Number(s.gasLimits.da), Number(s.gasLimits.l2)),
      new Gas(Number(s.teardownGasLimits.da), Number(s.teardownGasLimits.l2)),
      new GasFees(s.maxFeesPerGas.da, s.maxFeesPerGas.l2),
      new GasFees(s.maxPriorityFeesPerGas.da, s.maxPriorityFeesPerGas.l2),
    ),
  );
  data.constants.protocolContractsHash = new Fr(s.protocolContractsHash);
  data.gasUsed = new Gas(Number(s.gasUsed.da), Number(s.gasUsed.l2));
  data.feePayer = AztecAddress.fromBigIntUnsafe(s.feePayer);
  data.expirationTimestamp = s.expirationTimestamp;
  const end = data.forRollup!.end;
  s.noteHashes.forEach((v, i) => (end.noteHashes[i] = new Fr(v)));
  s.nullifiers.forEach((v, i) => (end.nullifiers[i] = new Fr(v)));
  s.privateLogs.forEach((log, i) => {
    const base = end.privateLogs[i].fields;
    const fields = base.map((f, j) => (j < log.length ? new Fr(log[j]) : f)) as typeof base;
    end.privateLogs[i] = new PrivateLog(fields, log.length);
  });
  return data;
}

describe('LeanVmStatementV1a', () => {
  it('round-trips through its encoding', () => {
    const s = statement();
    const buf = encodeLeanVmStatementV1a(s);
    expect(buf.length % LEANVM_STATEMENT_CELL).toBe(0);
    expect(parseLeanVmStatementV1a(buf)).toEqual(s);
  });

  it('parses the real gen.py txA statement', () => {
    const buf = readFileSync(join(FIXTURES, 'txA.stmt'));
    const want = JSON.parse(readFileSync(join(FIXTURES, 'txA.statement.json'), 'utf8'));
    const s = parseLeanVmStatementV1a(buf);
    expect(s.anchorHeaderHash).toBe(BigInt(want.anchor_header_hash));
    expect(s.noteHashes).toEqual(want.note_hashes.map(BigInt));
    expect(s.nullifiers).toEqual(want.nullifiers.map(BigInt));
    expect(s.privateLogs).toEqual(want.log_fields.map((l: string[]) => l.map(BigInt)));
    expect(encodeLeanVmStatementV1a(s)).toEqual(buf);
    expect(buf.length / LEANVM_STATEMENT_CELL).toBeGreaterThan(LEANVM_STATEMENT_HEAD_CELLS);
  });

  it('refuses malformed encodings', () => {
    const buf = encodeLeanVmStatementV1a(statement());
    expect(() => parseLeanVmStatementV1a(buf.subarray(0, buf.length - 1))).toThrow('whole cells');
    expect(() => parseLeanVmStatementV1a(buf.subarray(0, buf.length - 16))).toThrow();
    expect(() => parseLeanVmStatementV1a(Buffer.concat([buf, Buffer.alloc(16)]))).toThrow('trailing');
    const magic = Buffer.from(buf);
    magic[0] ^= 1;
    expect(() => parseLeanVmStatementV1a(magic)).toThrow('magic');
    const version = Buffer.from(buf);
    version[4] = 2;
    expect(() => parseLeanVmStatementV1a(version)).toThrow('version');
    const huge = Buffer.from(buf);
    huge.writeBigUInt64LE(1n << 40n, LEANVM_STATEMENT_HEAD_CELLS * LEANVM_STATEMENT_CELL);
    expect(() => parseLeanVmStatementV1a(huge)).toThrow('too large');
  });

  it('matches the kernel public inputs that carry the same values', () => {
    const s = statement();
    expect(statementMatchesKernel(s, kernelFor(s))).toEqual([]);
  });

  it.each([
    ['chainId', (s: LeanVmStatementV1a) => (s.chainId += 1n)],
    ['version', (s: LeanVmStatementV1a) => (s.version += 1n)],
    ['gasLimits.l2', (s: LeanVmStatementV1a) => (s.gasLimits.l2 += 1n)],
    ['maxFeesPerGas.da', (s: LeanVmStatementV1a) => (s.maxFeesPerGas.da += 1n)],
    ['maxPriorityFeesPerGas.l2', (s: LeanVmStatementV1a) => (s.maxPriorityFeesPerGas.l2 += 1n)],
    ['protocolContractsHash', (s: LeanVmStatementV1a) => (s.protocolContractsHash += 1n)],
    ['gasUsed.da', (s: LeanVmStatementV1a) => (s.gasUsed.da += 1n)],
    ['feePayer', (s: LeanVmStatementV1a) => (s.feePayer += 1n)],
    ['expirationTimestamp', (s: LeanVmStatementV1a) => (s.expirationTimestamp += 1n)],
    ['noteHashes', (s: LeanVmStatementV1a) => (s.noteHashes[1] += 1n)],
    ['noteHashes', (s: LeanVmStatementV1a) => s.noteHashes.pop()],
    ['nullifiers', (s: LeanVmStatementV1a) => s.nullifiers.reverse()],
    ['privateLogs', (s: LeanVmStatementV1a) => (s.privateLogs[0][2] += 1n)],
    ['privateLogs', (s: LeanVmStatementV1a) => s.privateLogs[0].pop()],
  ])('reports a statement that differs on %s', (field, mutate) => {
    const kernel = kernelFor(statement());
    const s = statement();
    mutate(s);
    expect(statementMatchesKernel(s, kernel)).toContain(field);
  });

  it('never matches a value at or above the field modulus (needs pq1-fr hashes)', () => {
    const s = statement();
    const kernel = kernelFor(s);
    s.noteHashes[0] += Fr.MODULUS;
    expect(statementMatchesKernel(s, kernel)).toContain('noteHashes');
  });
});

describe('leanVmStatementFromKernel', () => {
  it('builds the statement the kernel matches', () => {
    const s = statement();
    const kernel = kernelFor(s);
    const built = leanVmStatementFromKernel(kernel, {
      anchorHeaderHash: s.anchorHeaderHash,
      kernelId: s.kernelId,
      classRegistryPublicDataRoot: s.classRegistryPublicDataRoot,
    });
    expect(built).toEqual(s);
    expect(statementMatchesKernel(parseLeanVmStatementV1a(encodeLeanVmStatementV1a(built)), kernel)).toEqual([]);
  });
});
