import { Buffer } from 'buffer';

import type { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';

/**
 * TxStatement v1a, as the leanVM tx program commits to it (leanVM-bake `aztec_tx/gen.py`, "tx statement" section).
 *
 * Every item is whole 16-byte little-endian cells: a scalar of at most 128 bits is one cell, a field / hash / address
 * is two (low 128 bits, then high). The head has a fixed 26 cells (shape 0); the effects follow.
 *
 * The node does not hash this here: the native verifier recomputes the digest D from the same bytes and verifies the
 * proof against it. This class only reads the fields so {@link statementMatchesKernel} can compare them with the tx's
 * kernel public inputs.
 */
export const LEANVM_STATEMENT_CELL = 16;
export const LEANVM_STATEMENT_HEAD_CELLS = 26;
const MAGIC = Buffer.from('AZPQ');
const STATEMENT_VERSION = 1;
/** Refuse statements claiming more items than a tx can hold, before allocating for them. */
const MAX_ITEMS = 4096;

export interface LeanVmStatementV1a {
  anchorHeaderHash: bigint;
  chainId: bigint;
  version: bigint;
  gasLimits: { da: bigint; l2: bigint };
  teardownGasLimits: { da: bigint; l2: bigint };
  maxFeesPerGas: { da: bigint; l2: bigint };
  maxPriorityFeesPerGas: { da: bigint; l2: bigint };
  kernelId: bigint;
  protocolContractsHash: bigint;
  gasUsed: { da: bigint; l2: bigint };
  feePayer: bigint;
  expirationTimestamp: bigint;
  /** v1a deviation: the legacy class-registry public data root (not yet pq1). */
  classRegistryPublicDataRoot: bigint;
  noteHashes: bigint[];
  /** The first is the protocol nullifier (the tx hash in v1a). */
  nullifiers: bigint[];
  l2ToL1MsgCount: number;
  /** Each private log's fields, in the statement's order. */
  privateLogs: bigint[][];
  contractClassLogCount: number;
}

class CellReader {
  private at = 0;
  constructor(private readonly buf: Buffer) {}

  cell(): bigint {
    if (this.at + LEANVM_STATEMENT_CELL > this.buf.length) {
      throw new Error('statement ends mid-item');
    }
    const lo = this.buf.readBigUInt64LE(this.at);
    const hi = this.buf.readBigUInt64LE(this.at + 8);
    this.at += LEANVM_STATEMENT_CELL;
    return lo | (hi << 64n);
  }

  field(): bigint {
    const lo = this.cell();
    return lo | (this.cell() << 128n);
  }

  pair(): { da: bigint; l2: bigint } {
    const da = this.cell();
    return { da, l2: this.cell() };
  }

  count(): number {
    const n = this.cell();
    if (n > BigInt(MAX_ITEMS)) {
      throw new Error(`statement count ${n} too large`);
    }
    return Number(n);
  }

  done(): boolean {
    return this.at === this.buf.length;
  }
}

/** Parse a v1a statement. Throws on anything but an exact, well-formed shape-0 encoding. */
export function parseLeanVmStatementV1a(statement: Buffer): LeanVmStatementV1a {
  if (statement.length % LEANVM_STATEMENT_CELL !== 0) {
    throw new Error('statement is not whole cells');
  }
  if (!statement.subarray(0, 4).equals(MAGIC)) {
    throw new Error('statement magic is not AZPQ');
  }
  if (statement.readUInt16LE(4) !== STATEMENT_VERSION || statement.subarray(6, 16).some(b => b !== 0)) {
    throw new Error('unsupported statement version or shape');
  }
  const r = new CellReader(statement);
  r.cell(); // magic
  const s: LeanVmStatementV1a = {
    anchorHeaderHash: r.field(),
    chainId: r.field(),
    version: r.field(),
    gasLimits: r.pair(),
    teardownGasLimits: r.pair(),
    maxFeesPerGas: r.pair(),
    maxPriorityFeesPerGas: r.pair(),
    kernelId: r.field(),
    protocolContractsHash: r.field(),
    gasUsed: r.pair(),
    feePayer: r.field(),
    expirationTimestamp: r.cell(),
    classRegistryPublicDataRoot: r.field(),
    noteHashes: [],
    nullifiers: [],
    l2ToL1MsgCount: 0,
    privateLogs: [],
    contractClassLogCount: 0,
  };
  const nNoteHashes = r.count();
  for (let i = 0; i < nNoteHashes; i++) {
    s.noteHashes.push(r.field());
  }
  const nNullifiers = r.count();
  for (let i = 0; i < nNullifiers; i++) {
    s.nullifiers.push(r.field());
  }
  s.l2ToL1MsgCount = r.count();
  if (s.l2ToL1MsgCount !== 0) {
    // v1a has no encoding for them yet (S1 / V3).
    throw new Error('statement carries L2 to L1 messages, which v1a does not encode yet');
  }
  const nLogs = r.count();
  for (let i = 0; i < nLogs; i++) {
    const len = r.count();
    const fields: bigint[] = [];
    for (let j = 0; j < len; j++) {
      fields.push(r.field());
    }
    s.privateLogs.push(fields);
  }
  s.contractClassLogCount = r.count();
  if (s.contractClassLogCount !== 0) {
    throw new Error('statement carries contract class logs, which v1a does not encode yet');
  }
  if (!r.done()) {
    throw new Error('statement has trailing cells');
  }
  return s;
}

/**
 * Where a v1a statement and a tx's kernel public inputs disagree; empty when they agree on every field both carry.
 *
 * Values are compared as integers. A statement value at or above the BN254 modulus can never equal a kernel `Fr`, so
 * statements hashed with full 256-bit pq1 never match: the client hashes must move to pq1-fr (PLAN S2, V5) first.
 *
 * Not compared yet (filled from PLAN S1, the v1a to kernel-layout map):
 * - anchor: the statement carries the PQ anchor header hash; the kernel carries the whole BlockHeader (S1 + H2).
 * - kernel id vs `vkTreeRoot`, and the class-registry public data root: stand-ins in v1a.
 * - public call requests: v1a has none, so a tx with public calls (`forPublic`) is refused.
 */
export function statementMatchesKernel(s: LeanVmStatementV1a, data: PrivateKernelTailCircuitPublicInputs): string[] {
  const out: string[] = [];
  const eq = (name: string, a: bigint, b: bigint) => {
    if (a !== b) {
      out.push(name);
    }
  };
  const eqList = (name: string, a: bigint[], b: bigint[]) => {
    if (a.length !== b.length || a.some((x, i) => x !== b[i])) {
      out.push(name);
    }
  };
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  eq('chainId', s.chainId, ctx.chainId.toBigInt());
  eq('version', s.version, ctx.version.toBigInt());
  eq('gasLimits.da', s.gasLimits.da, BigInt(gs.gasLimits.daGas));
  eq('gasLimits.l2', s.gasLimits.l2, BigInt(gs.gasLimits.l2Gas));
  eq('teardownGasLimits.da', s.teardownGasLimits.da, BigInt(gs.teardownGasLimits.daGas));
  eq('teardownGasLimits.l2', s.teardownGasLimits.l2, BigInt(gs.teardownGasLimits.l2Gas));
  eq('maxFeesPerGas.da', s.maxFeesPerGas.da, gs.maxFeesPerGas.feePerDaGas);
  eq('maxFeesPerGas.l2', s.maxFeesPerGas.l2, gs.maxFeesPerGas.feePerL2Gas);
  eq('maxPriorityFeesPerGas.da', s.maxPriorityFeesPerGas.da, gs.maxPriorityFeesPerGas.feePerDaGas);
  eq('maxPriorityFeesPerGas.l2', s.maxPriorityFeesPerGas.l2, gs.maxPriorityFeesPerGas.feePerL2Gas);
  eq('protocolContractsHash', s.protocolContractsHash, data.constants.protocolContractsHash.toBigInt());
  eq('gasUsed.da', s.gasUsed.da, BigInt(data.gasUsed.daGas));
  eq('gasUsed.l2', s.gasUsed.l2, BigInt(data.gasUsed.l2Gas));
  eq('feePayer', s.feePayer, data.feePayer.toBigInt());
  eq('expirationTimestamp', s.expirationTimestamp, data.expirationTimestamp);
  if (data.forPublic) {
    out.push('publicCalls (v1a has no public call requests)');
  }
  eqList(
    'noteHashes',
    s.noteHashes,
    data.getNonEmptyNoteHashes().map(x => x.toBigInt()),
  );
  eqList(
    'nullifiers',
    s.nullifiers,
    data.getNonEmptyNullifiers().map(x => x.toBigInt()),
  );
  if (data.getNonEmptyL2ToL1Msgs().length !== s.l2ToL1MsgCount) {
    out.push('l2ToL1Msgs');
  }
  if (data.getNonEmptyContractClassLogsHashes().length !== s.contractClassLogCount) {
    out.push('contractClassLogs');
  }
  const logs = data.getNonEmptyPrivateLogs();
  if (
    logs.length !== s.privateLogs.length ||
    logs.some((log, i) => {
      const fields = log.fields.slice(0, log.emittedLength).map(f => f.toBigInt());
      const want = s.privateLogs[i];
      return fields.length !== want.length || fields.some((f, j) => f !== want[j]);
    })
  ) {
    out.push('privateLogs');
  }
  return out;
}

/** Encode a v1a statement (the inverse of {@link parseLeanVmStatementV1a}); for the PXE and for tests. */
export function encodeLeanVmStatementV1a(s: LeanVmStatementV1a): Buffer {
  const cells: bigint[] = [];
  const cell = (v: bigint) => {
    if (v < 0n || v >= 1n << 128n) {
      throw new Error(`statement cell out of range: ${v}`);
    }
    cells.push(v);
  };
  const field = (v: bigint) => {
    if (v < 0n || v >= 1n << 256n) {
      throw new Error(`statement field out of range: ${v}`);
    }
    cell(v & ((1n << 128n) - 1n));
    cell(v >> 128n);
  };
  const pair = (p: { da: bigint; l2: bigint }) => {
    cell(p.da);
    cell(p.l2);
  };
  // magic AZPQ, version 1 (u16 LE), shape 0
  cell(BigInt(MAGIC.readUInt32LE(0)) | (BigInt(STATEMENT_VERSION) << 32n));
  field(s.anchorHeaderHash);
  field(s.chainId);
  field(s.version);
  pair(s.gasLimits);
  pair(s.teardownGasLimits);
  pair(s.maxFeesPerGas);
  pair(s.maxPriorityFeesPerGas);
  field(s.kernelId);
  field(s.protocolContractsHash);
  pair(s.gasUsed);
  field(s.feePayer);
  cell(s.expirationTimestamp);
  field(s.classRegistryPublicDataRoot);
  cell(BigInt(s.noteHashes.length));
  s.noteHashes.forEach(field);
  cell(BigInt(s.nullifiers.length));
  s.nullifiers.forEach(field);
  cell(BigInt(s.l2ToL1MsgCount));
  cell(BigInt(s.privateLogs.length));
  for (const log of s.privateLogs) {
    cell(BigInt(log.length));
    log.forEach(field);
  }
  cell(BigInt(s.contractClassLogCount));
  const out = Buffer.alloc(cells.length * LEANVM_STATEMENT_CELL);
  cells.forEach((c, i) => {
    out.writeBigUInt64LE(c & ((1n << 64n) - 1n), i * LEANVM_STATEMENT_CELL);
    out.writeBigUInt64LE(c >> 64n, i * LEANVM_STATEMENT_CELL + 8);
  });
  return out;
}

/**
 * The v1a statement a private-only tx with these kernel public inputs commits to, for the fields
 * {@link statementMatchesKernel} compares. The fields v1a has that the kernel does not are passed in (PLAN S1 decides
 * where they come from). For the PXE (P3) and for tests.
 */
export function leanVmStatementFromKernel(
  data: PrivateKernelTailCircuitPublicInputs,
  extra: { anchorHeaderHash: bigint; kernelId: bigint; classRegistryPublicDataRoot: bigint },
): LeanVmStatementV1a {
  if (data.forPublic) {
    throw new Error('v1a has no public call requests');
  }
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  return {
    anchorHeaderHash: extra.anchorHeaderHash,
    chainId: ctx.chainId.toBigInt(),
    version: ctx.version.toBigInt(),
    gasLimits: { da: BigInt(gs.gasLimits.daGas), l2: BigInt(gs.gasLimits.l2Gas) },
    teardownGasLimits: { da: BigInt(gs.teardownGasLimits.daGas), l2: BigInt(gs.teardownGasLimits.l2Gas) },
    maxFeesPerGas: { da: gs.maxFeesPerGas.feePerDaGas, l2: gs.maxFeesPerGas.feePerL2Gas },
    maxPriorityFeesPerGas: { da: gs.maxPriorityFeesPerGas.feePerDaGas, l2: gs.maxPriorityFeesPerGas.feePerL2Gas },
    kernelId: extra.kernelId,
    protocolContractsHash: data.constants.protocolContractsHash.toBigInt(),
    gasUsed: { da: BigInt(data.gasUsed.daGas), l2: BigInt(data.gasUsed.l2Gas) },
    feePayer: data.feePayer.toBigInt(),
    expirationTimestamp: data.expirationTimestamp,
    classRegistryPublicDataRoot: extra.classRegistryPublicDataRoot,
    noteHashes: data.getNonEmptyNoteHashes().map(x => x.toBigInt()),
    nullifiers: data.getNonEmptyNullifiers().map(x => x.toBigInt()),
    l2ToL1MsgCount: data.getNonEmptyL2ToL1Msgs().length,
    privateLogs: data.getNonEmptyPrivateLogs().map(l => l.fields.slice(0, l.emittedLength).map(f => f.toBigInt())),
    contractClassLogCount: data.getNonEmptyContractClassLogsHashes().length,
  };
}
