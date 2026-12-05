import { NULL_MSG_SENDER_CONTRACT_ADDRESS } from '@aztec-labs/constants';
import { times } from '@aztec-labs/foundation/collection';
import { Buffer } from 'buffer';

import type { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import type { PrivateToRollupAccumulatedData } from '../kernel/private_to_rollup_accumulated_data.js';
import type { PublicCallRequest } from '../kernel/public_call_request.js';
import { LEANVM_V2_GROUP_NAMES } from './leanvm_statement_v2.js';

/**
 * TxStatement version 3: the rev 4 VM's statement with Turbo's content (leanVM-bake docs/vm-rev4/E-interface.md §3b;
 * reference e_ref.py `decode_v3` / `check_v3`, vectors e_vectors_v3.json, branch r4-stmt-v3).
 *
 * Wire: head (70 cells: magic, the 25-Field block header, chain id, version, gas settings, protocol contracts hash, gas
 * used, fee payer, expiration) ‖ for each of the 12 groups: cell(count) ‖ its items in full. Unlike v2 the items are
 * in the statement, so the node compares them with the tx directly. The digest D (over the head and the v2 group
 * chains) is computed by the native verifier, which checks the proof against it.
 */
export const LEANVM_STATEMENT_V3_VERSION = 3;
export const LEANVM_STATEMENT_V3_HEAD_CELLS = 70;
export const LEANVM_STATEMENT_V3_HEADER_FIELDS = 25;
const BN254_R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const MAX_ITEMS = [64, 64, 64, 64, 64, 64, 8, 8, 32, 32, 1, 1];
const LOG_MAX_FIELDS = 16;

/** A PUB_* or TEARDOWN item. */
export interface LeanVmV3Call {
  msgSender: bigint;
  contract: bigint;
  isStatic: boolean;
  calldataHash: bigint;
}

/** The items of the 12 groups, by kind. Index i of each half array is the _NR (0) or _RV (1) group. */
export interface LeanVmV3Effects {
  noteHashes: [bigint[], bigint[]];
  nullifiers: [bigint[], bigint[]];
  logs: [bigint[][], bigint[][]];
  l2ToL1: [
    { recipient: bigint; content: bigint; sender: bigint }[],
    { recipient: bigint; content: bigint; sender: bigint }[],
  ];
  calls: [LeanVmV3Call[], LeanVmV3Call[]];
  teardown: LeanVmV3Call[];
  classLogs: { value: bigint; length: number; address: bigint }[];
}

export interface LeanVmStatementV3 {
  shape: 0 | 1;
  header: bigint[];
  chainId: bigint;
  version: bigint;
  gasLimits: { da: bigint; l2: bigint };
  teardownGasLimits: { da: bigint; l2: bigint };
  maxFeesPerGas: { da: bigint; l2: bigint };
  maxPriorityFeesPerGas: { da: bigint; l2: bigint };
  protocolContractsHash: bigint;
  gasUsed: { da: bigint; l2: bigint };
  feePayer: bigint;
  expirationTimestamp: bigint;
  effects: LeanVmV3Effects;
}

class V3Reader {
  at = 0;
  constructor(private readonly b: Buffer) {}

  cell(): bigint {
    if (this.at + 16 > this.b.length) {
      throw new Error('truncated statement');
    }
    const v = this.b.readBigUInt64LE(this.at) | (this.b.readBigUInt64LE(this.at + 8) << 64n);
    this.at += 16;
    return v;
  }

  int(bits: number): bigint {
    const v = this.cell();
    if (bits < 128 && v >> BigInt(bits) !== 0n) {
      throw new Error('integer out of range');
    }
    return v;
  }

  field(): bigint {
    const v = this.cell() | (this.cell() << 128n);
    if (v >= BN254_R) {
      throw new Error('non-canonical Field');
    }
    return v;
  }

  /** A nonzero field: the gap rule (Turbo's readers stop at the first zero). */
  key(what: string): bigint {
    const v = this.field();
    if (v === 0n) {
      throw new Error(`zero ${what} (gap rule)`);
    }
    return v;
  }

  call(): LeanVmV3Call {
    const msgSender = this.field();
    const contract = this.key('call');
    const isStatic = this.cell();
    if (isStatic > 1n) {
      throw new Error('is_static');
    }
    return { msgSender, contract, isStatic: isStatic === 1n, calldataHash: this.field() };
  }
}

/** Whether a statement's first cell says v3. */
export function isLeanVmStatementV3(statement: Buffer): boolean {
  return (
    statement.length >= 6 &&
    statement.subarray(0, 4).toString('ascii') === 'AZPQ' &&
    statement.readUInt16LE(4) === LEANVM_STATEMENT_V3_VERSION
  );
}

/** Decode a v3 statement, applying the decode rules of `check_v3`. Throws on any violation. */
export function parseLeanVmStatementV3(statement: Buffer): LeanVmStatementV3 {
  if (!isLeanVmStatementV3(statement) || statement.length < 16) {
    throw new Error('not a v3 statement');
  }
  const shape = statement[6];
  if (shape > 1 || statement.subarray(7, 16).some(b => b !== 0)) {
    throw new Error('unsupported statement shape');
  }
  const r = new V3Reader(statement);
  r.cell();
  const header = times(LEANVM_STATEMENT_V3_HEADER_FIELDS, () => r.field());
  const chainId = r.field();
  const version = r.field();
  const gasLimits = { da: r.int(32), l2: r.int(32) };
  const teardownGasLimits = { da: r.int(32), l2: r.int(32) };
  const maxFeesPerGas = { da: r.cell(), l2: r.cell() };
  const maxPriorityFeesPerGas = { da: r.cell(), l2: r.cell() };
  const protocolContractsHash = r.field();
  const gasUsed = { da: r.int(32), l2: r.int(32) };
  const feePayer = r.field();
  const expirationTimestamp = r.int(64);
  if (expirationTimestamp === 0n) {
    throw new Error('expiration 0');
  }
  const count = (gamma: number) => {
    const n = r.cell();
    if (n > BigInt(MAX_ITEMS[gamma])) {
      throw new Error(`too many items in ${LEANVM_V2_GROUP_NAMES[gamma]}`);
    }
    return Number(n);
  };
  const half = <T>(gamma: number, read: () => T): T[] => times(count(gamma), () => read());
  const log = () => {
    const len = r.cell();
    if (len < 1n || len > BigInt(LOG_MAX_FIELDS)) {
      throw new Error('log length');
    }
    const fields = [r.key('log tag'), ...times(Number(len) - 1, () => r.field())];
    return fields;
  };
  const l2l1 = () => {
    const recipient = r.key('L2-to-L1 recipient');
    if (recipient >= 1n << 160n) {
      throw new Error('L2-to-L1 recipient is not an EthAddress');
    }
    return { recipient, content: r.field(), sender: r.field() };
  };
  const effects: LeanVmV3Effects = {
    noteHashes: [half(0, () => r.key('note hash')), half(1, () => r.key('note hash'))],
    nullifiers: [half(2, () => r.key('nullifier')), half(3, () => r.key('nullifier'))],
    logs: [half(4, log), half(5, log)],
    l2ToL1: [half(6, l2l1), half(7, l2l1)],
    calls: [half(8, () => r.call()), half(9, () => r.call())],
    teardown: half(10, () => r.call()),
    classLogs: half(11, () => ({ value: r.key('class log'), length: Number(r.int(32)), address: r.field() })),
  };
  if (r.at !== statement.length) {
    throw new Error('trailing bytes');
  }
  const isPublic = effects.calls[0].length + effects.calls[1].length + effects.teardown.length > 0;
  if (shape !== (isPublic ? 1 : 0)) {
    throw new Error('shape 1 iff the tx has a public call');
  }
  const rv = [effects.noteHashes[1], effects.nullifiers[1], effects.logs[1], effects.l2ToL1[1]];
  if (shape === 0 && rv.some(x => x.length > 0)) {
    throw new Error('a private-only tx has no revertible half');
  }
  if (effects.nullifiers[0].length === 0) {
    throw new Error('no protocol nullifier');
  }
  return {
    shape: shape as 0 | 1,
    header,
    chainId,
    version,
    gasLimits,
    teardownGasLimits,
    maxFeesPerGas,
    maxPriorityFeesPerGas,
    protocolContractsHash,
    gasUsed,
    feePayer,
    expirationTimestamp,
    effects,
  };
}

function cellBuf(v: bigint): Buffer {
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
}

const fieldBuf = (v: bigint) => Buffer.concat([cellBuf(v & ((1n << 128n) - 1n)), cellBuf(v >> 128n)]);
const callBuf = (c: LeanVmV3Call) =>
  Buffer.concat([fieldBuf(c.msgSender), fieldBuf(c.contract), cellBuf(c.isStatic ? 1n : 0n), fieldBuf(c.calldataHash)]);

/** Encode a v3 statement (the inverse of {@link parseLeanVmStatementV3}); for the PXE and for tests. */
export function encodeLeanVmStatementV3(s: LeanVmStatementV3): Buffer {
  if (s.header.length !== LEANVM_STATEMENT_V3_HEADER_FIELDS) {
    throw new Error(`v3 header has ${LEANVM_STATEMENT_V3_HEADER_FIELDS} fields`);
  }
  const magic = Buffer.from([0x41, 0x5a, 0x50, 0x51, LEANVM_STATEMENT_V3_VERSION, 0, s.shape, 0]).readBigUInt64LE(0);
  const e = s.effects;
  const group = <T>(items: T[], enc: (x: T) => Buffer) => [cellBuf(BigInt(items.length)), ...items.map(enc)];
  const logBuf = (f: bigint[]) => Buffer.concat([cellBuf(BigInt(f.length)), ...f.map(fieldBuf)]);
  const l2l1Buf = (m: { recipient: bigint; content: bigint; sender: bigint }) =>
    Buffer.concat([fieldBuf(m.recipient), fieldBuf(m.content), fieldBuf(m.sender)]);
  return Buffer.concat([
    cellBuf(magic),
    ...s.header.map(fieldBuf),
    fieldBuf(s.chainId),
    fieldBuf(s.version),
    cellBuf(s.gasLimits.da),
    cellBuf(s.gasLimits.l2),
    cellBuf(s.teardownGasLimits.da),
    cellBuf(s.teardownGasLimits.l2),
    cellBuf(s.maxFeesPerGas.da),
    cellBuf(s.maxFeesPerGas.l2),
    cellBuf(s.maxPriorityFeesPerGas.da),
    cellBuf(s.maxPriorityFeesPerGas.l2),
    fieldBuf(s.protocolContractsHash),
    cellBuf(s.gasUsed.da),
    cellBuf(s.gasUsed.l2),
    fieldBuf(s.feePayer),
    cellBuf(s.expirationTimestamp),
    ...group(e.noteHashes[0], fieldBuf),
    ...group(e.noteHashes[1], fieldBuf),
    ...group(e.nullifiers[0], fieldBuf),
    ...group(e.nullifiers[1], fieldBuf),
    ...group(e.logs[0], logBuf),
    ...group(e.logs[1], logBuf),
    ...group(e.l2ToL1[0], l2l1Buf),
    ...group(e.l2ToL1[1], l2l1Buf),
    ...group(e.calls[0], callBuf),
    ...group(e.calls[1], callBuf),
    ...group(e.teardown, callBuf),
    ...group(e.classLogs, c => Buffer.concat([fieldBuf(c.value), cellBuf(BigInt(c.length)), fieldBuf(c.address)])),
  ]);
}

const callOf = (r: PublicCallRequest): LeanVmV3Call => {
  const sender = r.msgSender.toBigInt();
  return {
    msgSender: sender === NULL_MSG_SENDER_CONTRACT_ADDRESS ? 0n : sender,
    contract: r.contractAddress.toBigInt(),
    isStatic: r.isStaticCall,
    calldataHash: r.calldataHash.toBigInt(),
  };
};

/**
 * The v3 effects of a tx with these kernel public inputs, in kernel (counter) order. A private-only tx has everything
 * in the _NR half. Contract class logs carry their hash, length and contract address.
 */
export function leanVmV3EffectsFromKernel(data: PrivateKernelTailCircuitPublicInputs): LeanVmV3Effects {
  type Acc = Pick<
    PrivateToRollupAccumulatedData,
    'noteHashes' | 'nullifiers' | 'privateLogs' | 'l2ToL1Msgs' | 'contractClassLogsHashes'
  > & { publicCallRequests?: PublicCallRequest[] };
  const of = (acc: Acc) => ({
    noteHashes: acc.noteHashes.filter(x => !x.isZero()).map(x => x.toBigInt()),
    nullifiers: acc.nullifiers.filter(x => !x.isZero()).map(x => x.toBigInt()),
    logs: acc.privateLogs.filter(l => !l.isEmpty()).map(l => l.getEmittedFields().map(f => f.toBigInt())),
    l2ToL1: acc.l2ToL1Msgs
      .filter(m => !m.isEmpty())
      .map(m => ({
        recipient: m.message.recipient.toField().toBigInt(),
        content: m.message.content.toBigInt(),
        sender: m.contractAddress.toBigInt(),
      })),
    calls: (acc.publicCallRequests ?? []).filter(r => !r.isEmpty()).map(callOf),
    classLogs: acc.contractClassLogsHashes
      .filter(h => !h.isEmpty())
      .map(h => ({
        value: h.logHash.value.toBigInt(),
        length: h.logHash.length,
        address: h.contractAddress.toBigInt(),
      })),
  });
  const empty = { noteHashes: [], nullifiers: [], logs: [], l2ToL1: [], calls: [], classLogs: [] };
  const [nr, rv] = data.forPublic
    ? [of(data.forPublic.nonRevertibleAccumulatedData), of(data.forPublic.revertibleAccumulatedData)]
    : [of(data.forRollup!.end), empty];
  const teardown = data.forPublic?.publicTeardownCallRequest;
  return {
    noteHashes: [nr.noteHashes, rv.noteHashes],
    nullifiers: [nr.nullifiers, rv.nullifiers],
    logs: [nr.logs, rv.logs],
    l2ToL1: [nr.l2ToL1, rv.l2ToL1],
    calls: [nr.calls, rv.calls],
    teardown: teardown && !teardown.isEmpty() ? [callOf(teardown)] : [],
    classLogs: [...nr.classLogs, ...rv.classLogs],
  };
}

/**
 * Where a v3 statement and a tx's kernel public inputs disagree; empty when they agree. Items are compared one by one,
 * per group. Header fields 0..22 must equal the tx's anchor block header (`BlockHeader.toFields()` order, PLAN S1), so
 * the mempool's archive check on the kernel's anchor (`BlockHeaderValidator`) also covers the header the proof read.
 * Fields 23-24 (Turbo's validated-class tree snapshot) have no counterpart in this node; the rollup route binds them
 * through its 25-field archive leaf.
 */
/** Header fields that are Aztec's anchor block header; the rest (23-24) are Turbo's validated-class snapshot. */
export const LEANVM_STATEMENT_V3_ANCHOR_FIELDS = 23;

export function statementV3MatchesKernel(s: LeanVmStatementV3, data: PrivateKernelTailCircuitPublicInputs): string[] {
  const out: string[] = [];
  const eq = (name: string, a: unknown, b: unknown) => {
    if (
      JSON.stringify(a, (_, v) => (typeof v === 'bigint' ? v.toString() : v)) !==
      JSON.stringify(b, (_, v) => (typeof v === 'bigint' ? v.toString() : v))
    ) {
      out.push(name);
    }
  };
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  eq('chainId', s.chainId, ctx.chainId.toBigInt());
  eq('version', s.version, ctx.version.toBigInt());
  eq('gasLimits', s.gasLimits, { da: BigInt(gs.gasLimits.daGas), l2: BigInt(gs.gasLimits.l2Gas) });
  eq('teardownGasLimits', s.teardownGasLimits, {
    da: BigInt(gs.teardownGasLimits.daGas),
    l2: BigInt(gs.teardownGasLimits.l2Gas),
  });
  eq('maxFeesPerGas', s.maxFeesPerGas, { da: gs.maxFeesPerGas.feePerDaGas, l2: gs.maxFeesPerGas.feePerL2Gas });
  eq('maxPriorityFeesPerGas', s.maxPriorityFeesPerGas, {
    da: gs.maxPriorityFeesPerGas.feePerDaGas,
    l2: gs.maxPriorityFeesPerGas.feePerL2Gas,
  });
  eq('protocolContractsHash', s.protocolContractsHash, data.constants.protocolContractsHash.toBigInt());
  eq('gasUsed', s.gasUsed, { da: BigInt(data.gasUsed.daGas), l2: BigInt(data.gasUsed.l2Gas) });
  eq('feePayer', s.feePayer, data.feePayer.toBigInt());
  eq('expirationTimestamp', s.expirationTimestamp, data.expirationTimestamp);
  eq('shape', s.shape, data.forPublic ? 1 : 0);
  eq(
    'anchorBlockHeader',
    s.header.slice(0, LEANVM_STATEMENT_V3_ANCHOR_FIELDS),
    data.constants.anchorBlockHeader.toFields().map(f => f.toBigInt()),
  );
  const want = leanVmV3EffectsFromKernel(data);
  const halves = ['noteHashes', 'nullifiers', 'logs', 'l2ToL1', 'calls'] as const;
  const names = [
    ['NH_NR', 'NH_RV'],
    ['NULL_NR', 'NULL_RV'],
    ['LOG_NR', 'LOG_RV'],
    ['L2L1_NR', 'L2L1_RV'],
    ['PUB_NR', 'PUB_RV'],
  ];
  halves.forEach((k, i) => {
    eq(`group ${names[i][0]}`, s.effects[k][0], want[k][0]);
    eq(`group ${names[i][1]}`, s.effects[k][1], want[k][1]);
  });
  eq('group TEARDOWN', s.effects.teardown, want.teardown);
  eq('group CLASS_LOG', s.effects.classLogs, want.classLogs);
  return out;
}

/** The v3 statement a tx with these kernel public inputs commits to, given the 25-Field header (from S1). */
export function leanVmStatementV3FromKernel(
  data: PrivateKernelTailCircuitPublicInputs,
  header: bigint[],
): LeanVmStatementV3 {
  const ctx = data.constants.txContext;
  const gs = ctx.gasSettings;
  return {
    shape: data.forPublic ? 1 : 0,
    header,
    chainId: ctx.chainId.toBigInt(),
    version: ctx.version.toBigInt(),
    gasLimits: { da: BigInt(gs.gasLimits.daGas), l2: BigInt(gs.gasLimits.l2Gas) },
    teardownGasLimits: { da: BigInt(gs.teardownGasLimits.daGas), l2: BigInt(gs.teardownGasLimits.l2Gas) },
    maxFeesPerGas: { da: gs.maxFeesPerGas.feePerDaGas, l2: gs.maxFeesPerGas.feePerL2Gas },
    maxPriorityFeesPerGas: { da: gs.maxPriorityFeesPerGas.feePerDaGas, l2: gs.maxPriorityFeesPerGas.feePerL2Gas },
    protocolContractsHash: data.constants.protocolContractsHash.toBigInt(),
    gasUsed: { da: BigInt(data.gasUsed.daGas), l2: BigInt(data.gasUsed.l2Gas) },
    feePayer: data.feePayer.toBigInt(),
    expirationTimestamp: data.expirationTimestamp,
    effects: leanVmV3EffectsFromKernel(data),
  };
}
