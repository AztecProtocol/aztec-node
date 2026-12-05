import {
  MAX_CONTRACT_CLASS_LOGS_PER_TX,
  MAX_L2_TO_L1_MSGS_PER_TX,
  MAX_NOTE_HASHES_PER_TX,
  MAX_NULLIFIERS_PER_TX,
  MAX_PRIVATE_LOGS_PER_TX,
  PRIVATE_LOG_SIZE_IN_FIELDS,
} from '@aztec-labs/constants';
import { makeTuple } from '@aztec-labs/foundation/array';
import { Fr } from '@aztec-labs/foundation/curves/bn254';

import { AztecAddress } from '../aztec-address/index.js';
import { Gas } from '../gas/gas.js';
import { GasFees } from '../gas/gas_fees.js';
import { GasSettings } from '../gas/gas_settings.js';
import { ScopedLogHash } from '../kernel/log_hash.js';
import {
  PartialPrivateTailPublicInputsForRollup,
  PrivateKernelTailCircuitPublicInputs,
} from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { PrivateToRollupAccumulatedData } from '../kernel/private_to_rollup_accumulated_data.js';
import { PrivateLog } from '../logs/private_log.js';
import { ScopedL2ToL1Message } from '../messaging/l2_to_l1_message.js';
import type { BlockHeader } from '../tx/block_header.js';
import { TxConstantData } from '../tx/tx_constant_data.js';
import { TxContext } from '../tx/tx_context.js';
import { type LeanVmStatementV1a, statementMatchesKernel } from './leanvm_statement.js';

/** Kernel fields the v1a statement does not determine; each is filled by a stub and listed in the result. */
export type LeanVmKernelStub =
  | 'anchorBlockHeader'
  | 'vkTreeRoot'
  | 'protocolContractsHash'
  | 'daGas'
  | 'teardownGasLimits'
  | 'maxPriorityFeesPerGas'
  | 'expirationTimestamp'
  | 'l2ToL1Msgs'
  | 'contractClassLogsHashes'
  | 'publicCallRequests';

/** Values the S1 map takes from outside the statement. */
export type LeanVmKernelContext = {
  /**
   * The anchor block header the PXE executed against. v1a carries only its pq1 hash (`anchorHash`), which TS cannot
   * recompute yet, so the header is taken on trust from the caller.
   */
  anchorBlockHeader: BlockHeader;
  /** The rollup's configured vk tree root, emitted in place of the stand-in `kernelId` (spec S1). */
  vkTreeRoot: Fr;
  /** Used instead of the statement's stand-in when set (the stand-in is a random 256-bit value, often >= r). */
  protocolContractsHash?: Fr;
  /**
   * What to do with a statement value >= the BN254 modulus r. `refuse` (default, spec S1): throw. `reduce`: emit it
   * mod r and list it in `reduced`. Only for nodes in `digest-only` statement binding until client hashes are on
   * pq1-fr (S2, V5): a strict node refuses such a tx because the reduced fields disagree with the statement.
   */
  outOfRange?: 'refuse' | 'reduce';
};

/** Thrown when a statement value cannot be represented in the kernel layout (spec S1: refuse, never reduce). */
export class LeanVmKernelMapError extends Error {
  constructor(
    message: string,
    public readonly field: string,
  ) {
    super(message);
    this.name = 'LeanVmKernelMapError';
  }
}

/** A statement value that is >= the BN254 modulus and was emitted reduced (`outOfRange: 'reduce'`). */
export type LeanVmReducedField = { field: string; statement: bigint; kernel: bigint };

/** The {@link statementMatchesKernel} name of a field path (`noteHashes[3]` -> `noteHashes`). */
function matchName(field: string): string {
  return field.replace(/\[.*$/, '');
}

function toU32(v: bigint, field: string): number {
  if (v >= 1n << 32n) {
    throw new LeanVmKernelMapError(`${field} = ${v} does not fit u32`, field);
  }
  return Number(v);
}

/**
 * The S1 map (leanVM-bake docs/integration/spec-S1-statement-map.md) from a v1a TxStatement to Turbo's private-only
 * kernel tail layout. Public call requests do not exist in v1a, so the result is always `forRollup`. The result is
 * checked with {@link statementMatchesKernel}, so a node in strict binding mode accepts the pair.
 * @returns the kernel public inputs and the fields that were stubbed rather than read from the statement.
 */
export function leanVmStatementToKernel(
  stmt: LeanVmStatementV1a,
  ctx: LeanVmKernelContext,
): { publicInputs: PrivateKernelTailCircuitPublicInputs; stubbed: LeanVmKernelStub[]; reduced: LeanVmReducedField[] } {
  const reduced: LeanVmReducedField[] = [];
  const toFr = (v: bigint, field: string): Fr => {
    if (v >= Fr.MODULUS) {
      if (ctx.outOfRange !== 'reduce') {
        throw new LeanVmKernelMapError(`${field} = ${v} is >= the BN254 modulus (needs pq1-fr truncation, S2)`, field);
      }
      reduced.push({ field, statement: v, kernel: v % Fr.MODULUS });
      return new Fr(v % Fr.MODULUS);
    }
    return new Fr(v);
  };
  const head = stmt;
  const effects = { noteHashes: stmt.noteHashes, nullifiers: stmt.nullifiers, logs: stmt.privateLogs };
  const stubbed: LeanVmKernelStub[] = ['anchorBlockHeader', 'vkTreeRoot', 'publicCallRequests'];

  const nonZeroDa = [head.gasLimits.da, head.maxFeesPerGas.da, head.gasUsed.da].some(x => x !== 0n);
  if (!nonZeroDa) {
    stubbed.push('daGas');
  }
  if (head.teardownGasLimits.da === 0n && head.teardownGasLimits.l2 === 0n) {
    stubbed.push('teardownGasLimits');
  }
  if (head.maxPriorityFeesPerGas.da === 0n && head.maxPriorityFeesPerGas.l2 === 0n) {
    stubbed.push('maxPriorityFeesPerGas');
  }

  const gasSettings = new GasSettings(
    new Gas(toU32(head.gasLimits.da, 'gasLimits.da'), toU32(head.gasLimits.l2, 'gasLimits.l2')),
    new Gas(
      toU32(head.teardownGasLimits.da, 'teardownGasLimits.da'),
      toU32(head.teardownGasLimits.l2, 'teardownGasLimits.l2'),
    ),
    new GasFees(head.maxFeesPerGas.da, head.maxFeesPerGas.l2),
    new GasFees(head.maxPriorityFeesPerGas.da, head.maxPriorityFeesPerGas.l2),
  );
  const txContext = new TxContext(toFr(head.chainId, 'chainId'), toFr(head.version, 'version'), gasSettings);

  let protocolContractsHash: Fr;
  if (ctx.protocolContractsHash) {
    protocolContractsHash = ctx.protocolContractsHash;
    stubbed.push('protocolContractsHash');
  } else {
    protocolContractsHash = toFr(head.protocolContractsHash, 'protocolContractsHash');
  }
  const constants = new TxConstantData(ctx.anchorBlockHeader, txContext, ctx.vkTreeRoot, protocolContractsHash);

  if (effects.noteHashes.length > MAX_NOTE_HASHES_PER_TX) {
    throw new LeanVmKernelMapError(`${effects.noteHashes.length} note hashes`, 'noteHashes');
  }
  if (effects.nullifiers.length > MAX_NULLIFIERS_PER_TX) {
    throw new LeanVmKernelMapError(`${effects.nullifiers.length} nullifiers`, 'nullifiers');
  }
  if (effects.logs.length > MAX_PRIVATE_LOGS_PER_TX) {
    throw new LeanVmKernelMapError(`${effects.logs.length} private logs`, 'privateLogs');
  }
  const noteHashes = makeTuple(MAX_NOTE_HASHES_PER_TX, i =>
    i < effects.noteHashes.length ? toFr(effects.noteHashes[i], `noteHashes[${i}]`) : Fr.ZERO,
  );
  const nullifiers = makeTuple(MAX_NULLIFIERS_PER_TX, i =>
    i < effects.nullifiers.length ? toFr(effects.nullifiers[i], `nullifiers[${i}]`) : Fr.ZERO,
  );
  const privateLogs = makeTuple(MAX_PRIVATE_LOGS_PER_TX, i => {
    if (i >= effects.logs.length) {
      return PrivateLog.empty();
    }
    const fields = effects.logs[i];
    if (fields.length > PRIVATE_LOG_SIZE_IN_FIELDS) {
      throw new LeanVmKernelMapError(`log ${i} has ${fields.length} fields`, `privateLogs[${i}]`);
    }
    return new PrivateLog(
      makeTuple(PRIVATE_LOG_SIZE_IN_FIELDS, j =>
        j < fields.length ? toFr(fields[j], `privateLogs[${i}].fields[${j}]`) : Fr.ZERO,
      ),
      fields.length,
    );
  });
  stubbed.push('l2ToL1Msgs', 'contractClassLogsHashes');
  const end = new PrivateToRollupAccumulatedData(
    noteHashes,
    nullifiers,
    makeTuple(MAX_L2_TO_L1_MSGS_PER_TX, ScopedL2ToL1Message.empty),
    privateLogs,
    makeTuple(MAX_CONTRACT_CLASS_LOGS_PER_TX, ScopedLogHash.empty),
  );

  if (head.expirationTimestamp === 0n) {
    stubbed.push('expirationTimestamp');
  }
  const publicInputs = new PrivateKernelTailCircuitPublicInputs(
    constants,
    new Gas(toU32(head.gasUsed.da, 'gasUsed.da'), toU32(head.gasUsed.l2, 'gasUsed.l2')),
    AztecAddress.fromFieldUnsafe(toFr(head.feePayer, 'feePayer')),
    head.expirationTimestamp,
    undefined,
    new PartialPrivateTailPublicInputsForRollup(end),
  );
  if (stmt.l2ToL1MsgCount !== 0 || stmt.contractClassLogCount !== 0) {
    throw new LeanVmKernelMapError('v1a carries no L2->L1 messages or contract class logs', 'effects');
  }
  // Every disagreement must be explained by a reduced value; anything else is a layout bug in this map.
  const explained = new Set(reduced.map(r => matchName(r.field)));
  const mismatches = statementMatchesKernel(stmt, publicInputs).filter(m => !explained.has(m));
  if (mismatches.length > 0) {
    throw new LeanVmKernelMapError(`statement and kernel disagree on ${mismatches.join(', ')}`, mismatches[0]);
  }
  return { publicInputs, stubbed, reduced };
}
