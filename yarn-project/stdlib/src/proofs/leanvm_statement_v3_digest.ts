import { blake3Keyed } from '@aztec-labs/foundation/crypto/blake3';
import { Buffer } from 'buffer';

import {
  LEANVM_KEY_PREFIX_V1,
  LEANVM_STATEMENT_V2_GROUPS,
  type LeanVmEffectGroup,
  leanVmGroupChain,
  leanVmKey,
  leanVmLogBodyHash,
} from './leanvm_statement_v2.js';
import {
  LEANVM_STATEMENT_V3_HEAD_CELLS,
  type LeanVmStatementV3,
  type LeanVmV3Call,
  parseLeanVmStatementV3,
} from './leanvm_statement_v3.js';

/**
 * The digest D of a v3 statement, as the rev 4 tx program and the node's native verifier compute it (leanVM-bake
 * docs/vm-rev4/e_ref.py `digest_v3`): the 12 group chains run over the items' v3 blocks (§3a blocks, except a log is
 * `two(tag) ‖ body_hash` and a class log two blocks of value, length, address), and
 * `D = keyed(K_TX_STATEMENT, head (70 cells, as on the wire) ‖ cell(n_γ) ‖ G_γ for each group)`.
 * The PXE needs D before execute, since it is the tx program's public input.
 */

function cell(v: bigint): Buffer {
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
}

const two = (v: bigint) => Buffer.concat([cell(v & ((1n << 128n) - 1n)), cell(v >> 128n)]);
const Z = Buffer.alloc(16);

const valueBlock = (v: bigint) => Buffer.concat([two(v), Z, Z]);
const callBlocks = (c: LeanVmV3Call) => [
  Buffer.concat([two(c.msgSender), two(c.contract)]),
  Buffer.concat([two(c.calldataHash), cell(c.isStatic ? 1n : 0n), Z]),
];

/** Every group's chain blocks of a v3 statement, in group order (`LEANVM_V2_GROUP_NAMES`). */
export function leanVmStatementV3Blocks(s: LeanVmStatementV3, prefix: string = LEANVM_KEY_PREFIX_V1): Buffer[][] {
  const e = s.effects;
  const logBlock = (f: bigint[]) => Buffer.concat([two(f[0]), two(leanVmLogBodyHash(prefix, f))]);
  const l2l1Blocks = (m: { recipient: bigint; content: bigint; sender: bigint }) => [
    Buffer.concat([two(m.recipient), two(m.content)]),
    Buffer.concat([two(m.sender), Z, Z]),
  ];
  const blocks = [
    e.noteHashes[0].map(valueBlock),
    e.noteHashes[1].map(valueBlock),
    e.nullifiers[0].map(valueBlock),
    e.nullifiers[1].map(valueBlock),
    e.logs[0].map(logBlock),
    e.logs[1].map(logBlock),
    e.l2ToL1[0].flatMap(l2l1Blocks),
    e.l2ToL1[1].flatMap(l2l1Blocks),
    e.calls[0].flatMap(callBlocks),
    e.calls[1].flatMap(callBlocks),
    e.teardown.flatMap(callBlocks),
    e.classLogs.flatMap(c => [
      Buffer.concat([two(c.value), cell(BigInt(c.length)), Z]),
      Buffer.concat([two(c.address), Z, Z]),
    ]),
  ];
  if (blocks.length !== LEANVM_STATEMENT_V2_GROUPS) {
    throw new Error('v3 has 12 groups');
  }
  return blocks;
}

/**
 * D (32 bytes, little-endian) of a v3 statement's bytes, and its group chains. Parses the statement first, so a
 * statement the node's decode rules refuse (non-canonical Field, gap rule, caps, ...) throws here too.
 */
export function leanVmStatementV3Digest(
  statement: Buffer,
  prefix: string = LEANVM_KEY_PREFIX_V1,
): { D: Buffer; groups: LeanVmEffectGroup[] } {
  const s = parseLeanVmStatementV3(statement);
  const groups = leanVmStatementV3Blocks(s, prefix).map((b, gamma) => leanVmGroupChain(prefix, gamma, b));
  const head = statement.subarray(0, LEANVM_STATEMENT_V3_HEAD_CELLS * 16);
  const encGroups = Buffer.concat(groups.flatMap(g => [cell(g.n), g.G]));
  const D = Buffer.from(blake3Keyed(leanVmKey(prefix, 'TX_STATEMENT'), Buffer.concat([head, encGroups])));
  return { D, groups };
}
