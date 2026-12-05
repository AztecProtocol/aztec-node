import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { AztecAddress } from '../aztec-address/index.js';
import { Gas } from '../gas/gas.js';
import {
  PartialPrivateTailPublicInputsForPublic,
  PrivateKernelTailCircuitPublicInputs,
} from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { PublicCallRequest } from '../kernel/public_call_request.js';
import { PrivateLog } from '../logs/private_log.js';
import { L2ToL1Message, ScopedL2ToL1Message } from '../messaging/l2_to_l1_message.js';
import {
  encodeLeanVmStatementV3,
  isLeanVmStatementV3,
  leanVmStatementV3FromKernel,
  parseLeanVmStatementV3,
  statementV3MatchesKernel,
} from './leanvm_statement_v3.js';

/** docs/vm-rev4/e_vectors_v3.json from leanVM-bake (branch r4-stmt-v3), made by e_ref.py. */
const VECTORS = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm', 'e_vectors_v3.json'), 'utf8'),
);
const vectorStatement = () => Buffer.from(VECTORS.v3.statement, 'hex');

describe('LeanVmStatementV3 reference vectors', () => {
  it('parses the vector and re-encodes it byte for byte', () => {
    for (const set of ['v3']) {
      const buf = Buffer.from(VECTORS[set].statement, 'hex');
      expect(isLeanVmStatementV3(buf)).toBe(true);
      const s = parseLeanVmStatementV3(buf);
      expect(encodeLeanVmStatementV3(s)).toEqual(buf);
      const g = VECTORS[set].groups;
      expect(s.effects.nullifiers[0]).toEqual(g[2].items.map((i: { value: string }) => BigInt(i.value)));
      expect(s.effects.logs[0][0]).toEqual(g[4].items[0].fields.map(BigInt));
      expect(s.effects.l2ToL1[0][0].recipient).toBe(BigInt(g[6].items[0].recipient));
      expect(s.effects.calls[1][0].isStatic).toBe(true);
      expect(s.effects.classLogs[0].length).toBe(1234);
    }
  });

  it('parses the VM corpus txs (S2, S3, canonical anchor) and re-encodes them byte for byte', () => {
    for (const set of ['s2', 's3']) {
      const v = VECTORS.corpus[set];
      const buf = Buffer.from(v.statement, 'hex');
      const s = parseLeanVmStatementV3(buf);
      expect(encodeLeanVmStatementV3(s)).toEqual(buf);
      expect(s.shape).toBe(0);
      expect(s.chainId).toBe(31337n);
      expect(s.effects.nullifiers[0]).toEqual(v.groups[2].items.map(BigInt));
    }
  });

  it('applies the decode rules', () => {
    const good = vectorStatement();
    const s = parseLeanVmStatementV3(good);
    const refuse = (mutate: (x: typeof s) => void, why: string) => {
      const bad = parseLeanVmStatementV3(good);
      mutate(bad);
      expect(() => parseLeanVmStatementV3(encodeLeanVmStatementV3(bad))).toThrow(why);
    };
    refuse(x => x.effects.nullifiers[0].splice(1, 0, 0n), 'gap rule');
    refuse(x => (x.effects.noteHashes[0][1] = 0n), 'gap rule');
    refuse(x => (x.effects.logs[0][0][0] = 0n), 'gap rule');
    refuse(x => (x.effects.l2ToL1[0][0].recipient = 1n << 160n), 'EthAddress');
    refuse(x => (x.effects.calls[0][0].contract = 0n), 'gap rule');
    refuse(x => (x.effects.nullifiers[0] = []), 'protocol nullifier');
    refuse(
      x => (x.effects.nullifiers[0][1] += 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n),
      'Field',
    );
    refuse(x => (x.expirationTimestamp = 0n), 'expiration');
    refuse(x => (x.shape = 0), 'shape');
    refuse(x => x.effects.teardown.push(x.effects.teardown[0]), 'too many');
    refuse(x => x.effects.logs[0][0].push(...times(12, () => 1n)), 'log length');
    refuse(x => (x.gasUsed.l2 = 1n << 32n), 'range');
    expect(() => parseLeanVmStatementV3(Buffer.concat([good, Buffer.alloc(1)]))).toThrow('trailing');
    expect(() => parseLeanVmStatementV3(good.subarray(0, good.length - 1))).toThrow('truncated');
    const v2magic = Buffer.from(good);
    v2magic[4] = 2;
    expect(() => parseLeanVmStatementV3(v2magic)).toThrow('v3');
    expect(s.header).toHaveLength(25);
  });
});

/** A tx with public calls and one item in most groups. */
function publicKernel(): PrivateKernelTailCircuitPublicInputs {
  const forPublic = PartialPrivateTailPublicInputsForPublic.empty();
  const nr = forPublic.nonRevertibleAccumulatedData;
  const rv = forPublic.revertibleAccumulatedData;
  nr.noteHashes[0] = new Fr(11n);
  rv.noteHashes[0] = new Fr(12n);
  nr.nullifiers[0] = new Fr(21n);
  nr.nullifiers[1] = new Fr(22n);
  rv.nullifiers[0] = new Fr(23n);
  const base = PrivateLog.empty().fields;
  nr.privateLogs[0] = new PrivateLog(base.map((f, j) => (j < 3 ? new Fr(31n + BigInt(j)) : f)) as typeof base, 3);
  rv.l2ToL1Msgs[0] = new ScopedL2ToL1Message(
    new L2ToL1Message(EthAddress.fromField(new Fr(41n)), new Fr(42n)),
    AztecAddress.fromBigIntUnsafe(43n),
  );
  nr.publicCallRequests[0] = new PublicCallRequest(
    AztecAddress.fromBigIntUnsafe(50n),
    AztecAddress.fromBigIntUnsafe(51n),
    false,
    new Fr(52n),
  );
  forPublic.publicTeardownCallRequest = new PublicCallRequest(
    AztecAddress.fromBigIntUnsafe(56n),
    AztecAddress.fromBigIntUnsafe(57n),
    true,
    new Fr(58n),
  );
  const empty = PrivateKernelTailCircuitPublicInputs.empty();
  return new PrivateKernelTailCircuitPublicInputs(
    empty.constants,
    new Gas(500, 600),
    AztecAddress.fromBigIntUnsafe(0xabcdefn),
    1_800_000_000n,
    forPublic,
  );
}

/** The 25-Field header for a tx: its anchor block header (23 fields) then a validated-class snapshot. */
const headerOf = (d: PrivateKernelTailCircuitPublicInputs, snapshot = [24n, 25n]) => [
  ...d.constants.anchorBlockHeader.toFields().map(f => f.toBigInt()),
  ...snapshot,
];
const HEADER = headerOf(publicKernel());

describe('LeanVmStatementV3 against kernel public inputs', () => {
  it('matches the statement built from the same tx, through its encoding', () => {
    const data = publicKernel();
    const s = parseLeanVmStatementV3(encodeLeanVmStatementV3(leanVmStatementV3FromKernel(data, HEADER)));
    expect(s.shape).toBe(1);
    expect(statementV3MatchesKernel(s, data)).toEqual([]);
  });

  it('a private-only tx is shape 0 with everything non-revertible', () => {
    const data = PrivateKernelTailCircuitPublicInputs.empty();
    data.forRollup!.end.nullifiers[0] = new Fr(21n);
    data.expirationTimestamp = 1n;
    const s = parseLeanVmStatementV3(encodeLeanVmStatementV3(leanVmStatementV3FromKernel(data, headerOf(data))));
    expect(s.shape).toBe(0);
    expect(statementV3MatchesKernel(s, data)).toEqual([]);
  });

  it('binds the header to the anchor block header, not the validated-class snapshot', () => {
    const data = publicKernel();
    const other = HEADER.slice();
    other[3] += 1n;
    expect(statementV3MatchesKernel(leanVmStatementV3FromKernel(data, other), data)).toEqual(['anchorBlockHeader']);
    expect(statementV3MatchesKernel(leanVmStatementV3FromKernel(data, headerOf(data, [7n, 8n])), data)).toEqual([]);
  });

  it.each([
    [
      'anchorBlockHeader',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.constants.anchorBlockHeader.globalVariables.timestamp = 123456789n),
    ],
    [
      'group NULL_NR',
      (d: PrivateKernelTailCircuitPublicInputs) => d.forPublic!.nonRevertibleAccumulatedData.nullifiers.reverse(),
    ],
    [
      'group NH_RV',
      (d: PrivateKernelTailCircuitPublicInputs) => (d.forPublic!.revertibleAccumulatedData.noteHashes[0] = new Fr(13n)),
    ],
    [
      'group LOG_NR',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.nonRevertibleAccumulatedData.privateLogs[0].fields[2] = new Fr(1n)),
    ],
    [
      'group L2L1_RV',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.revertibleAccumulatedData.l2ToL1Msgs[0].message.content = new Fr(1n)),
    ],
    [
      'group PUB_NR',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.nonRevertibleAccumulatedData.publicCallRequests[0].isStaticCall = true),
    ],
    [
      'group TEARDOWN',
      (d: PrivateKernelTailCircuitPublicInputs) => (d.forPublic!.publicTeardownCallRequest = PublicCallRequest.empty()),
    ],
    ['feePayer', (d: PrivateKernelTailCircuitPublicInputs) => (d.feePayer = AztecAddress.fromBigIntUnsafe(1n))],
    ['gasUsed', (d: PrivateKernelTailCircuitPublicInputs) => (d.gasUsed = new Gas(500, 601))],
  ])('reports a tx that differs in %s', (name, mutate) => {
    const s = leanVmStatementV3FromKernel(publicKernel(), HEADER);
    const data = publicKernel();
    mutate(data);
    expect(statementV3MatchesKernel(s, data)).toContain(name);
  });
});
