import { NULL_MSG_SENDER_CONTRACT_ADDRESS } from '@aztec-labs/constants';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { AztecAddress } from '../aztec-address/index.js';
import { Gas } from '../gas/gas.js';
import { GasFees } from '../gas/gas_fees.js';
import { GasSettings } from '../gas/gas_settings.js';
import {
  PartialPrivateTailPublicInputsForPublic,
  PrivateKernelTailCircuitPublicInputs,
} from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { PublicCallRequest } from '../kernel/public_call_request.js';
import { PrivateLog } from '../logs/private_log.js';
import { L2ToL1Message, ScopedL2ToL1Message } from '../messaging/l2_to_l1_message.js';
import { TxContext } from '../tx/tx_context.js';
import {
  LEANVM_KEY_PREFIX_FR1,
  LEANVM_KEY_PREFIX_V1,
  LEANVM_STATEMENT_V2_BYTES,
  blake3Short,
  effectBlocksFromKernel,
  encodeLeanVmStatementV2,
  isLeanVmStatementV2,
  leanVmGroupChain,
  leanVmKey,
  leanVmLogBodyHash,
  leanVmStatementV2Digest,
  leanVmStatementV2FromKernel,
  parseLeanVmStatementV2,
  statementV2MatchesKernel,
} from './leanvm_statement_v2.js';

// The vectors hash with the pq1-fr keys (leanVM-bake r4-estream-on-g8fix baa5709c8a).
const P = LEANVM_KEY_PREFIX_FR1;
/** docs/vm-rev4/e_vectors.json from leanVM-bake (branch r4-e-interface), made by e_ref.py. */
const VECTORS = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm', 'e_vectors.json'), 'utf8'),
);

const le = (v: bigint, bytes = 32) => {
  const b = Buffer.alloc(bytes);
  for (let i = 0; i < bytes; i++) {
    b[i] = Number((v >> BigInt(8 * i)) & 0xffn);
  }
  return b;
};

describe('BLAKE3 subset', () => {
  it('matches the official vectors', () => {
    expect(blake3Short(Buffer.alloc(0)).toString('hex')).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
    );
    const inp = (n: number) => Buffer.from(times(n, i => i % 251));
    expect(blake3Short(inp(1)).toString('hex')).toBe(
      '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213',
    );
    expect(blake3Short(inp(1023)).toString('hex')).toBe(
      '10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11',
    );
    const key = Buffer.from('whats the Elvish word for friend');
    expect(blake3Short(Buffer.alloc(0), key).toString('hex')).toBe(
      '92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26',
    );
    expect(() => blake3Short(Buffer.alloc(1025))).toThrow();
  });
});

describe('LeanVmStatementV2 reference vectors', () => {
  it('derives the registry keys', () => {
    expect(leanVmKey(P, 'TX_STATEMENT').toString('hex')).toBe(VECTORS.K_TX);
    expect(leanVmKey(P, 'TX_EFFECTS').toString('hex')).toBe(VECTORS.K_EFF);
    expect(leanVmKey(P, 'LOG_BODY').toString('hex')).toBe(VECTORS.K_LOG_BODY);
  });

  it('rebuilds every group chain', () => {
    for (const g of VECTORS.groups) {
      const blocks = g.blocks.map((b: string) => Buffer.from(b, 'hex'));
      const { n, G } = leanVmGroupChain(P, g.group, blocks);
      expect([g.name, Number(n), G.toString('hex')]).toEqual([g.name, g.n, g.G]);
    }
  });

  it('computes E and D and parses the statement', () => {
    const stmt = Buffer.from(VECTORS.enc_head + VECTORS.enc_groups, 'hex');
    expect(stmt.length).toBe(LEANVM_STATEMENT_V2_BYTES);
    expect(isLeanVmStatementV2(stmt)).toBe(true);
    const { E, D } = leanVmStatementV2Digest(stmt, P);
    expect(E.toString('hex')).toBe(VECTORS.E);
    expect(D.toString('hex')).toBe(VECTORS.D);
    const s = parseLeanVmStatementV2(stmt);
    expect(s.shape).toBe(1);
    expect(s.chainId).toBe(BigInt(VECTORS.head.chain_id));
    expect(s.feePayer).toBe(BigInt(VECTORS.head.fee_payer));
    expect(s.expirationTimestamp).toBe(BigInt(VECTORS.head.expiration_timestamp));
    expect(s.groups.map(g => g.G.toString('hex'))).toEqual(VECTORS.groups.map((g: { G: string }) => g.G));
    expect(encodeLeanVmStatementV2(s)).toEqual(stmt);
  });

  it('refuses malformed encodings', () => {
    const stmt = Buffer.from(VECTORS.enc_head + VECTORS.enc_groups, 'hex');
    expect(() => parseLeanVmStatementV2(stmt.subarray(16))).toThrow('bytes');
    const shape = Buffer.from(stmt);
    shape[6] = 2;
    expect(() => parseLeanVmStatementV2(shape)).toThrow('v2');
    const version = Buffer.from(stmt);
    version[4] = 1;
    expect(() => parseLeanVmStatementV2(version)).toThrow('v2');
  });
});

/** A tx with public calls and one item in every group the kernel can fill. */
function publicKernel(): PrivateKernelTailCircuitPublicInputs {
  const forPublic = PartialPrivateTailPublicInputsForPublic.empty();
  const nr = forPublic.nonRevertibleAccumulatedData;
  const rv = forPublic.revertibleAccumulatedData;
  nr.noteHashes[0] = new Fr(11n);
  rv.noteHashes[0] = new Fr(12n);
  nr.nullifiers[0] = new Fr(21n);
  nr.nullifiers[1] = new Fr(22n);
  rv.nullifiers[0] = new Fr(23n);
  const log = (tag: bigint, rest: bigint[]) => {
    const base = PrivateLog.empty().fields;
    const fields = [tag, ...rest];
    return new PrivateLog(
      base.map((f, j) => (j < fields.length ? new Fr(fields[j]) : f)) as typeof base,
      fields.length,
    );
  };
  nr.privateLogs[0] = log(31n, [32n, 33n]);
  rv.privateLogs[0] = log(34n, []);
  rv.l2ToL1Msgs[0] = new ScopedL2ToL1Message(
    new L2ToL1Message(EthAddress.fromField(new Fr(41n)), new Fr(42n)),
    AztecAddress.fromBigIntUnsafe(43n),
  );
  nr.publicCallRequests[0] = new PublicCallRequest(
    AztecAddress.fromBigIntUnsafe(NULL_MSG_SENDER_CONTRACT_ADDRESS),
    AztecAddress.fromBigIntUnsafe(51n),
    false,
    new Fr(52n),
  );
  rv.publicCallRequests[0] = new PublicCallRequest(
    AztecAddress.fromBigIntUnsafe(53n),
    AztecAddress.fromBigIntUnsafe(54n),
    true,
    new Fr(55n),
  );
  forPublic.publicTeardownCallRequest = new PublicCallRequest(
    AztecAddress.fromBigIntUnsafe(56n),
    AztecAddress.fromBigIntUnsafe(57n),
    false,
    new Fr(58n),
  );
  const base = PrivateKernelTailCircuitPublicInputs.empty();
  const data = new PrivateKernelTailCircuitPublicInputs(
    base.constants,
    new Gas(500, 600),
    AztecAddress.fromBigIntUnsafe(0xabcdefn),
    1_800_000_000n,
    forPublic,
  );
  data.constants.txContext = new TxContext(
    31337n,
    1n,
    new GasSettings(new Gas(1_000_000, 2_000_000), new Gas(0, 100), new GasFees(10n, 20n), new GasFees(1n, 2n)),
  );
  data.constants.protocolContractsHash = new Fr(1234n);
  return data;
}

describe('LeanVmStatementV2 against kernel public inputs', () => {
  it('encodes items as E-interface.md §3a says', () => {
    const { shape, blocks } = effectBlocksFromKernel(publicKernel(), P);
    expect(shape).toBe(1);
    const z = Buffer.alloc(16);
    const cell = (v: bigint) => le(v, 16);
    const value = (v: bigint) => Buffer.concat([le(v), z, z]);
    expect(blocks[0]).toEqual([value(11n)]);
    expect(blocks[1]).toEqual([value(12n)]);
    expect(blocks[2]).toEqual([value(21n), value(22n)]);
    expect(blocks[3]).toEqual([value(23n)]);
    expect(blocks[4]).toEqual([Buffer.concat([le(31n), le(leanVmLogBodyHash(P, [31n, 32n, 33n]))])]);
    expect(blocks[5]).toEqual([Buffer.concat([le(34n), le(leanVmLogBodyHash(P, [34n]))])]);
    expect(blocks[6]).toEqual([]);
    expect(blocks[7]).toEqual([Buffer.concat([le(41n), le(42n)]), Buffer.concat([le(43n), z, z])]);
    // A null msg sender is 0.
    expect(blocks[8]).toEqual([Buffer.concat([le(0n), le(51n)]), Buffer.concat([le(52n), cell(0n), z])]);
    expect(blocks[9]).toEqual([Buffer.concat([le(53n), le(54n)]), Buffer.concat([le(55n), cell(1n), z])]);
    expect(blocks[10]).toEqual([Buffer.concat([le(56n), le(57n)]), Buffer.concat([le(58n), cell(0n), z])]);
    expect(blocks[11]).toEqual([]);
  });

  it('log body hash binds the length and every field but the tag', () => {
    const k = leanVmKey(P, 'LOG_BODY');
    const want = blake3Short(Buffer.concat([le(3n, 16), le(32n), le(33n)]), k);
    expect(le(leanVmLogBodyHash(P, [31n, 32n, 33n]))).toEqual(want);
    expect(leanVmLogBodyHash(P, [31n, 32n, 33n])).toBe(leanVmLogBodyHash(P, [99n, 32n, 33n]));
    // e_ref.log_body_hash([7, 8, 9]) under the v1 keys, as the 32 LE bytes of the digest.
    expect(le(leanVmLogBodyHash(LEANVM_KEY_PREFIX_V1, [7n, 8n, 9n])).toString('hex')).toBe(
      '36992e0ca3308d247cef3bbe751f5e9f627e72928fb1fce853c2226af44be299',
    );
    expect(leanVmLogBodyHash(P, [31n, 32n])).not.toBe(leanVmLogBodyHash(P, [31n, 32n, 0n]));
    expect(() => leanVmLogBodyHash(P, [])).toThrow();
    expect(() => leanVmLogBodyHash(P, Array(17).fill(1n))).toThrow();
  });

  it('matches the statement built from the same tx, through its encoding', () => {
    const data = publicKernel();
    const s = leanVmStatementV2FromKernel(data, { anchorHash: 7n, kernelId: 99n }, P);
    const parsed = parseLeanVmStatementV2(encodeLeanVmStatementV2(s));
    expect(statementV2MatchesKernel(parsed, data, P)).toEqual([]);
  });

  it('a private-only tx is shape 0 with its items in the non-revertible groups', () => {
    const data = PrivateKernelTailCircuitPublicInputs.empty();
    data.forRollup!.end.nullifiers[0] = new Fr(21n);
    const s = leanVmStatementV2FromKernel(data, { anchorHash: 0n, kernelId: 0n }, P);
    expect(s.shape).toBe(0);
    expect(s.groups.map(g => Number(g.n))).toEqual([0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    expect(statementV2MatchesKernel(s, data, P)).toEqual([]);
  });

  it.each([
    [
      'NULL_NR',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.nonRevertibleAccumulatedData.nullifiers[1] = new Fr(99n)),
    ],
    [
      'NULL_NR',
      (d: PrivateKernelTailCircuitPublicInputs) => (d.forPublic!.nonRevertibleAccumulatedData.nullifiers[1] = Fr.ZERO),
    ],
    [
      'NULL_NR',
      (d: PrivateKernelTailCircuitPublicInputs) => d.forPublic!.nonRevertibleAccumulatedData.nullifiers.reverse(),
    ],
    [
      'NH_RV',
      (d: PrivateKernelTailCircuitPublicInputs) => (d.forPublic!.revertibleAccumulatedData.noteHashes[1] = new Fr(13n)),
    ],
    [
      'LOG_NR',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.nonRevertibleAccumulatedData.privateLogs[0].fields[2] = new Fr(1n)),
    ],
    [
      'LOG_NR',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.nonRevertibleAccumulatedData.privateLogs[0].emittedLength = 2),
    ],
    [
      'L2L1_RV',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.revertibleAccumulatedData.l2ToL1Msgs[0].contractAddress = AztecAddress.fromBigIntUnsafe(1n)),
    ],
    [
      'PUB_RV',
      (d: PrivateKernelTailCircuitPublicInputs) =>
        (d.forPublic!.revertibleAccumulatedData.publicCallRequests[0].isStaticCall = false),
    ],
    [
      'TEARDOWN',
      (d: PrivateKernelTailCircuitPublicInputs) => (d.forPublic!.publicTeardownCallRequest = PublicCallRequest.empty()),
    ],
    ['feePayer', (d: PrivateKernelTailCircuitPublicInputs) => (d.feePayer = AztecAddress.fromBigIntUnsafe(1n))],
    ['gasUsed.l2', (d: PrivateKernelTailCircuitPublicInputs) => (d.gasUsed = new Gas(500, 601))],
  ])('reports a tx that differs in %s', (name, mutate) => {
    const s = leanVmStatementV2FromKernel(publicKernel(), { anchorHash: 7n, kernelId: 99n }, P);
    const data = publicKernel();
    mutate(data);
    expect(statementV2MatchesKernel(s, data, P)).toContain(
      name.includes('.') || name === 'feePayer' ? name : `group ${name}`,
    );
  });

  it('moving an item across the setup split is reported', () => {
    const s = leanVmStatementV2FromKernel(publicKernel(), { anchorHash: 7n, kernelId: 99n }, P);
    const data = publicKernel();
    const nr = data.forPublic!.nonRevertibleAccumulatedData;
    const rv = data.forPublic!.revertibleAccumulatedData;
    rv.nullifiers[1] = nr.nullifiers[1];
    nr.nullifiers[1] = Fr.ZERO;
    expect(statementV2MatchesKernel(s, data, P)).toEqual(['group NULL_NR', 'group NULL_RV']);
  });

  it('refuses a tx with contract class logs (group 11 is reserved)', () => {
    const data = publicKernel();
    const s = leanVmStatementV2FromKernel(data, { anchorHash: 7n, kernelId: 99n }, P);
    data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0].logHash.value = new Fr(1n);
    expect(statementV2MatchesKernel(s, data, P).join()).toContain('class logs');
  });
});
