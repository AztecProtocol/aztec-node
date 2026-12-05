import { toBigIntLE } from '@aztec-labs/foundation/bigint-buffer';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { PrivateKernelTailCircuitPublicInputs } from '../kernel/private_kernel_tail_circuit_public_inputs.js';
import { PrivateLog } from '../logs/private_log.js';
import { leanVmPublicInput } from './leanvm_statement_digest.js';
import { LEANVM_KEY_PREFIX_V1 } from './leanvm_statement_v2.js';
import {
  encodeLeanVmStatementV3,
  leanVmStatementV3FromKernel,
  parseLeanVmStatementV3,
  statementV3MatchesKernel,
} from './leanvm_statement_v3.js';
import { leanVmStatementV3Blocks, leanVmStatementV3Digest } from './leanvm_statement_v3_digest.js';

/** docs/vm-rev4/e_vectors_v3.json from leanVM-bake (branch r4-stmt-v3), made by e_ref.py. */
const VECTORS = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'leanvm', 'e_vectors_v3.json'), 'utf8'),
);
const BN254_R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

describe('leanVmStatementV3Digest', () => {
  it.each(['v3', 'v3_pq1fr_items'])('matches e_ref digest_v3 on vector %s', set => {
    const v = VECTORS[set];
    const { D, groups } = leanVmStatementV3Digest(Buffer.from(v.statement, 'hex'), v.prefix);
    expect(D.toString('hex')).toBe(v.D);
    const cell = (n: bigint) => {
      const b = Buffer.alloc(16);
      b.writeBigUInt64LE(n);
      return b;
    };
    expect(Buffer.concat(groups.flatMap(g => [cell(g.n), g.G]))).toEqual(Buffer.from(v.enc_groups, 'hex'));
    expect(leanVmPublicInput(toBigIntLE(D))).toEqual(v.public_input_cells.map(BigInt));
  });

  it('digests a statement built from kernel public inputs, which the node parser and matcher accept', () => {
    const data = PrivateKernelTailCircuitPublicInputs.empty();
    const end = data.forRollup!.end;
    end.nullifiers[0] = new Fr(21n);
    end.noteHashes[0] = new Fr(BN254_R - 1n);
    const base = PrivateLog.empty().fields;
    end.privateLogs[0] = new PrivateLog(base.map((f, j) => (j < 3 ? new Fr(7n + BigInt(j)) : f)) as typeof base, 3);
    data.expirationTimestamp = 1_800_000_000n;
    const bytes = encodeLeanVmStatementV3(
      leanVmStatementV3FromKernel(
        data,
        times(25, i => BigInt(i + 1)),
      ),
    );
    expect(statementV3MatchesKernel(parseLeanVmStatementV3(bytes), data)).toEqual([]);
    const { D } = leanVmStatementV3Digest(bytes, LEANVM_KEY_PREFIX_V1);
    expect(D).toHaveLength(32);
    // A different log body changes D through the LOG_NR chain.
    end.privateLogs[0].fields[2] = new Fr(99n);
    const other = encodeLeanVmStatementV3(
      leanVmStatementV3FromKernel(
        data,
        times(25, i => BigInt(i + 1)),
      ),
    );
    expect(leanVmStatementV3Digest(other).D.equals(D)).toBe(false);
  });

  it('a log block is its tag and the e_ref log body hash (16-byte length cell)', () => {
    const s = parseLeanVmStatementV3(Buffer.from(VECTORS.v3.statement, 'hex'));
    s.effects.logs[0] = [[7n, 8n, 9n]];
    const [block] = leanVmStatementV3Blocks(s, LEANVM_KEY_PREFIX_V1)[4];
    expect(toBigIntLE(block.subarray(0, 32))).toBe(7n);
    // e_ref.log_body_hash([7, 8, 9]), as the 32 LE bytes of the digest.
    expect(block.subarray(32).toString('hex')).toBe('36992e0ca3308d247cef3bbe751f5e9f627e72928fb1fce853c2226af44be299');
  });

  it('refuses a statement with a Field at or above r, as the node parser does', () => {
    const s = parseLeanVmStatementV3(Buffer.from(VECTORS.v3.statement, 'hex'));
    s.header[3] = BN254_R;
    const bad = encodeLeanVmStatementV3(s);
    expect(() => parseLeanVmStatementV3(bad)).toThrow('non-canonical Field');
    expect(() => leanVmStatementV3Digest(bad)).toThrow('non-canonical Field');
  });
});
