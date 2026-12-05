import { toBigIntLE } from '@aztec-labs/foundation/bigint-buffer';
import { times } from '@aztec-labs/foundation/collection';
import { setProtocolHashScheme } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { PrivateLog } from '@aztec-labs/stdlib/logs';
import {
  LEANVM_KEY_PREFIX_FR1,
  LEANVM_TX_PROOF_VERSION,
  type LeanVmStatementV1a,
  LeanVmTxProof,
  encodeLeanVmStatementV1a,
  isLeanVmStatementV3,
  leanVmPublicInput,
  leanVmStatementDigest,
  leanVmStatementV3Digest,
  parseLeanVmStatementV1a,
  parseLeanVmStatementV3,
  statementV3MatchesKernel,
} from '@aztec-labs/stdlib/proofs';
import type { BlockHeader, PrivateExecutionResult, TxExecutionRequest } from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';

import {
  type ZkVmModule,
  ZkVmPackageTxProver,
  type ZkVmTxHostSession,
  zkVmStatementV3Digest,
} from './zkvm_tx_prover.js';

/** The VM's own v3 statement and D under the pq1-fr keys (leanVM-bake baa5709c8a e_vectors_v3.json, `v3`). */
const VM_FR1 = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/vm_fr1_statement_v3.json', import.meta.url)), 'utf8'),
);

const statement: LeanVmStatementV1a = {
  anchorHeaderHash: 1n,
  chainId: 31337n,
  version: 1n,
  gasLimits: { da: 0n, l2: 1_000_000n },
  teardownGasLimits: { da: 0n, l2: 0n },
  maxFeesPerGas: { da: 0n, l2: 10n },
  maxPriorityFeesPerGas: { da: 0n, l2: 0n },
  kernelId: 2n,
  protocolContractsHash: 3n,
  gasUsed: { da: 0n, l2: 5000n },
  feePayer: 4n,
  expirationTimestamp: 0n,
  classRegistryPublicDataRoot: 5n,
  noteHashes: [6n, 7n],
  nullifiers: [8n, 9n],
  l2ToL1MsgCount: 0,
  privateLogs: [[10n, 11n, 12n]],
  contractClassLogCount: 0,
};

/**
 * A fake zkVM that accepts only the public input matching the host's statement, like the guest's final check
 * (`expected`: the v1a statement's by default).
 */
function fakeZkVm(
  programId: Uint8Array,
  calls: { load: unknown[]; prove: unknown[] } = { load: [], prove: [] },
  expected = leanVmPublicInput(leanVmStatementDigest(encodeLeanVmStatementV1a(statement)).D),
): ZkVmModule {
  return {
    loadProgram: (_src, opts) => {
      calls.load.push(opts);
      return Promise.resolve({ programId });
    },
    execute: (_p, publicInput, host) => {
      if (publicInput[0] !== expected[0] || publicInput[1] !== expected[1]) {
        throw new Error('public input mismatch');
      }
      const reply = host.call('get_note', [1n], 2);
      return { tape: Uint8Array.from(reply.map(Number)), cycles: 42 };
    },
    prove: (_p, tape, opts) => {
      calls.prove.push(opts);
      return Promise.resolve(Uint8Array.from([...tape, 0xaa]));
    },
    verify: () => Promise.resolve(true),
  };
}

describe('ZkVmPackageTxProver', () => {
  it('proves with D of the host statement as public input and builds a LeanVmTxProof', async () => {
    const programId = new Uint8Array(32).fill(7);
    const host: ZkVmTxHostSession = { call: () => [3n, 4n], statement: () => statement };
    const prover = new ZkVmPackageTxProver(fakeZkVm(programId), {
      program: 'tx.bin',
      sizeClass: 1,
      verifyAfterProve: true,
    });

    const { proof, cycles } = await prover.prove(host);

    expect(cycles).toBe(42);
    expect(proof.version).toBe(LEANVM_TX_PROOF_VERSION);
    expect(proof.sizeClass).toBe(1);
    expect(new Uint8Array(proof.programId)).toEqual(programId);
    expect([...proof.proof]).toEqual([3, 4, 0xaa]);
    expect(parseLeanVmStatementV1a(proof.statement)).toEqual(statement);
    expect(LeanVmTxProof.fromBuffer(proof.toBuffer()).equals(proof)).toBe(true);
  });

  it('loads the size-class build and proves with zero knowledge in the class', async () => {
    const calls = { load: [] as unknown[], prove: [] as unknown[] };
    const host: ZkVmTxHostSession = { call: () => [3n, 4n], statement: () => statement };
    const prover = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32), calls), {
      program: 'tx.py',
      sizeClass: 1,
      minLog: 13,
      logInvRate: 1,
    });
    await prover.prove(host);
    expect(calls.load).toEqual([{ minLog: 13, classed: true }]);
    expect(calls.prove).toEqual([{ logInvRate: 1, zk: true, sizeClass: 1 }]);
  });

  it('size class 0 is an unclassed plain proof of the plain build', async () => {
    const calls = { load: [] as unknown[], prove: [] as unknown[] };
    const host: ZkVmTxHostSession = { call: () => [3n, 4n], statement: () => statement };
    const prover = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32), calls), { program: 'tx.py', sizeClass: 0 });
    const { proof } = await prover.prove(host);
    expect(calls.load).toEqual([{ minLog: 0, classed: false }]);
    expect(calls.prove).toEqual([{ logInvRate: undefined }]);
    expect(proof.sizeClass).toBe(0);
  });

  it('runs a session prefetch before the proved execute, which the session then answers from it', async () => {
    let prefetched: bigint[] | undefined;
    const host: ZkVmTxHostSession = {
      statement: () => statement,
      prepare: run => {
        // the prefetch run sees a miss marker; the session then holds the fetched reply
        run({ call: () => [0n, 0n] });
        prefetched = [5n, 6n];
        return Promise.resolve();
      },
      call: () => {
        if (!prefetched) {
          throw new Error('not prefetched');
        }
        return prefetched;
      },
    };
    const prover = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32)), { program: 'tx.py', sizeClass: 0 });
    const { proof } = await prover.prove(host);
    expect([...proof.proof]).toEqual([5, 6, 0xaa]);
  });
});

const BN254_R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const HEADER = times(25, i => BigInt(i + 1));

/** Kernel tail public inputs of a private-only tx with a nullifier, a note hash and a 3-field log. */
function kernelFixture(): PrivateKernelTailCircuitPublicInputs {
  const data = PrivateKernelTailCircuitPublicInputs.empty();
  const end = data.forRollup!.end;
  end.nullifiers[0] = new Fr(21n);
  end.noteHashes[0] = new Fr(BN254_R - 1n);
  const base = PrivateLog.empty().fields;
  end.privateLogs[0] = new PrivateLog(base.map((f, j) => (j < 3 ? new Fr(7n + BigInt(j)) : f)) as typeof base, 3);
  data.expirationTimestamp = 1_800_000_000n;
  return data;
}

describe('ZkVmPackageTxProver statement versions', () => {
  const v3Host = (header = HEADER): ZkVmTxHostSession => ({
    call: () => [3n, 4n],
    statementV3: () => ({ publicInputs: kernelFixture(), header }),
  });

  it('v3: proves with D of the v3 statement built from the kernel, which the node parser and matcher accept', async () => {
    // The fake zkVM only takes the public input it gets, so check it against D of the bytes the proof carries.
    let publicInput: [bigint, bigint] | undefined;
    const zkvm = fakeZkVm(new Uint8Array(32), undefined, [0n, 0n]);
    zkvm.execute = (_p, pi, host) => {
      publicInput = pi;
      return { tape: Uint8Array.from(host.call('get_note', [1n], 2).map(Number)), cycles: 7 };
    };
    const prover = new ZkVmPackageTxProver(zkvm, { program: 'tx.py', sizeClass: 1, statementVersion: 'v3' });

    const { proof, proved } = await prover.prove(v3Host());

    expect(isLeanVmStatementV3(proof.statement)).toBe(true);
    expect(publicInput).toEqual(leanVmPublicInput(toBigIntLE(leanVmStatementV3Digest(proof.statement).D)));
    expect(proved.version).toBe('v3');
    const parsed = parseLeanVmStatementV3(proof.statement);
    expect(parsed.header).toEqual(HEADER);
    expect(statementV3MatchesKernel(parsed, kernelFixture())).toEqual([]);
    expect(LeanVmTxProof.fromBuffer(proof.toBuffer()).equals(proof)).toBe(true);
  });

  describe('v3 key set from the protocol hash scheme', () => {
    afterEach(() => setProtocolHashScheme(undefined));
    const vmStatement = Buffer.from(VM_FR1.statement, 'hex');

    it("under pq1fr the PXE's D of the VM's statement is the VM's D (fr1 keys)", () => {
      setProtocolHashScheme('pq1fr');
      expect(zkVmStatementV3Digest(vmStatement).toString('hex')).toBe(VM_FR1.D);
      expect(VM_FR1.D).toBe('8ea2fb2538d9e2a8c1f70377c6889b7d440207ae166f31e830490334095d81ef');
    });

    it('under the default scheme D is unchanged (v1 keys)', () => {
      expect(zkVmStatementV3Digest(vmStatement).toString('hex')).toBe(VM_FR1.D_v1_keys);
      expect(zkVmStatementV3Digest(vmStatement)).toEqual(leanVmStatementV3Digest(vmStatement).D);
    });

    it('an explicit key set overrides the scheme', () => {
      setProtocolHashScheme('pq1fr');
      expect(zkVmStatementV3Digest(vmStatement, 'v1').toString('hex')).toBe(VM_FR1.D_v1_keys);
      setProtocolHashScheme('poseidon2');
      expect(zkVmStatementV3Digest(vmStatement, 'fr1').toString('hex')).toBe(VM_FR1.D);
    });

    it('under pq1fr the prover commits to D with the fr1 keys', async () => {
      setProtocolHashScheme('pq1fr');
      let publicInput: [bigint, bigint] | undefined;
      const zkvm = fakeZkVm(new Uint8Array(32), undefined, [0n, 0n]);
      zkvm.execute = (_p, pi, host) => {
        publicInput = pi;
        return { tape: Uint8Array.from(host.call('get_note', [1n], 2).map(Number)), cycles: 7 };
      };
      const prover = new ZkVmPackageTxProver(zkvm, { program: 'tx.py', sizeClass: 1, statementVersion: 'v3' });
      const { proof } = await prover.prove(v3Host());
      const fr1 = leanVmStatementV3Digest(proof.statement, LEANVM_KEY_PREFIX_FR1).D;
      expect(publicInput).toEqual(leanVmPublicInput(toBigIntLE(fr1)));
      expect(fr1).not.toEqual(leanVmStatementV3Digest(proof.statement).D);
    });
  });

  it('v3: proveTxWithZkVm returns the host kernel public inputs, which match the proven statement', async () => {
    // The vk tree needs the protocol circuits' noir artifacts; the v3 path does not read it.
    jest.unstable_mockModule('@aztec-labs/noir-protocol-circuits-types/vk-tree', () => ({
      getVKTreeRoot: () => {
        throw new Error('v3 does not read the vk tree');
      },
    }));
    const { proveTxWithZkVm } = await import('./prove_tx_zkvm.js');
    const zkvm = fakeZkVm(new Uint8Array(32));
    zkvm.execute = (_p, _pi, host) => ({
      tape: Uint8Array.from(host.call('get_note', [1n], 2).map(Number)),
      cycles: 7,
    });
    const prover = new ZkVmPackageTxProver(zkvm, { program: 'tx.py', sizeClass: 1, statementVersion: 'v3' });
    const out = await proveTxWithZkVm(
      { prover, hostFactory: { open: () => Promise.resolve(v3Host()) } },
      {
        txRequest: {} as TxExecutionRequest,
        privateExecutionResult: {} as PrivateExecutionResult,
        anchorBlockHeader: {} as BlockHeader,
      },
    );
    expect(out.publicInputs.toBuffer()).toEqual(kernelFixture().toBuffer());
    expect(out.stubbed).toEqual([]);
    expect(out.reduced).toEqual([]);
    expect(statementV3MatchesKernel(parseLeanVmStatementV3(out.proof.statement), out.publicInputs)).toEqual([]);
  });

  it('v3: refuses a header Field at or above r before executing', async () => {
    const zkvm = fakeZkVm(new Uint8Array(32));
    zkvm.execute = () => {
      throw new Error('must not execute');
    };
    const prover = new ZkVmPackageTxProver(zkvm, { program: 'tx.py', sizeClass: 1, statementVersion: 'v3' });
    const header = [...HEADER];
    header[0] = BN254_R;
    await expect(prover.prove(v3Host(header))).rejects.toThrow('non-canonical Field');
  });

  it('v3 needs a host session with statementV3, v1a one with statement', async () => {
    const v1aOnly: ZkVmTxHostSession = { call: () => [3n, 4n], statement: () => statement };
    const v3 = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32)), {
      program: 'tx.py',
      sizeClass: 1,
      statementVersion: 'v3',
    });
    await expect(v3.prove(v1aOnly)).rejects.toThrow('statementV3');
    const v1a = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32)), { program: 'tx.py', sizeClass: 1 });
    await expect(v1a.prove(v3Host())).rejects.toThrow('statement()');
  });

  it('v1a stays the default and proves the v1a statement', async () => {
    const prover = new ZkVmPackageTxProver(fakeZkVm(new Uint8Array(32)), { program: 'tx.py', sizeClass: 1 });
    const { proof, proved } = await prover.prove({ call: () => [3n, 4n], statement: () => statement });
    expect(proved).toEqual({ version: 'v1a', statement });
    expect(isLeanVmStatementV3(proof.statement)).toBe(false);
    expect(parseLeanVmStatementV1a(proof.statement)).toEqual(statement);
  });
});
