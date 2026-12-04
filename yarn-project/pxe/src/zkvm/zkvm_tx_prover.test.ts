import {
  LEANVM_TX_PROOF_VERSION,
  type LeanVmStatementV1a,
  LeanVmTxProof,
  encodeLeanVmStatementV1a,
  leanVmPublicInput,
  leanVmStatementDigest,
  parseLeanVmStatementV1a,
} from '@aztec-labs/stdlib/proofs';

import { type ZkVmModule, ZkVmPackageTxProver, type ZkVmTxHostSession } from './zkvm_tx_prover.js';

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

/** A fake zkVM that accepts only the public input matching the host's statement, like the guest's final check. */
function fakeZkVm(programId: Uint8Array): ZkVmModule {
  const expected = leanVmPublicInput(leanVmStatementDigest(encodeLeanVmStatementV1a(statement)).D);
  return {
    loadProgram: () => Promise.resolve({ programId }),
    execute: (_p, publicInput, host) => {
      if (publicInput[0] !== expected[0] || publicInput[1] !== expected[1]) {
        throw new Error('public input mismatch');
      }
      const reply = host.call('get_note', [1n], 2);
      return { tape: Uint8Array.from(reply.map(Number)), cycles: 42 };
    },
    prove: (_p, tape) => Promise.resolve(Uint8Array.from([...tape, 0xaa])),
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
});
