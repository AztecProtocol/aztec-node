// Compiled-call mode (PXE_ZKVM_MODE=compiled-call). The vector is the compiled aztec-nr Token.transfer (pq1-fr rev 4,
// noir2lean N2L_DEC=0) simulated by `noir2lean exec`: its 840 return_data fields, and the public input m[0..2] the
// emitted program announced and its leanVM proof verified under. The expected digests were computed independently,
// with the official `blake3` package and leanVM-bake aztec_tx/b3.py (docs/integration/p3-e2e/w3c-compiled-call.md).
//
// Gated real run: W3C_COMPILED_CALL_DIR=<dir with token.json (the pq1 Token artifact) and transfer.gz (the witness
// stack)>, W3C_NOIR2LEAN=<noir2lean>, W3C_PROVER=<w3c_prove>, optional W3C_PROVER_THREADS.
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { FunctionSelector } from '@aztec-labs/stdlib/abi';
import { PrivateCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { PrivateCallExecutionResult, PrivateExecutionResult } from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import {
  CompiledCallBindingError,
  type LoweredCall,
  type ZkVmCompiledCallModule,
  ZkVmCompiledCallOnlyError,
  acirPublicDigest,
  acirPublicInputOfPcpi,
  findCompiledCall,
  proveCompiledCall,
} from './compiled_call.js';

const fixture = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'w3c_transfer_pcpi.json'), 'utf8'),
) as {
  n: number;
  nonzero: Record<string, string>;
  m_lo: string;
  m_hi: string;
  tamper_args_hash: { index: number; m_lo: string; m_hi: string };
};

const fields = (): Fr[] => {
  const out = times(fixture.n, () => Fr.ZERO);
  for (const [i, v] of Object.entries(fixture.nonzero)) {
    out[Number(i)] = new Fr(BigInt(v));
  }
  return out;
};
const honest: [bigint, bigint] = [BigInt(fixture.m_lo), BigInt(fixture.m_hi)];

function callOf(
  pcpi: PrivateCircuitPublicInputs,
  partialWitness = new Map<number, string>(),
  acir: Buffer = Buffer.alloc(0),
) {
  return new PrivateCallExecutionResult(acir, Buffer.alloc(0), partialWitness, pcpi, [], new Map(), [], [], [], [], []);
}

/** A module whose lowering announces a fixed public input and whose verifier accepts only that input. */
function fakeModule(announced: [bigint, bigint]): ZkVmCompiledCallModule {
  return {
    lower: () => Promise.resolve({ handle: undefined, announcedPublicInput: announced, programId: new Uint8Array(32) }),
    prove: () => Promise.resolve({ proof: Uint8Array.from([1, 2, 3]), cycles: 7 }),
    verify: (_l: LoweredCall, pi) => Promise.resolve(pi[0] === announced[0] && pi[1] === announced[1]),
  };
}

describe('compiled call binding', () => {
  it('ACIR_PUBLIC digest of the simulated Token.transfer PCPI equals the proven public input', () => {
    const d = acirPublicDigest(fields());
    expect([d & ((1n << 128n) - 1n), d >> 128n]).toEqual(honest);
  });

  it('the TS PCPI layout round-trips the circuit return data', () => {
    const pcpi = PrivateCircuitPublicInputs.fromFields(fields());
    expect(pcpi.toFields()).toEqual(fields());
    expect(acirPublicInputOfPcpi(pcpi)).toEqual(honest);
  });

  it('a tampered PCPI field changes the digest', () => {
    const f = fields();
    f[fixture.tamper_args_hash.index] = f[fixture.tamper_args_hash.index].add(Fr.ONE);
    const pcpi = PrivateCircuitPublicInputs.fromFields(f);
    expect(acirPublicInputOfPcpi(pcpi)).toEqual([
      BigInt(fixture.tamper_args_hash.m_lo),
      BigInt(fixture.tamper_args_hash.m_hi),
    ]);
    expect(acirPublicInputOfPcpi(pcpi)).not.toEqual(honest);
  });

  it('proves when the lowering announces the simulated PCPI digest, and verifies against it', async () => {
    const out = await proveCompiledCall(fakeModule(honest), callOf(PrivateCircuitPublicInputs.fromFields(fields())), {
      verifyAfterProve: true,
    });
    expect(out.publicInput).toEqual(honest);
    expect(out.verified).toBe(true);
    expect(out.pcpiFields).toBe(fixture.n);
  });

  it('refuses before proving when the simulated PCPI is not what the program binds', async () => {
    const f = fields();
    f[fixture.tamper_args_hash.index] = f[fixture.tamper_args_hash.index].add(Fr.ONE);
    await expect(
      proveCompiledCall(fakeModule(honest), callOf(PrivateCircuitPublicInputs.fromFields(f))),
    ).rejects.toBeInstanceOf(CompiledCallBindingError);
  });

  it('finds the target call by selector among nested calls', () => {
    const pcpi = PrivateCircuitPublicInputs.fromFields(fields());
    const entry = callOf(PrivateCircuitPublicInputs.empty());
    entry.nestedExecutionResults.push(callOf(pcpi));
    const result = new PrivateExecutionResult(entry, Fr.ZERO, []);
    expect(findCompiledCall(result, { selector: pcpi.callContext.functionSelector })?.publicInputs).toBe(pcpi);
    expect(findCompiledCall(result, { selector: FunctionSelector.fromField(new Fr(1n)) })).toBeUndefined();
  });

  it('compiled-call-only backend proves the call and stops with the result', async () => {
    jest.unstable_mockModule('@aztec-labs/noir-protocol-circuits-types/vk-tree', () => ({
      getVKTreeRoot: () => new Fr(0x7e57n),
    }));
    const { createZkVmBackend } = await import('./create_zkvm_backend.js');
    const { proveTxWithZkVm } = await import('./prove_tx_zkvm.js');
    const pcpi = PrivateCircuitPublicInputs.fromFields(fields());
    const backend = await createZkVmBackend(
      {
        proverBackend: 'zkvm',
        zkvmMode: 'compiled-call',
        zkvmCompiledCallSelector: pcpi.callContext.functionSelector.toString(),
        zkvmVerifyAfterProve: true,
      },
      { compiledCall: fakeModule(honest), hostFactory: { open: () => Promise.reject(new Error('unused')) } },
      undefined,
      createLogger('pxe:zkvm:test'),
    );
    const result = new PrivateExecutionResult(callOf(pcpi), Fr.ZERO, []);
    const err = await proveTxWithZkVm(backend!, {
      txRequest: undefined as never,
      privateExecutionResult: result,
      anchorBlockHeader: undefined as never,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ZkVmCompiledCallOnlyError);
    expect((err as ZkVmCompiledCallOnlyError).result.publicInput).toEqual(honest);
  });
});

const DIR = process.env.W3C_COMPILED_CALL_DIR;

(DIR ? describe : describe.skip)('compiled call, real noir2lean + leanVM proof', () => {
  jest.setTimeout(600_000);

  it('lowers the simulated Token.transfer witness, binds its PCPI, proves and verifies', async () => {
    const { decompressWitnessStack } = await import('@aztec-foundation/noir-acvm_js');
    const { Noir2LeanCliModule } = await import('./compiled_call_cli.js');
    // The simulator's own extraction (witness indices after the arguments -> PrivateCircuitPublicInputs.fromFields).
    // Its oracle callback module needs generated protocol artifacts this checkout lacks, and is not used by it.
    jest.unstable_mockModule('../contract_function_simulator/oracle/acir_callback.js', () => ({
      buildACIRCallback: () => ({}),
    }));
    const { extractPrivateCircuitPublicInputs } = await import(
      '../contract_function_simulator/oracle/private_execution.js'
    );
    const { loadContractArtifact } = await import('@aztec-labs/stdlib/abi');
    const raw = JSON.parse(readFileSync(join(DIR!, 'token.json'), 'utf8'));
    // Only the private function: the untranspiled artifact's public bytecode is refused by the artifact loader.
    raw.functions = raw.functions.filter((f: { name: string }) => f.name.endsWith('__transfer'));
    raw.transpiled = true;
    const fn = loadContractArtifact(raw).functions.find(f => f.name.endsWith('transfer'))!;
    const stack = decompressWitnessStack(readFileSync(join(DIR!, 'transfer.gz')));
    const partialWitness = stack.find(s => s.index === 0)!.witness;
    const pcpi = extractPrivateCircuitPublicInputs(fn, partialWitness);
    expect(acirPublicInputOfPcpi(pcpi)).toEqual(honest);

    const module = new Noir2LeanCliModule({
      noir2lean: process.env.W3C_NOIR2LEAN!,
      prover: process.env.W3C_PROVER!,
      workDir: mkdtempSync(join(tmpdir(), 'w3c-')),
      proverEnv: { BAKE_FP: '1', THREADS: process.env.W3C_PROVER_THREADS ?? '8' },
    });
    const call = callOf(pcpi, partialWitness, fn.bytecode);
    const out = await proveCompiledCall(module, call, { verifyAfterProve: true });
    expect(out.verified).toBe(true);
    expect(out.publicInput).toEqual(honest);
    const lowered = await module.lower(call);
    const tampered: [bigint, bigint] = [honest[0] ^ 1n, honest[1]];
    expect(await module.verify(lowered, tampered, out.proof)).toBe(false);

    const f = pcpi.toFields();
    f[fixture.tamper_args_hash.index] = f[fixture.tamper_args_hash.index].add(Fr.ONE);
    await expect(
      proveCompiledCall(module, callOf(PrivateCircuitPublicInputs.fromFields(f), partialWitness, call.acir)),
    ).rejects.toBeInstanceOf(CompiledCallBindingError);
    // eslint-disable-next-line no-console
    console.log(
      JSON.stringify({
        programId: out.programId ? Buffer.from(out.programId).toString('hex') : undefined,
        cycles: out.cycles,
        proofBytes: out.proof.length,
        publicInput: out.publicInput.map(String),
        timingsMs: out.timings,
      }),
    );
  });
});
