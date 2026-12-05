import { blake3, blake3Keyed } from '@aztec-labs/foundation/crypto/blake3';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import type { FunctionSelector } from '@aztec-labs/stdlib/abi';
import type { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import type { PrivateCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { leanVmPublicInput } from '@aztec-labs/stdlib/proofs';
import type { PrivateCallExecutionResult, PrivateExecutionResult } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';

import type { ZkVmCell } from './zkvm_tx_prover.js';

/*
 * W3c interim step (leanVM-bake docs/integration/p3-e2e/w3c-compiled-call.md): prove ONE compiled private call (the
 * Noir->leanVM compiler's program for an aztec-nr function, e.g. Token.transfer) and check, PXE-side, that the proof's
 * public input is the digest of the PCPI the simulation produced for that call. The node cannot accept this proof (it
 * takes a v1a statement digest D); this is a client-side binding check until the PCPI -> v1a adapter exists.
 */

/** pq1-fr key prefix (leanVM-bake hash/s2-pq1fr aztec_state/pq1fr/SPEC.md): K_D = BLAKE3("aztec-pq/fr1/" || D). */
export const PQ1FR_KEY_PREFIX = 'aztec-pq/fr1/';
/** The domain noir2lean hashes a function's public data under (noir2lean `bind_public`). Not a SPEC.md domain yet. */
export const ACIR_PUBLIC_DOMAIN = 'ACIR_PUBLIC';
/** K_ACIR_PUBLIC = BLAKE3("aztec-pq/fr1/ACIR_PUBLIC"). */
export const ACIR_PUBLIC_KEY = blake3(Buffer.from(PQ1FR_KEY_PREFIX + ACIR_PUBLIC_DOMAIN, 'ascii'));

function fromLe(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(b[i]);
  }
  return v;
}

/**
 * The compiled call's public data digest: BLAKE3.keyed_hash(K_ACIR_PUBLIC, LE32(x_1) || .. || LE32(x_n)), UNtruncated
 * (no T253), read as a little-endian 256-bit integer. For an aztec-nr private function the public data is exactly the
 * return_data databus block, i.e. the PCPI fields in serialization order (no public parameters, no return values, no
 * call data in rc.5 Token).
 */
export function acirPublicDigest(fields: Fr[]): bigint {
  if (fields.length === 0) {
    throw new Error('ACIR_PUBLIC digest of no fields: noir2lean announces public input 0 then');
  }
  const msg = Buffer.concat(fields.map(f => Buffer.from(f.toBuffer()).reverse()));
  return fromLe(blake3Keyed(ACIR_PUBLIC_KEY, msg));
}

/** The compiled program's public input m[0..2] = (digest mod 2^128, digest >> 128) for a call's PCPI. */
export function acirPublicInputOfPcpi(pcpi: PrivateCircuitPublicInputs): [ZkVmCell, ZkVmCell] {
  return leanVmPublicInput(acirPublicDigest(pcpi.toFields()));
}

/** The private call a compiled-call proof covers. */
export type CompiledCallTarget = {
  /** Function selector of the call (`transfer((Field),u128)` for Token.transfer). */
  selector: FunctionSelector;
  /** Contract the call runs in; any contract when omitted. */
  contractAddress?: AztecAddress;
};

/** The parts of a simulated private call a compiled-call proof needs. */
export type CompiledCallInput = Pick<PrivateCallExecutionResult, 'acir' | 'partialWitness' | 'publicInputs'>;

/** Finds the (first, depth-first in execution order) call of `result` matching `target`. */
export function findCompiledCall(
  result: PrivateExecutionResult,
  target: CompiledCallTarget,
): PrivateCallExecutionResult | undefined {
  const visit = (c: PrivateCallExecutionResult): PrivateCallExecutionResult | undefined => {
    const ctx = c.publicInputs.callContext;
    if (
      ctx.functionSelector.equals(target.selector) &&
      (target.contractAddress === undefined || ctx.contractAddress.equals(target.contractAddress))
    ) {
      return c;
    }
    for (const n of c.nestedExecutionResults) {
      const hit = visit(n);
      if (hit) {
        return hit;
      }
    }
    return undefined;
  };
  return visit(result.entrypoint);
}

/** A compiled call lowered to the zkVM: the program, its witness, and the public input the lowering announces. */
export type LoweredCall = {
  /** Program id (BLAKE3 Fiat-Shamir IV of the bytecode), when the module reports it. */
  programId?: Uint8Array;
  /** Opaque handle the module proves from (e.g. a work directory holding the zkDSL source and witness). */
  handle: unknown;
  /** The public input m[0..2] the lowering computed from the witness's return data. */
  announcedPublicInput: [ZkVmCell, ZkVmCell];
  cycles?: number;
};

/**
 * Lowers and proves one compiled call. Implementations: `Noir2LeanCliModule` (server: noir2lean emit + the leanVM
 * prover CLI); a zkvm-js binding later. The oracle replies are already in the call's partial witness (the simulation
 * answered them through the PXE oracles), so lowering needs only the ACIR and the witness.
 */
export interface ZkVmCompiledCallModule {
  lower(call: Pick<CompiledCallInput, 'acir' | 'partialWitness'>): Promise<LoweredCall>;
  prove(lowered: LoweredCall, opts?: { logInvRate?: number }): Promise<{ proof: Uint8Array; cycles?: number }>;
  /** Verifies `proof` of the lowered program against `publicInput` (the PXE's expected value, not the announced one). */
  verify(lowered: LoweredCall, publicInput: [ZkVmCell, ZkVmCell], proof: Uint8Array): Promise<boolean>;
}

/** The PCPI of the simulation and the compiled program's public input disagree: the proof would not bind the call. */
export class CompiledCallBindingError extends Error {
  constructor(
    public readonly expected: [ZkVmCell, ZkVmCell],
    public readonly announced: [ZkVmCell, ZkVmCell],
  ) {
    super(
      `compiled call public input (${announced[0]}, ${announced[1]}) != ACIR_PUBLIC digest of the simulated PCPI ` +
        `(${expected[0]}, ${expected[1]})`,
    );
    this.name = 'CompiledCallBindingError';
  }
}

/** Output of {@link proveCompiledCall}. */
export type CompiledCallProofOutput = {
  proof: Uint8Array;
  programId?: Uint8Array;
  /** m[0..2]: the ACIR_PUBLIC digest of the simulated PCPI, checked equal to what the lowering announced. */
  publicInput: [ZkVmCell, ZkVmCell];
  pcpiFields: number;
  cycles?: number;
  verified?: boolean;
  timings: { lower: number; prove: number; verify?: number };
};

/**
 * Proves one compiled call and checks its binding PXE-side: the public input the lowering announces must equal the
 * ACIR_PUBLIC digest of the PCPI the simulation extracted for that call (checked before proving), and with
 * `verifyAfterProve` the proof must verify against that expected value.
 */
export async function proveCompiledCall(
  module: ZkVmCompiledCallModule,
  call: CompiledCallInput,
  opts: { logInvRate?: number; verifyAfterProve?: boolean } = {},
  log: Logger = createLogger('pxe:zkvm:compiled-call'),
): Promise<CompiledCallProofOutput> {
  const fields = call.publicInputs.toFields();
  const expected = leanVmPublicInput(acirPublicDigest(fields));

  const lowerTimer = new Timer();
  const lowered = await module.lower(call);
  const lower = lowerTimer.ms();
  const [a0, a1] = lowered.announcedPublicInput;
  if (a0 !== expected[0] || a1 !== expected[1]) {
    throw new CompiledCallBindingError(expected, lowered.announcedPublicInput);
  }

  const proveTimer = new Timer();
  const { proof, cycles } = await module.prove(lowered, { logInvRate: opts.logInvRate });
  const prove = proveTimer.ms();

  let verify: number | undefined;
  let verified: boolean | undefined;
  if (opts.verifyAfterProve) {
    const verifyTimer = new Timer();
    verified = await module.verify(lowered, expected, proof);
    verify = verifyTimer.ms();
    if (!verified) {
      throw new Error('compiled call proof failed verification against the simulated PCPI digest');
    }
  }
  log.debug('compiled call proved', { pcpiFields: fields.length, cycles, lower, prove, verify, bytes: proof.length });
  return {
    proof,
    programId: lowered.programId,
    publicInput: expected,
    pcpiFields: fields.length,
    cycles: cycles ?? lowered.cycles,
    verified,
    timings: { lower, prove, verify },
  };
}

/** Settings of the compiled-call mode (`PXE_ZKVM_MODE=compiled-call`). */
export type ZkVmCompiledCallBackend = {
  module: ZkVmCompiledCallModule;
  target: CompiledCallTarget;
  logInvRate?: number;
  verifyAfterProve?: boolean;
  /** No tx program is configured: after the compiled call is proved and checked, proving the tx stops there. */
  only: boolean;
};

/** Thrown in compiled-call-only mode after the call is proved: the node takes only a v1a tx proof. */
export class ZkVmCompiledCallOnlyError extends Error {
  constructor(public readonly result: CompiledCallProofOutput) {
    super(
      'zkVM compiled-call mode proved and bound the call PXE-side, but no tx program is configured: a node accepts ' +
        'only a v1a tx proof (needs the PCPI -> v1a adapter)',
    );
    this.name = 'ZkVmCompiledCallOnlyError';
  }
}

/** Runs the compiled-call proof of `result`'s target call, with the PXE-side binding check. */
export async function proveCompiledCallOfTx(
  backend: ZkVmCompiledCallBackend,
  result: PrivateExecutionResult,
): Promise<CompiledCallProofOutput> {
  const call = findCompiledCall(result, backend.target);
  if (!call) {
    throw new Error(`compiled-call mode: the tx has no call to selector ${backend.target.selector}`);
  }
  return await proveCompiledCall(backend.module, call, {
    logInvRate: backend.logInvRate,
    verifyAfterProve: backend.verifyAfterProve,
  });
}
