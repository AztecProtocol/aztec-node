import { compressWitnessStack } from '@aztec-foundation/noir-acvm_js';

import {
  MAX_CONTRACT_CLASS_LOGS_PER_TX,
  MAX_L2_TO_L1_MSGS_PER_TX,
  MAX_NOTE_HASHES_PER_TX,
  MAX_NULLIFIERS_PER_TX,
  MAX_PRIVATE_LOGS_PER_TX,
  PRIVATE_LOG_SIZE_IN_FIELDS,
} from '@aztec-labs/constants';
import { makeTuple } from '@aztec-labs/foundation/array';
import { times, unique } from '@aztec-labs/foundation/collection';
import { blake3, blake3Keyed } from '@aztec-labs/foundation/crypto/blake3';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { Gas } from '@aztec-labs/stdlib/gas';
import {
  computeNoteHashNonce,
  computeSiloedPrivateLogFirstField,
  computeUniqueNoteHash,
  siloNoteHash,
  siloNullifier,
} from '@aztec-labs/stdlib/hash';
import {
  PartialPrivateTailPublicInputsForRollup,
  PrivateKernelTailCircuitPublicInputs,
  PrivateToRollupAccumulatedData,
  ScopedLogHash,
} from '@aztec-labs/stdlib/kernel';
import { PrivateLog } from '@aztec-labs/stdlib/logs';
import { ScopedL2ToL1Message } from '@aztec-labs/stdlib/messaging';
import {
  LEANVM_TX_PROOF_VERSION,
  type LeanVmStatementV1a,
  LeanVmTxProof,
  encodeLeanVmStatementV1a,
  leanVmPublicInput,
  leanVmStatementDigest,
  leanVmStatementFromKernel,
  parseLeanVmStatementV1a,
  statementMatchesKernel,
} from '@aztec-labs/stdlib/proofs';
import {
  type PrivateCallExecutionResult,
  type PrivateExecutionResult,
  TxConstantData,
  type TxExecutionRequest,
} from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';

import type { ZkVmCell, ZkVmModule } from './zkvm_tx_prover.js';

/* eslint-disable camelcase -- tx.json / tx_out.json keys are the compiler's interchange format */
/*
 * `PXE_ZKVM_MODE=compiled-tx` (W3d): the tx proof is the Noir->leanVM compiler's composed program of the tx's own
 * private calls (noir2lean `compose`: every call's ACIR frame in one program, the kernel checks and the PCPI -> v1a
 * statement adapter in `main`). The PXE hands the compiler its simulation (`PrivateExecutionResult`) in the compiler's
 * `tx` interchange: tx.json (the tx and its world, for the record), and `tx_out.json` + one WitnessStack per call, which
 * is what `noir2lean tx` writes after its own simulation. Here every witness is the PXE's ACVM witness, so the proof
 * is about the tx the PXE simulated, not a re-simulation against mock oracles. The PXE then builds its own v1a
 * statement from the same simulation (a kernel tail map, then the S1 map `leanVmStatementFromKernel`) and refuses to
 * prove unless the composed program commits to exactly those bytes.
 */

/** A function of a compiler-format (nargo or bb aztec_process) contract artifact. */
export type NargoFunction = {
  name: string;
  is_unconstrained?: boolean;
  abi: { parameters: { name: string; type: AbiType }[]; return_type: { abi_type: AbiType } | null };
  bytecode: string;
};

/** A compiler-format contract artifact file, as noir2lean reads it. */
export type CompiledTxArtifact = { path: string; json: { name: string; functions: NargoFunction[] } };

/** A Noir ABI type (the subset aztec-nr private functions use). */
export type AbiType = {
  kind: string;
  length?: number;
  type?: AbiType;
  fields?: ({ name: string; type: AbiType } | AbiType)[];
};

/** One private call of the tx, in the compiler's call order (start order: a caller before its callees). */
export type CompiledTxCall = {
  idx: number;
  parent?: number;
  result: PrivateCallExecutionResult;
  artifact: CompiledTxArtifact;
  fn: NargoFunction;
  /** `<artifact name>.<function name>`. */
  label: string;
  /** Left out of the composed program (no frame; its effects are not in the statement). */
  stubbed: boolean;
  /** Flattened ABI names of the PCPI (the function's return type), noir2lean's `flat_names` order. */
  pcpiNames: string[];
  /** The PCPI as the call's witness holds it (witnesses after the parameters). */
  pcpiValues: Fr[];
  /** Number of witness cells of the parameters (`inputs` + the function's arguments). */
  nParams: number;
  nCtxInputs: number;
};

/** Thrown when the composed program's statement differs from the one the PXE builds from its simulation. */
export class CompiledTxStatementMismatchError extends Error {
  constructor(
    message: string,
    public readonly pxeStatement: Buffer,
    public readonly composedStatement: Buffer,
    public readonly fields: string[],
  ) {
    super(message);
    this.name = 'CompiledTxStatementMismatchError';
  }
}

const nameKey = (f: Fr | AztecAddress) => f.toString();

/** noir2lean `flat_names`: the field names of an ABI type, flattened in Noir's ABI order. */
export function abiFlatNames(t: AbiType, path: string, out: string[] = []): string[] {
  switch (t.kind) {
    case 'struct':
      for (const f of t.fields ?? []) {
        if ('name' in f) {
          abiFlatNames(f.type, path ? `${path}.${f.name}` : f.name, out);
        }
      }
      break;
    case 'array':
      for (let i = 0; i < t.length!; i++) {
        abiFlatNames(t.type!, `${path}[${i}]`, out);
      }
      break;
    case 'tuple':
      (t.fields ?? []).forEach((f, i) => abiFlatNames('name' in f ? f.type : f, `${path}.${i}`, out));
      break;
    case 'string':
      for (let i = 0; i < t.length!; i++) {
        out.push(`${path}[${i}]`);
      }
      break;
    default:
      out.push(path);
  }
  return out;
}

/** The JSON value of an ABI type read from flattened fields (the inverse of noir2lean's `encode`). */
function abiUnflatten(t: AbiType, fields: Fr[], at: { i: number }): unknown {
  switch (t.kind) {
    case 'struct':
      return Object.fromEntries(
        (t.fields ?? []).flatMap(f => ('name' in f ? [[f.name, abiUnflatten(f.type, fields, at)]] : [])),
      );
    case 'array':
      return times(t.length!, () => abiUnflatten(t.type!, fields, at));
    case 'tuple':
      return (t.fields ?? []).map(f => abiUnflatten('name' in f ? f.type : f, fields, at));
    case 'string':
      return times(t.length!, () => fields[at.i++].toString());
    case 'boolean':
      return !fields[at.i++].isZero();
    case 'integer':
      return fields[at.i++].toBigInt().toString();
    default:
      return fields[at.i++].toString();
  }
}

function bytecodeOf(f: NargoFunction): Buffer {
  return Buffer.from(f.bytecode, 'base64');
}

/**
 * The tx's private calls in the compiler's order, each matched to the artifact function whose bytecode the PXE
 * executed (so noir2lean lowers exactly that ACIR). `stub` lists `<artifact name>.<function name>` labels to leave out
 * of the composed program (and, with them, their callees).
 */
export function planCompiledTx(
  per: PrivateExecutionResult,
  artifacts: CompiledTxArtifact[],
  stub: string[] = [],
): CompiledTxCall[] {
  const calls: CompiledTxCall[] = [];
  const visit = (result: PrivateCallExecutionResult, parent: number | undefined, parentStubbed: boolean) => {
    const idx = calls.length;
    const acir = Buffer.from(result.acir);
    let found: { artifact: CompiledTxArtifact; fn: NargoFunction } | undefined;
    for (const artifact of artifacts) {
      const fn = artifact.json.functions.find(f => !f.is_unconstrained && bytecodeOf(f).equals(acir));
      if (fn) {
        found = { artifact, fn };
        break;
      }
    }
    if (!found) {
      const { contractAddress, functionSelector } = result.publicInputs.callContext;
      throw new Error(
        `compiled-tx: no configured artifact has the bytecode of call ${idx} (${contractAddress}:${functionSelector})`,
      );
    }
    const { artifact, fn } = found;
    // noir2lean finds the function by name suffix: it must not be ambiguous.
    const same = artifact.json.functions.filter(f => !f.is_unconstrained && f.name.endsWith(fn.name));
    if (same.length !== 1) {
      throw new Error(
        `compiled-tx: ${artifact.path}: function name ${fn.name} is a suffix of ${same.length} functions`,
      );
    }
    const params = fn.abi.parameters;
    if (params[0]?.name !== 'inputs' || !fn.abi.return_type) {
      throw new Error(`compiled-tx: ${artifact.path} ${fn.name} is not an aztec-nr private function`);
    }
    const nCtxInputs = abiFlatNames(params[0].type, 'inputs').length;
    const nParams = params.reduce((n, p) => n + abiFlatNames(p.type, p.name).length, 0);
    const pcpiNames = abiFlatNames(fn.abi.return_type.abi_type, '');
    const pcpiValues = pcpiNames.map((_, k) => {
      const w = result.partialWitness.get(nParams + k);
      if (w === undefined) {
        throw new Error(`compiled-tx: call ${idx} witness has no PCPI cell ${k}`);
      }
      return Fr.fromString(w);
    });
    const fromPi = result.publicInputs.toFields();
    if (fromPi.length !== pcpiValues.length || fromPi.some((f, k) => !f.equals(pcpiValues[k]))) {
      throw new Error(`compiled-tx: call ${idx}: the PCPI in the witness differs from the simulation's publicInputs`);
    }
    const label = `${artifact.json.name}.${fn.name.replace(/^__aztec_nr_internals__/, '')}`;
    const stubbed = parentStubbed || stub.includes(label);
    calls.push({ idx, parent, result, artifact, fn, label, stubbed, pcpiNames, pcpiValues, nParams, nCtxInputs });
    for (const nested of result.nestedExecutionResults) {
      visit(nested, idx, stubbed);
    }
  };
  visit(per.entrypoint, undefined, false);
  if (calls[0].stubbed) {
    throw new Error('compiled-tx: the root call cannot be stubbed');
  }
  return calls;
}

/** Call indices noir2lean's `N2L_COMPOSE_SKIP` takes: the stubbed calls whose parent is not stubbed. */
export function composeSkip(calls: CompiledTxCall[]): number[] {
  return calls.filter(c => c.stubbed && c.parent !== undefined && !calls[c.parent].stubbed).map(c => c.idx);
}

/** The compiler's `tx` interchange, as the PXE builds it from its simulation. */
export type CompiledTxInterchange = {
  /** noir2lean `tx` input: the tx and its world (record; noir2lean `compose` does not read it). */
  txJson: Record<string, unknown>;
  /** noir2lean `tx` output: the call tree, each call's flattened inputs and named PCPI. */
  txOut: { calls: Record<string, unknown>[] };
  /** `call<i>.gz`: each call's ACVM witness as a compressed WitnessStack. */
  witnesses: Uint8Array[];
};

/** Builds the compiler's interchange from the simulation (see the field mapping in leanVM-bake docs/integration/w3d.md). */
export function buildCompiledTxInterchange(
  calls: CompiledTxCall[],
  txRequest: TxExecutionRequest,
): CompiledTxInterchange {
  const txOut = calls.map(c => {
    const cc = c.result.publicInputs.callContext;
    const inputs = times(c.nParams, k => Fr.fromString(c.result.partialWitness.get(k)!));
    return {
      idx: c.idx,
      name: c.label,
      contract: nameKey(cc.contractAddress),
      fn: c.fn.name,
      artifact: c.artifact.path,
      selector: cc.functionSelector.toField().toString(),
      msg_sender: nameKey(cc.msgSender),
      is_static: cc.isStaticCall,
      start_ctr: Number(c.result.publicInputs.startSideEffectCounter.toBigInt()),
      parent: c.parent === undefined ? null : nameKey(calls[c.parent].result.publicInputs.callContext.contractAddress),
      n_ctx_inputs: c.nCtxInputs,
      inputs: inputs.map(f => f.toString()),
      pcpi: c.pcpiNames.map((n, k) => [n, c.pcpiValues[k].toString()]),
    };
  });
  const witnesses = calls.map(c => compressWitnessStack([{ index: 0, witness: c.result.partialWitness }]));

  const root = calls[0];
  const rootInputs = times(root.nParams, k => Fr.fromString(root.result.partialWitness.get(k)!));
  const at = { i: 0 };
  const ctx = abiUnflatten(root.fn.abi.parameters[0].type, rootInputs, at) as Record<string, unknown>;
  const args = Object.fromEntries(
    root.fn.abi.parameters.slice(1).map(p => [p.name, abiUnflatten(p.type, rootInputs, at)]),
  );
  const contracts: Record<string, unknown> = {};
  for (const c of calls) {
    contracts[nameKey(c.result.publicInputs.callContext.contractAddress)] = {
      artifact: c.artifact.path,
      fn: c.fn.name,
      name: c.label,
    };
  }
  const pi = (c: CompiledTxCall) => c.result.publicInputs;
  const txJson = {
    contracts,
    root: {
      contract: nameKey(pi(root).callContext.contractAddress),
      selector: pi(root).callContext.functionSelector.toField().toString(),
      msg_sender: nameKey(pi(root).callContext.msgSender),
      args,
    },
    preimages: Object.fromEntries(txRequest.argsOfCalls.map(h => [h.hash.toString(), h.values.map(v => v.toString())])),
    context: {
      anchor_block_header: ctx.anchor_block_header,
      tx_context: ctx.tx_context,
      start_side_effect_counter: String(pi(root).startSideEffectCounter.toBigInt()),
      protocol_nullifier: pi(root).protocolNullifier.toString(),
    },
    // What the simulation's oracles answered, where the PXE result records it. noir2lean's mock does not consume this
    // section (it derives randomness, tags and the signature itself), so `noir2lean tx` on this file is a record only.
    mock: {
      signing_scheme: 'p256',
      auth_witnesses: txRequest.authWitnesses.map(w => ({
        hash: w.requestHash.toString(),
        witness: w.witness.map(String),
      })),
      capsules: txRequest.capsules.map(c => ({
        contract: c.contractAddress.toString(),
        slot: c.storageSlot.toString(),
        data: c.data.map(String),
      })),
      note_hash_reads: calls.flatMap(c =>
        pi(c)
          .noteHashReadRequests.getActiveItems()
          .map(r => ({
            call: c.idx,
            contract: r.contractAddress.toString(),
            value: r.value.toString(),
            counter: r.counter,
          })),
      ),
      nullifier_reads: calls.flatMap(c =>
        pi(c)
          .nullifierReadRequests.getActiveItems()
          .map(r => ({
            call: c.idx,
            contract: r.contractAddress.toString(),
            value: r.value.toString(),
            counter: r.counter,
          })),
      ),
      sk_app_at: Object.fromEntries(
        calls
          .filter(c => pi(c).keyValidationRequestsAndSeparators.claimedLength > 0)
          .map(c => [
            nameKey(pi(c).callContext.contractAddress),
            Object.fromEntries(
              pi(c)
                .keyValidationRequestsAndSeparators.getActiveItems()
                .map(k => [k.request.pkMHash.toString(), k.request.skApp.toString()]),
            ),
          ]),
      ),
      new_notes: calls.flatMap(c =>
        c.result.newNotes.map(n => ({
          call: c.idx,
          slot: n.storageSlot.toString(),
          randomness: n.randomness.toString(),
          note: n.note.items.map(String),
        })),
      ),
      stubbed: calls.filter(c => c.stubbed).map(c => c.label),
    },
  };
  return { txJson, txOut: { calls: txOut }, witnesses };
}

/** gen.py's stand-in kernel id (`prng("pq-e2e stand-in kernel_id")`), which noir2lean compose puts in the head. */
export const COMPOSE_STANDIN_KERNEL_ID = 0xa2bed891dd4e6494ba53d388769966bd192a9f46a9905ac87c7dcd649ac22979n;

/** gen.py's L2 gas model (noir2lean kern.rs): base + per note hash + per nullifier (with the protocol one) + per log. */
const GAS = { base: 20000, noteHash: 1024, nullifier: 1024, log: 512 };

/** The 16-byte LE cells of a field, as BLAKE3 reads them in pq1-fr (`LE32`). */
const le32 = (f: Fr) => Buffer.from(f.toBuffer()).reverse();

/** gen.py's `H("BLOCK_HEADER")` anchor stand-in: keyed BLAKE3 (key BLAKE3("aztec-pq/v1/BLOCK_HEADER")), untruncated. */
export function standInAnchorHeaderHash(headerFields: Fr[]): bigint {
  const key = blake3(Buffer.from('aztec-pq/v1/BLOCK_HEADER', 'ascii'));
  const d = blake3Keyed(key, Buffer.concat(headerFields.map(le32)));
  return BigInt('0x' + Buffer.from(d).reverse().toString('hex'));
}

/**
 * The kernel tail public inputs of the composed calls (the stubbed ones left out), as the private kernels would build
 * them for a private-only tx with no squashing: side effects sorted by counter, note hashes siloed then made unique with
 * the protocol nullifier and their index, nullifiers siloed after the protocol nullifier, private log tags siloed. Gas
 * used is gen.py's model and `protocolContractsHash` the caller's, as the composed program's head has them.
 */
export async function kernelTailOfCompiledTx(
  calls: CompiledTxCall[],
  protocolContractsHash: Fr,
  vkTreeRoot: Fr,
): Promise<PrivateKernelTailCircuitPublicInputs> {
  const kept = calls.filter(c => !c.stubbed);
  const root = kept[0].result.publicInputs;
  const nh: { counter: number; contract: AztecAddress; value: Fr }[] = [];
  const nul: { counter: number; contract: AztecAddress; value: Fr }[] = [];
  const logs: { counter: number; contract: AztecAddress; log: PrivateLog }[] = [];
  let feePayer: AztecAddress | undefined;
  let expiration = 0n;
  for (const c of kept) {
    const pi = c.result.publicInputs;
    const contract = pi.callContext.contractAddress;
    if (
      pi.publicCallRequests.claimedLength ||
      pi.l2ToL1Msgs.claimedLength ||
      pi.contractClassLogsHashes.claimedLength
    ) {
      throw new Error(`compiled-tx: ${c.label} has effects v1a cannot carry`);
    }
    if (pi.isFeePayer) {
      if (feePayer) {
        throw new Error('compiled-tx: more than one fee payer');
      }
      feePayer = contract;
    }
    if (pi.expirationTimestamp !== 0n && (expiration === 0n || pi.expirationTimestamp < expiration)) {
      expiration = pi.expirationTimestamp;
    }
    nh.push(...pi.noteHashes.getActiveItems().map(n => ({ counter: n.counter, contract, value: n.value })));
    for (const n of pi.nullifiers.getActiveItems()) {
      if (!n.noteHash.isZero()) {
        throw new Error(`compiled-tx: ${c.label} nullifies a transient note (no squashing on this route)`);
      }
      nul.push({ counter: n.counter, contract, value: n.value });
    }
    logs.push(...pi.privateLogs.getActiveItems().map(l => ({ counter: l.counter, contract, log: l.log })));
  }
  if (!feePayer) {
    throw new Error('compiled-tx: no fee payer');
  }
  const byCounter = (a: { counter: number }, b: { counter: number }) => a.counter - b.counter;
  nh.sort(byCounter);
  nul.sort(byCounter);
  logs.sort(byCounter);
  const protocolNullifier = root.protocolNullifier;
  const noteHashes: Fr[] = [];
  for (const [i, n] of nh.entries()) {
    const nonce = await computeNoteHashNonce(protocolNullifier, i);
    noteHashes.push(await computeUniqueNoteHash(nonce, await siloNoteHash(n.contract, n.value)));
  }
  const nullifiers = [protocolNullifier];
  for (const n of nul) {
    nullifiers.push(await siloNullifier(n.contract, n.value));
  }
  const privateLogs: PrivateLog[] = [];
  for (const l of logs) {
    const fields = l.log.fields.slice();
    fields[0] = await computeSiloedPrivateLogFirstField(l.contract, fields[0]);
    privateLogs.push(
      new PrivateLog(
        makeTuple(PRIVATE_LOG_SIZE_IN_FIELDS, j => fields[j]),
        l.log.emittedLength,
      ),
    );
  }
  const gasL2 = GAS.base + GAS.noteHash * noteHashes.length + GAS.nullifier * nullifiers.length + GAS.log * logs.length;
  const end = new PrivateToRollupAccumulatedData(
    makeTuple(MAX_NOTE_HASHES_PER_TX, i => noteHashes[i] ?? Fr.ZERO),
    makeTuple(MAX_NULLIFIERS_PER_TX, i => nullifiers[i] ?? Fr.ZERO),
    makeTuple(MAX_L2_TO_L1_MSGS_PER_TX, ScopedL2ToL1Message.empty),
    makeTuple(MAX_PRIVATE_LOGS_PER_TX, i => privateLogs[i] ?? PrivateLog.empty()),
    makeTuple(MAX_CONTRACT_CLASS_LOGS_PER_TX, ScopedLogHash.empty),
  );
  return new PrivateKernelTailCircuitPublicInputs(
    new TxConstantData(root.anchorBlockHeader, root.txContext, vkTreeRoot, protocolContractsHash),
    new Gas(0, gasL2),
    feePayer,
    expiration,
    undefined,
    new PartialPrivateTailPublicInputsForRollup(end),
  );
}

/**
 * The PXE's own v1a statement of the composed calls: the kernel tail of {@link kernelTailOfCompiledTx} through the S1
 * map (`leanVmStatementFromKernel`), with v1a's extra head fields as the composed program fills them: the stand-in
 * anchor hash over the anchor header, the stand-in kernel id, and the anchor's public data root as the class-registry
 * root.
 */
export async function leanVmStatementOfCompiledTx(
  calls: CompiledTxCall[],
  opts: { protocolContractsHash: Fr; vkTreeRoot: Fr; kernelId?: bigint },
): Promise<{ statement: LeanVmStatementV1a; kernel: PrivateKernelTailCircuitPublicInputs }> {
  const kernel = await kernelTailOfCompiledTx(calls, opts.protocolContractsHash, opts.vkTreeRoot);
  const root = calls[0];
  const header = root.pcpiNames
    .map((n, k) => [n, root.pcpiValues[k]] as const)
    .filter(([n]) => n.startsWith('anchor_block_header.'))
    .map(([, v]) => v);
  const statement = leanVmStatementFromKernel(kernel, {
    anchorHeaderHash: standInAnchorHeaderHash(header),
    kernelId: opts.kernelId ?? COMPOSE_STANDIN_KERNEL_ID,
    classRegistryPublicDataRoot:
      root.result.publicInputs.anchorBlockHeader.state.partial.publicDataTree.root.toBigInt(),
  });
  return { statement, kernel };
}

/** What noir2lean `compose` produced. */
export type ComposedTx = {
  /** The composed zkDSL program. */
  source: string;
  /** Its witness text (`pub lo hi` = the public input D, then the hint streams). */
  wit: string;
  /** The v1a statement bytes the program commits to (`<out>.stmt.bin`). */
  statementBytes: Buffer;
  /** noir2lean's summary line (D and per-frame stats). */
  summary: string;
  /** Where the composer kept the interchange and the program, if on disk. */
  dir?: string;
};

/** Decomposition guard verdict (see compiled_tx_guard.ts). */
export type ZkVmDecDecision = { dec: boolean; reason: string; artifacts: unknown[] };

/** The compiler as the PXE drives it: the guard, then `compose`. */
export interface ZkVmTxComposer {
  /** The compiler-format artifacts the composed calls may come from. */
  artifacts(): Promise<CompiledTxArtifact[]>;
  /** The decomposition guard over the artifacts a tx's calls use. */
  decDecision(artifacts: CompiledTxArtifact[]): ZkVmDecDecision;
  /** Runs `compose` on the interchange. */
  compose(
    input: CompiledTxInterchange,
    opts: { skip: number[]; dec: boolean; protocolContractsHash: Fr; kernelId?: bigint },
  ): Promise<ComposedTx>;
}

/** compiled-tx settings of the backend. */
export type ZkVmCompiledTxBackend = {
  composer: ZkVmTxComposer;
  zkvm: ZkVmModule;
  /** `<artifact name>.<function name>` of calls to stub (e.g. `HandshakeRegistry.non_interactive_handshake`). */
  stub: string[];
  /** 0: unclassed (needs a node with LEANVM_ALLOW_ANY_PROOF=1); else the size class id. */
  sizeClass: number;
  minLog?: number;
  logInvRate?: number;
  verifyAfterProve?: boolean;
  protocolContractsHash: Fr;
  vkTreeRoot: Fr;
};

/** What a compiled-tx proof carries next to the proof, for logs and the write-up. */
export type CompiledTxReport = {
  calls: { idx: number; label: string; stubbed: boolean }[];
  skip: number[];
  dec: ZkVmDecDecision;
  composeSummary: string;
  statementBytes: number;
  D: string;
  programId: string;
  codeLen?: number;
  cycles: number;
  proofBytes: number;
  sizeClass: number;
  interchange: CompiledTxInterchange;
  composed: ComposedTx;
  timings: { compose: number; execute: number; prove: number; verify?: number };
};

function decodeStreams(b: Uint8Array): [string, ZkVmCell[][]][] {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let at = 0;
  const u32 = () => {
    const v = dv.getUint32(at, true);
    at += 4;
    return v;
  };
  const out: [string, ZkVmCell[][]][] = [];
  const n = u32();
  for (let i = 0; i < n; i++) {
    const nl = u32();
    const name = Buffer.from(b.subarray(at, at + nl)).toString('utf8');
    at += nl;
    const entries: ZkVmCell[][] = [];
    for (let j = 0, ne = u32(); j < ne; j++) {
      const len = u32();
      const e: ZkVmCell[] = [];
      for (let k = 0; k < len; k++) {
        e.push(
          BigInt(
            '0x' +
              (Buffer.from(b.subarray(at, at + 16))
                .reverse()
                .toString('hex') || '0'),
          ),
        );
        at += 16;
      }
      entries.push(e);
    }
    out.push([name, entries]);
  }
  if (at !== b.length) {
    throw new Error('witness streams: trailing bytes');
  }
  return out;
}

/** The statement fields two v1a encodings disagree on (for the mismatch error). */
function statementDiff(a: Buffer, b: Buffer): string[] {
  try {
    const x = parseLeanVmStatementV1a(a) as unknown as Record<string, unknown>;
    const y = parseLeanVmStatementV1a(b) as unknown as Record<string, unknown>;
    const s = (v: unknown) => JSON.stringify(v, (_k, w) => (typeof w === 'bigint' ? w.toString(16) : w));
    return Object.keys(x).filter(k => s(x[k]) !== s(y[k]));
  } catch (err) {
    return [`unparsable: ${(err as Error).message}`];
  }
}

/**
 * Proves a tx in compiled-tx mode: plan the calls, run the guard, hand the simulation to `compose`, build the PXE's own
 * statement and refuse unless the composed program's is byte-identical, then execute and prove the composed program
 * with the zkVM package and wrap it as the tx's leanVM proof.
 */
export async function proveCompiledTx(
  backend: ZkVmCompiledTxBackend,
  args: { txRequest: TxExecutionRequest; privateExecutionResult: PrivateExecutionResult },
  log: Logger = createLogger('pxe:zkvm:compiled-tx'),
): Promise<{ proof: LeanVmTxProof; statement: LeanVmStatementV1a; report: CompiledTxReport }> {
  const { composer, zkvm } = backend;
  if (!zkvm.parseWitness) {
    throw new Error('compiled-tx needs a zkVM package with parseWitness (the .wit side streams)');
  }
  const calls = planCompiledTx(args.privateExecutionResult, await composer.artifacts(), backend.stub);
  const skip = composeSkip(calls);
  const used = unique(calls.map(c => c.artifact));
  const dec = composer.decDecision(used);
  log.info(`compiled-tx decomposition lowering ${dec.dec ? 'on' : 'off (N2L_DEC=0)'}`, { reason: dec.reason });

  const interchange = buildCompiledTxInterchange(calls, args.txRequest);
  const composeTimer = new Timer();
  const composed = await composer.compose(interchange, {
    skip,
    dec: dec.dec,
    protocolContractsHash: backend.protocolContractsHash,
  });
  const compose = composeTimer.ms();

  const { statement, kernel } = await leanVmStatementOfCompiledTx(calls, {
    protocolContractsHash: backend.protocolContractsHash,
    vkTreeRoot: backend.vkTreeRoot,
  });
  const kernelMismatches = statementMatchesKernel(statement, kernel);
  if (kernelMismatches.length > 0) {
    throw new Error(`compiled-tx: S1 statement disagrees with its kernel tail on ${kernelMismatches.join(', ')}`);
  }
  const statementBytes = encodeLeanVmStatementV1a(statement);
  if (!statementBytes.equals(composed.statementBytes)) {
    const fields = statementDiff(statementBytes, composed.statementBytes);
    throw new CompiledTxStatementMismatchError(
      `compiled-tx: the composed program's statement differs from the PXE's (${fields.join(', ')})`,
      statementBytes,
      composed.statementBytes,
      fields,
    );
  }
  const { D } = leanVmStatementDigest(statementBytes);
  const publicInput = leanVmPublicInput(D);
  const parsed = zkvm.parseWitness(composed.wit);
  if (parsed.publicInput[0] !== publicInput[0] || parsed.publicInput[1] !== publicInput[1]) {
    throw new Error("compiled-tx: the composed witness's public input is not the PXE statement's digest D");
  }
  const side = decodeStreams(parsed.side);

  const classed = backend.sizeClass > 0;
  const program = await zkvm.loadProgram(composed.source, { minLog: backend.minLog ?? 0, classed });
  const executeTimer = new Timer();
  const { tape, cycles } = zkvm.execute(program, publicInput, undefined, side);
  const execute = executeTimer.ms();
  const proveTimer = new Timer();
  const proofBytes = await zkvm.prove(program, tape, {
    logInvRate: backend.logInvRate,
    zk: true,
    side,
    ...(classed ? { sizeClass: backend.sizeClass } : {}),
  });
  const prove = proveTimer.ms();
  let verify: number | undefined;
  if (backend.verifyAfterProve) {
    const verifyTimer = new Timer();
    if (!(await zkvm.verify(program.programId, statementBytes, proofBytes))) {
      throw new Error('compiled-tx: the composed tx proof failed local verification');
    }
    verify = verifyTimer.ms();
  }
  const proof = new LeanVmTxProof(
    LEANVM_TX_PROOF_VERSION,
    backend.sizeClass,
    Buffer.from(program.programId),
    statementBytes,
    Buffer.from(proofBytes),
  );
  const report: CompiledTxReport = {
    calls: calls.map(c => ({ idx: c.idx, label: c.label, stubbed: c.stubbed })),
    skip,
    dec,
    composeSummary: composed.summary,
    statementBytes: statementBytes.length,
    D: '0x' + D.toString(16).padStart(64, '0'),
    programId: Buffer.from(program.programId).toString('hex'),
    codeLen: (program as { codeLen?: number }).codeLen,
    cycles,
    proofBytes: proofBytes.length,
    sizeClass: backend.sizeClass,
    interchange,
    composed,
    timings: { compose, execute, prove, verify },
  };
  log.info(`compiled-tx proof`, { D: report.D, programId: report.programId, cycles, proofBytes: proofBytes.length });
  return { proof, statement, report };
}
