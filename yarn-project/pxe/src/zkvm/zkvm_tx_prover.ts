import { toBigIntLE } from '@aztec-labs/foundation/bigint-buffer';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import type { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import {
  LEANVM_TX_PROOF_VERSION,
  type LeanVmKeySet,
  type LeanVmStatementV1a,
  type LeanVmStatementV3,
  LeanVmTxProof,
  encodeLeanVmStatementV1a,
  encodeLeanVmStatementV3,
  leanVmKeyPrefix,
  leanVmKeySetOfProtocolHash,
  leanVmPublicInput,
  leanVmStatementDigest,
  leanVmStatementV3Digest,
  leanVmStatementV3FromKernel,
} from '@aztec-labs/stdlib/proofs';
import type { BlockHeader, PrivateExecutionResult, TxExecutionRequest } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';

import type { ZkVmStatementVersion } from '../config/index.js';
import type { ZkVmPxeContext } from './pxe_host_api.js';

/** A VM cell: an F128 element as an integer in [0, 2^128). A BN254 value is two cells (lo, hi). */
export type ZkVmCell = bigint;

/** Host-call (oracle) names of host-call ABI v0 (leanVM-bake docs/integration/S3-hostcall-abi.md). */
export const ZKVM_ORACLES_V0 = [
  'aztec_misc_getRandomField',
  'aztec_utl_getKeyValidationRequestV2',
  'aztec_utl_getContractInstance',
  'aztec_utl_getBlockHeader',
  'aztec_utl_getAuthWitness',
  'aztec_utl_getNotes',
  'aztec_prv_getHashPreimage',
  'zkvm_getMembershipWitness',
  'zkvm_getMasterNullifierSecretKey',
  'zkvm_callContext',
  'zkvm_input',
] as const;

/** A host-call name: one of {@link ZKVM_ORACLES_V0}, or prover advice (`zkvm_adv_*`). */
export type ZkVmOracleName = (typeof ZKVM_ORACLES_V0)[number] | `zkvm_adv_${string}`;

/** Answers the guest's host calls (hint_host) during execute. Synchronous (host-call ABI v0 to v3). */
export interface ZkVmHostCallbacks {
  /**
   * Returns exactly `replyLen` cells for `oracle(args)`, or throws to abort execution. The package passes the name as
   * a plain string; an implementation refuses names outside {@link ZkVmOracleName}. `phase` (host-call ABI 3) is the
   * execution phase asking: `ACVM` or `VM`.
   */
  call(oracle: string, args: ZkVmCell[], replyLen: number, phase?: 'ACVM' | 'VM'): ZkVmCell[];
}

/** Whether `name` is a host call of ABI v0. */
export function isZkVmOracleName(name: string): name is ZkVmOracleName {
  return name.startsWith('zkvm_adv_') || (ZKVM_ORACLES_V0 as readonly string[]).includes(name);
}

/** A program loaded by the zkVM package. */
export interface ZkVmProgramHandle {
  /** BLAKE3 program id (`zkvm_host::program_id`), 32 bytes. */
  readonly programId: Uint8Array;
}

/**
 * The `@aztec/zkvm` package API (PXE-bridge interface contract v0). Injected so the server entrypoint can pass the
 * native build and the browser entrypoints the wasm build.
 */
export interface ZkVmModule {
  /**
   * Loads (compiles, caches by program id) a program. `minLog` pads the bytecode to at least 2^minLog instructions;
   * `classed` is the size-class build (the class filler gadget in the padding), the program a size-class proof runs
   * and the one a node loads for a program with size classes.
   */
  loadProgram(source: string | Uint8Array, opts?: { minLog?: number; classed?: boolean }): Promise<ZkVmProgramHandle>;
  /** Runs the program, answering host calls from `host`; returns the replay tape. */
  execute(
    p: ZkVmProgramHandle,
    publicInput: [ZkVmCell, ZkVmCell],
    host: ZkVmHostCallbacks,
    side?: Record<string, ZkVmCell[]>,
  ): { tape: Uint8Array; cycles: number };
  /**
   * Proves the program from a tape recorded by `execute`. `zk`: a zero-knowledge proof; `sizeClass`: in that size
   * class (an id or a name; needs `zk` and a program loaded `classed`).
   */
  prove(
    p: ZkVmProgramHandle,
    tape: Uint8Array,
    opts?: { logInvRate?: number; zk?: boolean; sizeClass?: number | string },
  ): Promise<Uint8Array>;
  /** Verifies a proof against a program id and a serialized statement. */
  verify(programId: Uint8Array, statement: Uint8Array, proof: Uint8Array): Promise<boolean>;
}

/**
 * One tx's host session: answers host calls from the PXE's stores and node client. Built by the PXE oracle bridge
 * (leanVM-bake bindings/zkvm-js/pxe-host). Because host calls are synchronous, `open` must prefetch
 * everything the guest can ask for.
 */
export interface ZkVmTxHostSession extends ZkVmHostCallbacks {
  /**
   * The v1a statement the guest will commit to, computed host-side exactly as the guest does. Needed before execute,
   * since its digest D is the VM public input. Required for a program proved with statement version `v1a`.
   */
  statement?(): LeanVmStatementV1a;
  /**
   * For a rev 4 program (statement version `v3`): the tx's private kernel tail public inputs and the 25-Field block
   * header, from which the v3 statement the guest commits to is built (`leanVmStatementV3FromKernel`).
   */
  statementV3?(): ZkVmStatementV3Input;
  /**
   * Prefetch for a session over async stores: runs `run` (an execute of the tx program against the given callbacks)
   * until every host call is answered from prefetched data. The prover calls it before the execute it proves, which
   * the session then answers synchronously.
   */
  prepare?(run: (host: ZkVmHostCallbacks) => unknown): Promise<unknown>;
}

/** What a host session gives for a v3 statement. */
export type ZkVmStatementV3Input = {
  publicInputs: PrivateKernelTailCircuitPublicInputs;
  header: bigint[];
};

/** The statement a proof commits to, by version. A v3 statement carries the kernel public inputs it was built from. */
export type ZkVmProvedStatement =
  | { version: 'v1a'; statement: LeanVmStatementV1a }
  | { version: 'v3'; statement: LeanVmStatementV3; publicInputs: PrivateKernelTailCircuitPublicInputs };

/** Opens a {@link ZkVmTxHostSession} per tx. */
export interface ZkVmTxHostFactory {
  /** Prepares the session for one tx (prefetches notes, witnesses, keys and code images). */
  open(args: {
    txRequest: TxExecutionRequest;
    privateExecutionResult: PrivateExecutionResult;
    anchorBlockHeader: BlockHeader;
    /** The PXE's stores, key store and node client, for a host that answers from the PXE itself. */
    pxe?: ZkVmPxeContext;
  }): Promise<ZkVmTxHostSession>;
}

/** Settings of a {@link ZkVmTxProver}. */
export type ZkVmTxProverConfig = {
  /** The tx program for `loadProgram`. */
  program: string | Uint8Array;
  /**
   * ZK size class the tx is proved in (1 = c20, 2 = c21: the node's default policy): the program is loaded as the
   * size-class build and proved with zero knowledge in that class. 0: an unclassed plain proof, which only nodes
   * with `LEANVM_ALLOW_ANY_PROOF=1` (devnets, tests) accept.
   */
  sizeClass: number;
  /** Bytecode padding (log2 of the least instruction count) the node's programs file gives this program. */
  minLog?: number;
  logInvRate?: number;
  /** Verify the proof locally before returning it. */
  verifyAfterProve?: boolean;
  /** The TxStatement version the program commits to (default `v1a`). */
  statementVersion?: ZkVmStatementVersion;
  /**
   * The key set of a v3 statement's digest: `fr1` for the pq1-fr VM, `v1` otherwise. Default: the protocol hash
   * scheme's ({@link leanVmKeySetOfProtocolHash}). A node verifying these proofs needs the same set (`LEANVM_KEYS`).
   */
  leanVmKeys?: LeanVmKeySet;
};

/**
 * D of a v3 statement as the PXE commits to it (the tx program's public input), under `keys` (default: the protocol hash
 * scheme's). Parses the statement with the node's decode rules first, so a statement the node would refuse throws.
 */
export function zkVmStatementV3Digest(
  statementBytes: Buffer,
  keys: LeanVmKeySet = leanVmKeySetOfProtocolHash(),
): Buffer {
  return leanVmStatementV3Digest(statementBytes, leanVmKeyPrefix(keys)).D;
}

/** Result of {@link ZkVmTxProver.prove}. */
export type ZkVmTxProofOutput = {
  proof: LeanVmTxProof;
  proved: ZkVmProvedStatement;
  cycles: number;
  timings: { execute: number; prove: number; verify?: number };
};

/** Proves a tx with one zkVM execute+prove of the tx program, replacing the private kernel loop. */
export interface ZkVmTxProver {
  /** Executes the tx program against `host` and proves it. */
  prove(host: ZkVmTxHostSession): Promise<ZkVmTxProofOutput>;
}

/** {@link ZkVmTxProver} over the `@aztec/zkvm` package. */
export class ZkVmPackageTxProver implements ZkVmTxProver {
  private program?: Promise<ZkVmProgramHandle>;
  private readonly log: Logger;

  constructor(
    private readonly zkvm: ZkVmModule,
    private readonly config: ZkVmTxProverConfig,
    log?: Logger,
  ) {
    this.log = log ?? createLogger('pxe:zkvm');
  }

  public async prove(host: ZkVmTxHostSession): Promise<ZkVmTxProofOutput> {
    const classed = this.config.sizeClass > 0;
    this.program ??= this.zkvm.loadProgram(this.config.program, { minLog: this.config.minLog ?? 0, classed });
    const program = await this.program;

    const { proved, statementBytes, publicInput } = this.statementOf(host);

    const executeTimer = new Timer();
    if (host.prepare) {
      await host.prepare(callbacks => this.zkvm.execute(program, publicInput, callbacks));
    }
    const { tape, cycles } = this.zkvm.execute(program, publicInput, host);
    const execute = executeTimer.ms();

    const proveTimer = new Timer();
    const proofBytes = await this.zkvm.prove(
      program,
      tape,
      classed
        ? { logInvRate: this.config.logInvRate, zk: true, sizeClass: this.config.sizeClass }
        : { logInvRate: this.config.logInvRate },
    );
    const prove = proveTimer.ms();

    let verify: number | undefined;
    if (this.config.verifyAfterProve) {
      const verifyTimer = new Timer();
      if (!(await this.zkvm.verify(program.programId, statementBytes, proofBytes))) {
        throw new Error('zkVM tx proof failed local verification');
      }
      verify = verifyTimer.ms();
    }

    const proof = new LeanVmTxProof(
      LEANVM_TX_PROOF_VERSION,
      this.config.sizeClass,
      Buffer.from(program.programId),
      statementBytes,
      Buffer.from(proofBytes),
    );
    this.log.debug(`zkVM tx proof done`, { cycles, execute, prove, verify, proofBytes: proofBytes.length });
    return { proof, proved, cycles, timings: { execute, prove, verify } };
  }

  /** The statement the guest commits to, its bytes and its digest as the VM public input, by statement version. */
  private statementOf(host: ZkVmTxHostSession): {
    proved: ZkVmProvedStatement;
    statementBytes: Buffer;
    publicInput: [ZkVmCell, ZkVmCell];
  } {
    const version = this.config.statementVersion ?? 'v1a';
    if (version === 'v3') {
      if (!host.statementV3) {
        throw new Error('zkVM statement version v3 needs a host session with statementV3()');
      }
      const { publicInputs, header } = host.statementV3();
      const statement = leanVmStatementV3FromKernel(publicInputs, header);
      const statementBytes = encodeLeanVmStatementV3(statement);
      // Parses the bytes with the node's decode rules first, so a statement the node would refuse fails before proving.
      const D = zkVmStatementV3Digest(statementBytes, this.config.leanVmKeys);
      return {
        proved: { version, statement, publicInputs },
        statementBytes,
        publicInput: leanVmPublicInput(toBigIntLE(D)),
      };
    }
    if (!host.statement) {
      throw new Error('zkVM statement version v1a needs a host session with statement()');
    }
    const statement = host.statement();
    const statementBytes = encodeLeanVmStatementV1a(statement);
    const { D } = leanVmStatementDigest(statementBytes);
    return { proved: { version, statement }, statementBytes, publicInput: leanVmPublicInput(D) };
  }
}
