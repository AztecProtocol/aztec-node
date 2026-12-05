import { getEnv } from '@aztec-labs/foundation/config/env';
import { createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import type { ClientProtocolCircuitVerifier, IVCProofVerificationResult } from '@aztec-labs/stdlib/interfaces/server';
import {
  LEANVM_KEY_PREFIX_FR1,
  LEANVM_KEY_PREFIX_V1,
  isLeanVmStatementV2,
  isLeanVmStatementV3,
  parseLeanVmStatementV1a,
  parseLeanVmStatementV2,
  parseLeanVmStatementV3,
  statementMatchesKernel,
  statementV2MatchesKernel,
  statementV3MatchesKernel,
} from '@aztec-labs/stdlib/proofs';
import type { Tx } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';

/**
 * The native binding's surface (leanVM-bake `crates/node_verifier_napi`, class `LeanVmNodeVerifier`).
 * Verification runs on libuv's thread pool, so it never blocks the event loop; `UV_THREADPOOL_SIZE` bounds how many
 * proofs verify at once.
 */
export interface LeanVmNativeVerifier {
  loadProgram(source: string, minLog: number, classes: number[]): Buffer;
  /**
   * Admit the aggregator library's client programs (a `BAKE_LIB` manifest), as the aggregator compiles them; returns
   * each one's key index, name and id. Absent from addons that predate it.
   */
  loadLibrary?(manifest: string, classes: number[]): { index: number; name: string; id: Buffer }[];
  programIds(): Buffer[];
  statementDigest(statement: Buffer): Buffer[];
  /** Hash v2 statements with the pq1-fr keys. Absent from addons that predate statement v2. */
  useFr1Keys?(on: boolean): void;
  verify(
    programId: Buffer,
    statement: Buffer,
    proof: Buffer,
  ): Promise<{ ok: boolean; digest?: Buffer; error?: string; durationMs: number }>;
}

/**
 * One tx program a node accepts proofs of, by its zkDSL `source`, or the client programs of the aggregator's library by
 * its manifest (`library`): those are the programs whose proofs a prover node can merge.
 */
export interface LeanVmProgramConfig {
  /** Path to the program's zkDSL source (absolute, or relative to the programs file). */
  source?: string;
  /** Path to the aggregator library's manifest (absolute, or relative to the programs file); instead of `source`. */
  library?: string;
  /** Bytecode padding its size class needs (0 for none). */
  minLog?: number;
  /** Allowed size-class ids (1 = c20, 2 = c21). Empty admits any proof and needs LEANVM_ALLOW_ANY_PROOF=1. */
  classes: number[];
  /** Optional: the id the operator expects; loading fails if the compiled program's id differs. */
  expectedId?: string;
}

export interface LeanVmVerifierConfig {
  /** Path to the native addon (`leanvm_node_verifier.node`, built from leanVM-bake `node_verifier_napi`). */
  leanVmVerifierAddonPath: string;
  /** JSON file: `LeanVmProgramConfig[]`. */
  leanVmProgramsFile: string;
  /**
   * `strict` (default): the statement must agree with the tx's kernel public inputs (`statementMatchesKernel`).
   * `digest-only`: skip that comparison; from the environment it also needs `LEANVM_ALLOW_DIGEST_ONLY=1`. Only until client hashes are on pq1-fr (PLAN S2, V5), because full 256-bit
   * BLAKE3 values cannot equal a BN254 `Fr`. Never on a network: the proof then says nothing about `tx.data`.
   */
  leanVmStatementBinding?: 'strict' | 'digest-only';
  /** Key set of v2 statements: `v1` (`aztec-pq/v1/`, default) or `fr1` (`aztec-pq/fr1/`, pq1-fr programs). */
  leanVmKeys?: 'v1' | 'fr1';
}

export function loadLeanVmNativeVerifier(addonPath: string): LeanVmNativeVerifier {
  const require = createRequire(import.meta.url);
  const addon = require(path.resolve(addonPath)) as {
    LeanVmNodeVerifier: new (allowBakeEnv?: boolean) => LeanVmNativeVerifier;
  };
  return new addon.LeanVmNodeVerifier(false);
}

/**
 * Verifies a tx's leanVM proof for the node (integration plan N2b).
 *
 * In order, a tx is refused when: it carries no leanVM proof; its statement is not a v1a, v2 or v3 encoding; the statement
 * disagrees with the tx's kernel public inputs (strict binding; for v2 the node rebuilds all 12 effect chains from the
 * tx); the program id is not one this node loaded; or the
 * proof does not verify against the digest of the statement under the program's size-class policy (all in the native
 * verifier, which computes the digest itself).
 */
export class LeanVmVerifier implements ClientProtocolCircuitVerifier {
  private logger = createLogger('bb-prover:leanvm_verifier');
  private stopped = false;

  private constructor(
    private readonly native: LeanVmNativeVerifier,
    private readonly binding: 'strict' | 'digest-only',
    private readonly keyPrefix: string,
  ) {}

  /** Program id (hex) -> the size classes its proofs may announce (empty: any proof, tests only). */
  private readonly classesById = new Map<string, number[]>();

  /** Load the addon and the configured programs. Throws when a program fails to load or its id is unexpected. */
  static new(config: LeanVmVerifierConfig): LeanVmVerifier {
    const native = loadLeanVmNativeVerifier(config.leanVmVerifierAddonPath);
    const programs = JSON.parse(readFileSync(config.leanVmProgramsFile, 'utf8')) as LeanVmProgramConfig[];
    return LeanVmVerifier.fromNative(
      native,
      programs,
      path.dirname(config.leanVmProgramsFile),
      config.leanVmStatementBinding,
      config.leanVmKeys,
    );
  }

  /** For tests and other callers that already hold a native verifier. */
  static fromNative(
    native: LeanVmNativeVerifier,
    programs: LeanVmProgramConfig[],
    baseDir = '.',
    binding: 'strict' | 'digest-only' = 'strict',
    keys: 'v1' | 'fr1' = 'v1',
  ): LeanVmVerifier {
    if (keys === 'fr1') {
      if (!native.useFr1Keys) {
        throw new Error('the leanVM addon predates statement v2 and cannot use the fr1 keys');
      }
      native.useFr1Keys(true);
    }
    const verifier = new LeanVmVerifier(native, binding, keys === 'fr1' ? LEANVM_KEY_PREFIX_FR1 : LEANVM_KEY_PREFIX_V1);
    if (programs.length === 0) {
      throw new Error('LeanVmVerifier needs at least one tx program');
    }
    for (const p of programs) {
      if (p.library !== undefined) {
        if (!native.loadLibrary) {
          throw new Error('the leanVM addon predates library programs');
        }
        for (const e of native.loadLibrary(path.resolve(baseDir, p.library), p.classes)) {
          const id = e.id.toString('hex');
          verifier.classesById.set(id, p.classes);
          verifier.logger.info(`Accepting leanVM library program ${id}`, { name: e.name, index: e.index });
        }
        continue;
      }
      if (p.source === undefined) {
        throw new Error('a leanVM program needs a source or a library');
      }
      const source = readFileSync(path.resolve(baseDir, p.source), 'utf8');
      const id = native.loadProgram(source, p.minLog ?? 0, p.classes).toString('hex');
      if (p.expectedId && p.expectedId.replace(/^0x/, '').toLowerCase() !== id) {
        throw new Error(`leanVM program ${p.source} compiled to id ${id}, expected ${p.expectedId}`);
      }
      verifier.classesById.set(id, p.classes);
      verifier.logger.info(`Accepting leanVM tx program ${id}`, { source: p.source, classes: p.classes });
    }
    if (binding === 'digest-only') {
      verifier.logger.error(
        'leanVM statement binding is digest-only (TESTS ONLY): proofs are not checked against tx public inputs',
      );
    }
    return verifier;
  }

  async verifyProof(tx: Tx): Promise<IVCProofVerificationResult> {
    const totalTimer = new Timer();
    const refuse = (reason: string, durationMs = 0): IVCProofVerificationResult => {
      this.logger.warn(`Refusing leanVM proof of tx ${tx.getTxHash().toString()}: ${reason}`);
      return { valid: false, durationMs, totalDurationMs: totalTimer.ms() };
    };
    if (this.stopped) {
      throw new Error('LeanVmVerifier is stopped');
    }
    const p = tx.leanVmProof;
    if (p.isEmpty()) {
      return refuse('no leanVM proof');
    }
    // Cheap refusals before any hashing. The tx's sizeClass is the sender's claim: the proof's own announced class is
    // what the native verifier holds to the program's policy, so this only drops txs that could not pass anyway.
    const classes = this.classesById.get(p.programId.toString('hex'));
    if (!classes) {
      return refuse('unknown program');
    }
    if (classes.length > 0 && !classes.includes(p.sizeClass)) {
      return refuse(`size class ${p.sizeClass} not accepted for this program`);
    }
    if (this.binding === 'strict') {
      let mismatches: string[];
      try {
        mismatches = isLeanVmStatementV3(p.statement)
          ? statementV3MatchesKernel(parseLeanVmStatementV3(p.statement), tx.data)
          : isLeanVmStatementV2(p.statement)
            ? statementV2MatchesKernel(parseLeanVmStatementV2(p.statement), tx.data, this.keyPrefix)
            : statementMatchesKernel(parseLeanVmStatementV1a(p.statement), tx.data);
      } catch (err) {
        return refuse(`statement does not parse: ${(err as Error).message}`);
      }
      if (mismatches.length > 0) {
        return refuse(`statement disagrees with the tx on ${mismatches.join(', ')}`);
      }
    }
    // The native verifier refuses unknown programs, malformed statements and oversized inputs, and runs off-thread.
    const result = await this.native.verify(p.programId, p.statement, p.proof);
    if (!result.ok) {
      return refuse(result.error ?? 'refused', result.durationMs);
    }
    return { valid: true, durationMs: result.durationMs, totalDurationMs: totalTimer.ms() };
  }

  stop(): Promise<void> {
    this.stopped = true;
    return Promise.resolve();
  }
}

/**
 * The leanVM verifier's settings from the environment, or undefined when the node is not configured for leanVM
 * proofs (`LEANVM_VERIFIER_ADDON` unset). Prototype wiring: these move into the node's config mappings once the
 * proof system is chosen by protocol version rather than by operator.
 */
export function leanVmVerifierConfigFromEnv(
  env: Record<string, string | undefined> = getEnv(),
): LeanVmVerifierConfig | undefined {
  const addon = env.LEANVM_VERIFIER_ADDON;
  if (!addon) {
    return undefined;
  }
  const programs = env.LEANVM_PROGRAMS_FILE;
  if (!programs) {
    throw new Error('LEANVM_VERIFIER_ADDON is set but LEANVM_PROGRAMS_FILE is not');
  }
  const binding = env.LEANVM_STATEMENT_BINDING ?? 'strict';
  if (binding !== 'strict' && binding !== 'digest-only') {
    throw new Error(`LEANVM_STATEMENT_BINDING must be strict or digest-only, got ${binding}`);
  }
  // Digest-only trusts the guest's own range checks for every statement value (a head value of x + r once verified),
  // so a node refuses it unless a test explicitly opts in.
  if (binding === 'digest-only' && env.LEANVM_ALLOW_DIGEST_ONLY !== '1') {
    throw new Error('LEANVM_STATEMENT_BINDING=digest-only needs LEANVM_ALLOW_DIGEST_ONLY=1 (tests only)');
  }
  // A pq1fr node (AZTEC_PROTOCOL_HASH=pq1fr) hashes statements with the pq1-fr keys, so that is the default there and a
  // pq1fr node set to the v1 keys is refused: every statement's D would differ from the one its proof commits to.
  const pq1fr = env.AZTEC_PROTOCOL_HASH === 'pq1fr';
  const keys = env.LEANVM_KEYS ?? (pq1fr ? 'fr1' : 'v1');
  if (keys !== 'v1' && keys !== 'fr1') {
    throw new Error(`LEANVM_KEYS must be v1 or fr1, got ${keys}`);
  }
  if (pq1fr && keys !== 'fr1') {
    throw new Error('AZTEC_PROTOCOL_HASH=pq1fr needs LEANVM_KEYS=fr1 (or LEANVM_KEYS unset)');
  }
  return {
    leanVmVerifierAddonPath: addon,
    leanVmProgramsFile: programs,
    leanVmStatementBinding: binding,
    leanVmKeys: keys,
  };
}
