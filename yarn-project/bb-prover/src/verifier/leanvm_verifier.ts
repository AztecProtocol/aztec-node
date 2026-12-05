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

/** One tx program a node accepts proofs of. */
export interface LeanVmProgramConfig {
  /** Path to the program's zkDSL source (absolute, or relative to the programs file). */
  source: string;
  /** Bytecode padding its size class needs (0 for none). */
  minLog?: number;
  /** Allowed size-class ids (1 = c20, 2 = c21). Empty admits any proof and needs LEANVM_ALLOW_ANY_PROOF=1. */
  classes: number[];
  /**
   * Optional: the id the operator expects; loading fails if the compiled program's id differs.
   * Under a size-class policy (non-empty `classes`) this must be the classed program id (the id of the classed build).
   */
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

/** The first bytes of a leanVM proof's encoding (leanVM-bake `verifier::wire::PROOF_MAGIC`), then its u32 version. */
const LEANVM_PROOF_MAGIC = Buffer.from('LVMp', 'ascii');
/** The proof protocol version whose header layout {@link leanVmProofSizeClass} reads (`verifier::wire::PROTOCOL_VERSION`). */
const LEANVM_PROOF_PROTOCOL_VERSION = 5;
/**
 * Tables the verifier's first transcript read announces (`layout::n_announced_tables()` with no `BAKE_*` switch, which
 * the node's addon refuses). The verifier's first read is `2 + n_announced` scalars and the rate scalar is
 * `announced[1 + n_announced]` (`verifier::walk`).
 */
const LEANVM_ANNOUNCED_TABLES = 9;
/** Bits of the rate scalar's high limb (`verifier::zk_class`): the flag below `CLASS_SHIFT`, the lane set above 48. */
const LEANVM_CLASS_SHIFT = 8n;
const LEANVM_LANE_SET_SHIFT = 48n;

/**
 * The size class a leanVM proof announces (0: none), read from its encoding as the verifier reads it: header
 * (`LVMp`, u32 version), u32 stream length, then each stream element as two little-endian u64 words; the class is in
 * the rate scalar's high word (`verifier::zk_class::rate_fields`). Undefined when the bytes are not a version 5 proof
 * long enough to hold it; the native verifier refuses those itself.
 */
export function leanVmProofSizeClass(proof: Buffer): number | undefined {
  const rateIndex = 1 + LEANVM_ANNOUNCED_TABLES;
  const highAt = 12 + 16 * rateIndex + 8;
  if (
    proof.length < highAt + 8 ||
    !proof.subarray(0, 4).equals(LEANVM_PROOF_MAGIC) ||
    proof.readUInt32LE(4) !== LEANVM_PROOF_PROTOCOL_VERSION ||
    proof.readUInt32LE(8) < rateIndex + 1
  ) {
    return undefined;
  }
  const high = proof.readBigUInt64LE(highAt);
  return Number((high >> LEANVM_CLASS_SHIFT) & ((1n << (LEANVM_LANE_SET_SHIFT - LEANVM_CLASS_SHIFT)) - 1n));
}

/**
 * Verifies a tx's leanVM proof for the node (integration plan N2b).
 *
 * In order, a tx is refused when: it carries no leanVM proof; its statement is not a v1a, v2 or v3 encoding; the statement
 * disagrees with the tx's kernel public inputs (strict binding; for v2 the node rebuilds all 12 effect chains from the
 * tx); the tx's `LeanVmTxProof.sizeClass` field is not the size class the proof itself announces; the program id is
 * not one this node loaded; or the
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
      const source = readFileSync(path.resolve(baseDir, p.source), 'utf8');
      const id = native.loadProgram(source, p.minLog ?? 0, p.classes).toString('hex');
      if (p.expectedId && p.expectedId.replace(/^0x/, '').toLowerCase() !== id) {
        throw new Error(`leanVM program ${p.source} compiled to id ${id}, expected ${p.expectedId}`);
      }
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
    // The wrapper's sizeClass is metadata next to the proof; the native verifier checks the class the proof announces.
    // Refuse a wrapper that names another class, so the field always says what was verified.
    const announced = leanVmProofSizeClass(p.proof);
    if (announced !== undefined && announced !== p.sizeClass) {
      return refuse(`the tx's sizeClass field (${p.sizeClass}) is not the proof's size class (${announced})`);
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
  const keys = env.LEANVM_KEYS ?? 'v1';
  if (keys !== 'v1' && keys !== 'fr1') {
    throw new Error(`LEANVM_KEYS must be v1 or fr1, got ${keys}`);
  }
  return {
    leanVmVerifierAddonPath: addon,
    leanVmProgramsFile: programs,
    leanVmStatementBinding: binding,
    leanVmKeys: keys,
  };
}
