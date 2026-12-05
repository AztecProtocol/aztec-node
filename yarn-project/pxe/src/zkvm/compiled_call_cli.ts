import { compressWitnessStack } from '@aztec-foundation/noir-acvm_js';

import { Buffer } from 'buffer';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';

import type { CompiledCallInput, LoweredCall, ZkVmCompiledCallModule } from './compiled_call.js';
import type { ZkVmCell } from './zkvm_tx_prover.js';

const run = promisify(execFile);

/** Where the {@link Noir2LeanCliModule} finds its tools and works. */
export type Noir2LeanCliConfig = {
  /** The `noir2lean` binary (leanVM-bake `explore/noir-compiler-*`). */
  noir2lean: string;
  /** The leanVM prover CLI with the `w3c_prove` interface (prints `program_id_fs_iv`, PROOF_OUT, VERIFY_ONLY). */
  prover: string;
  /** Parent directory for per-call work directories. */
  workDir: string;
  /** Extra prover environment (`BAKE_FP`, `THREADS`); the program id depends on `BAKE_FP`. */
  proverEnv?: Record<string, string>;
};

type CliHandle = { dir: string };

function isCliHandle(h: unknown): h is CliHandle {
  return typeof h === 'object' && h !== null && typeof (h as { dir?: unknown }).dir === 'string';
}

/** Splits a `.wit` file into its `pub lo hi` public input and the other lines. */
export function parseWitPublicInput(wit: string): [ZkVmCell, ZkVmCell] {
  const line = wit.split('\n').find(l => l.startsWith('pub '));
  if (!line) {
    throw new Error('emitted witness has no pub line');
  }
  const [, lo, hi] = line.trim().split(/\s+/);
  return [BigInt(lo), BigInt(hi)];
}

function withPublicInput(wit: string, pi: [ZkVmCell, ZkVmCell]): string {
  return wit
    .split('\n')
    .map(l => (l.startsWith('pub ') ? `pub ${pi[0]} ${pi[1]}` : l))
    .join('\n');
}

function childEnv(extra: Record<string, string>): Record<string, string | undefined> {
  // The CLIs run as child processes and need the whole parent environment (PATH, HOME), not a config subset.
  // eslint-disable-next-line no-restricted-properties
  return { ...process.env, ...extra };
}

function field(out: string, key: string): string | undefined {
  return new RegExp(`${key}\\s+(\\S+)`).exec(out)?.[1];
}

/**
 * Server-side {@link ZkVmCompiledCallModule} over the CLIs: the call's ACIR and partial witness go to
 * `N2L_DEC=0 noir2lean emit` (the decomposition lowering stays off: it has known soundness bugs), and the emitted zkDSL
 * program is proved and verified by the leanVM prover CLI. For experiments only: it spawns processes and writes files.
 */
export class Noir2LeanCliModule implements ZkVmCompiledCallModule {
  constructor(private readonly config: Noir2LeanCliConfig) {}

  public async lower(call: Pick<CompiledCallInput, 'acir' | 'partialWitness'>): Promise<LoweredCall> {
    const dir = await mkdtemp(join(this.config.workDir, 'call-'));
    // A one-function contract artifact: noir2lean reads `name` and `bytecode` (constrained when unmarked).
    const artifact = { functions: [{ name: 'compiled_call', bytecode: call.acir.toString('base64') }] };
    await writeFile(join(dir, 'call.json'), JSON.stringify(artifact));
    await writeFile(join(dir, 'call.gz'), compressWitnessStack([{ index: 0, witness: call.partialWitness }]));
    await run(this.config.noir2lean, ['emit', 'call.json', 'compiled_call', 'out', 'call.gz'], {
      cwd: dir,
      env: childEnv({ N2L_DEC: '0' }),
      maxBuffer: 1 << 26,
    });
    const announcedPublicInput = parseWitPublicInput(await readFile(join(dir, 'out.wit'), 'utf8'));
    return { handle: { dir } satisfies CliHandle, announcedPublicInput };
  }

  public async prove(lowered: LoweredCall, opts?: { logInvRate?: number }) {
    const dir = this.dir(lowered);
    const { stdout } = await run(this.config.prover, ['out.py', 'out.wit', String(opts?.logInvRate ?? 1)], {
      cwd: dir,
      env: childEnv({ ...this.config.proverEnv, NEG: '0', PROOF_OUT: 'out.proof' }),
      maxBuffer: 1 << 26,
    });
    const id = field(stdout, 'program_id_fs_iv');
    if (id) {
      lowered.programId = Buffer.from(id, 'hex');
    }
    const cycles = field(stdout, 'cycles');
    return {
      proof: new Uint8Array(await readFile(join(dir, 'out.proof'))),
      cycles: cycles ? Number(cycles) : undefined,
    };
  }

  public async verify(lowered: LoweredCall, publicInput: [ZkVmCell, ZkVmCell], proof: Uint8Array): Promise<boolean> {
    const dir = this.dir(lowered);
    const wit = await readFile(join(dir, 'out.wit'), 'utf8');
    await writeFile(join(dir, 'verify.wit'), withPublicInput(wit, publicInput));
    await writeFile(join(dir, 'verify.proof'), proof);
    try {
      const { stdout } = await run(this.config.prover, ['out.py', 'verify.wit'], {
        cwd: dir,
        env: childEnv({ ...this.config.proverEnv, VERIFY_ONLY: 'verify.proof' }),
        maxBuffer: 1 << 26,
      });
      return stdout.includes('VERIFY ok');
    } catch {
      return false;
    }
  }

  private dir(lowered: LoweredCall): string {
    if (!isCliHandle(lowered.handle)) {
      throw new Error('not a lowering of this module');
    }
    return lowered.handle.dir;
  }
}
