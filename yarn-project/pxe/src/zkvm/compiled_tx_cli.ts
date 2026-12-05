import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

import type { CompiledTxArtifact, CompiledTxInterchange, ComposedTx, ZkVmTxComposer } from './compiled_tx.js';
import { type CompiledTxDecDecision, compiledTxDecDecision } from './compiled_tx_guard.js';

const run = promisify(execFile);

/** Where {@link Noir2LeanComposeCli} finds the compiler and the artifacts, and where it works. */
export type Noir2LeanComposeCliConfig = {
  /** The `noir2lean` binary (leanVM-bake `explore/noir-compiler-1205-typed` or later). */
  noir2lean: string;
  /** `N2L_GENPY`: a directory with bake/main's `aztec_tx/*.py` (gen.py's ECDSA / SHA-256 emitters). */
  genpy: string;
  /** Compiler-format artifact files, or directories of them (`*.json`). */
  artifacts: string[];
  /** Parent directory of the per-tx work directories (kept: they hold the interchange and the composed program). */
  workDir: string;
};

/** Environment variables the compose child never inherits: the compiler's knobs and the prover's switches. */
const SCRUBBED = /^(N2L_|BAKE_)/;

function childEnv(extra: Record<string, string>): Record<string, string | undefined> {
  // The CLI needs the parent environment (PATH, HOME), minus every compiler/prover knob, plus exactly ours.
  // eslint-disable-next-line no-restricted-properties
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !SCRUBBED.test(k)));
  return { ...env, ...extra };
}

/**
 * Server-side {@link ZkVmTxComposer} over the `noir2lean` CLI: writes the PXE's interchange into a work directory and
 * runs `noir2lean compose`, with the decomposition guard's verdict (`N2L_DEC=0` unless every artifact is canonical r5 or r6)
 * and the PXE's protocol contracts hash in the statement head (`N2L_STMT_PCH`).
 */
export class Noir2LeanComposeCli implements ZkVmTxComposer {
  private loaded?: Promise<{ artifact: CompiledTxArtifact; bytes: Uint8Array }[]>;
  private resolved?: { artifact: CompiledTxArtifact; bytes: Uint8Array }[];

  constructor(private readonly config: Noir2LeanComposeCliConfig) {}

  public async artifacts(): Promise<CompiledTxArtifact[]> {
    return (await this.load()).map(a => a.artifact);
  }

  public decDecision(artifacts: CompiledTxArtifact[]): CompiledTxDecDecision {
    // Synchronous over the bytes read once at load: the guard hashes the very files noir2lean will read.
    const all = this.loadedSync();
    return compiledTxDecDecision(
      artifacts.map(a => {
        const hit = all.find(x => x.artifact === a);
        if (!hit) {
          throw new Error(`compiled-tx guard: ${a.path} was not loaded by this composer`);
        }
        return { path: a.path, bytes: hit.bytes };
      }),
    );
  }

  public async compose(
    input: CompiledTxInterchange,
    opts: { skip: number[]; dec: boolean; protocolContractsHash: Fr; kernelId?: bigint },
  ): Promise<ComposedTx> {
    await mkdir(this.config.workDir, { recursive: true });
    const dir = await mkdtemp(join(this.config.workDir, 'tx-'));
    await mkdir(join(dir, 'txout'));
    await mkdir(join(dir, 'out'));
    await writeFile(join(dir, 'tx.json'), JSON.stringify(input.txJson, null, 1));
    await writeFile(join(dir, 'txout', 'tx_out.json'), JSON.stringify(input.txOut, null, 1));
    for (const [i, w] of input.witnesses.entries()) {
      await writeFile(join(dir, 'txout', `call${i}.gz`), w);
    }
    const env: Record<string, string> = {
      N2L_GENPY: this.config.genpy,
      N2L_STMT_PCH: opts.protocolContractsHash.toString(),
    };
    if (opts.skip.length > 0) {
      env.N2L_COMPOSE_SKIP = opts.skip.join(',');
    }
    if (!opts.dec) {
      env.N2L_DEC = '0';
    }
    if (opts.kernelId !== undefined) {
      env.N2L_STMT_KERNEL_ID = opts.kernelId.toString(16);
    }
    await writeFile(
      join(dir, 'compose.env'),
      Object.entries(env)
        .map(([k, v]) => `${k}=${v}`)
        .join('\n') + '\n',
    );
    const { stdout, stderr } = await run(this.config.noir2lean, ['compose', 'txout/tx_out.json', 'txout', 'out/tx'], {
      cwd: dir,
      env: childEnv(env),
      maxBuffer: 1 << 28,
    });
    await writeFile(join(dir, 'compose.log'), stdout + stderr);
    return {
      source: await readFile(join(dir, 'out', 'tx.py'), 'utf8'),
      wit: await readFile(join(dir, 'out', 'tx.wit'), 'utf8'),
      statementBytes: await readFile(join(dir, 'out', 'tx.stmt.bin')),
      summary: stdout.trim().split('\n').at(-1) ?? '',
      dir,
    };
  }

  private load() {
    this.loaded ??= (async () => {
      const files: string[] = [];
      for (const p of this.config.artifacts) {
        const abs = resolve(p);
        if ((await stat(abs)).isDirectory()) {
          files.push(
            ...(await readdir(abs))
              .filter(f => f.endsWith('.json'))
              .sort()
              .map(f => join(abs, f)),
          );
        } else {
          files.push(abs);
        }
      }
      const out = [];
      for (const path of files) {
        const bytes = new Uint8Array(await readFile(path));
        const json = JSON.parse(Buffer.from(bytes).toString('utf8'));
        if (Array.isArray(json.functions)) {
          out.push({ artifact: { path, json }, bytes });
        }
      }
      this.resolved = out;
      return out;
    })();
    return this.loaded;
  }

  private loadedSync() {
    if (!this.resolved) {
      throw new Error('compiled-tx guard before the artifacts were loaded');
    }
    return this.resolved;
  }
}
