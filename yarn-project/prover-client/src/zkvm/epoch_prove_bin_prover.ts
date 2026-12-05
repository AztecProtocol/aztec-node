import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { type Logger, type LoggerBindings, createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import { ProvingError } from '@aztec-labs/stdlib/errors';
import type { ServerCircuitProver } from '@aztec-labs/stdlib/interfaces/server';
import {
  type EpochZkvmProofInputs,
  EpochZkvmProofResult,
  type LeanVmMergeInputs,
  type LeanVmMergeResult,
} from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { spawn } from 'child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { basename, join } from 'path';

import type { EpochProveConfig } from './config.js';
import { LeanVmAggregatorBinProver, UnconfiguredLeanVmAggregator } from './leanvm_aggregator_bin_prover.js';

const OUTPUT_TAIL_CHARS = 2000;
const KILL_AFTER_ABORT_MS = 60_000;

type ScriptRun = { exitCode: number | null; output: string; spawnError?: Error };

/**
 * Proves an epoch by running the epoch prover executable as `<bin> prove <input file> <out dir>`. The executable
 * writes the proof L1 takes to `<out dir>/proof`, the digest the program committed to `<out dir>/digest`, and prints a
 * `steps=<n>` line. The executable runs in its own process group, and an abort sends SIGINT to the group.
 */
export class EpochProveBinProver implements Pick<ServerCircuitProver, 'proveEpochZkvm'> {
  private readonly log: Logger;

  constructor(
    private readonly binPath: string,
    bindings?: LoggerBindings,
  ) {
    this.log = createLogger('prover-client:epoch-prove-bin', bindings);
  }

  public async proveEpochZkvm(
    inputs: EpochZkvmProofInputs,
    signal?: AbortSignal,
    epochNumber?: number,
  ): Promise<EpochZkvmProofResult> {
    signal?.throwIfAborted();
    const workDir = await mkdtemp(join(tmpdir(), 'epoch-prove-'));
    const outDir = join(workDir, 'out');
    const inputFile = join(workDir, 'input.bin');
    let finished: Promise<unknown> = Promise.resolve();
    try {
      await mkdir(outDir);
      await writeFile(inputFile, inputs.input);
      const timer = new Timer();
      const { run, whenDone } = this.runScript(['prove', inputFile, outDir], signal);
      finished = whenDone;
      const result = await run;
      if (result.spawnError) {
        throw new ProvingError(`Cannot run ${this.binPath}: ${result.spawnError.message}`, result.spawnError);
      }
      if (result.exitCode !== 0) {
        throw new ProvingError(`${this.binPath} exited with code ${result.exitCode}: ${tail(result.output)}`);
      }

      const steps = parseSteps(result.output);
      const digest = await readDigest(join(outDir, 'digest'), inputs.expectedDigest);
      const proof = await readOutput(join(outDir, 'proof'));
      this.log.info(`Proved the epoch`, { epochNumber, steps, proofBytes: proof.length, durationMs: timer.ms() });
      return new EpochZkvmProofResult(proof, digest, steps);
    } finally {
      // After an abort the script may still be winding down and reading its files, so the clean-up waits for it.
      const cleanup = () => rm(workDir, { recursive: true, force: true });
      if (signal?.aborted) {
        void finished.then(cleanup, cleanup);
      } else {
        await cleanup();
      }
    }
  }

  /**
   * Spawns the script in its own process group. `run` settles when the script exits, or rejects at once on abort;
   * `whenDone` settles when the script has exited.
   */
  private runScript(args: string[], signal?: AbortSignal) {
    let onAbort: (() => void) | undefined;
    let killTimer: NodeJS.Timeout | undefined;
    const exited = new Promise<ScriptRun>(resolve => {
      const child = spawn(this.binPath, args, { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
      let output = '';
      const collect = (chunk: Buffer) => {
        output = (output + chunk.toString()).slice(-OUTPUT_TAIL_CHARS * 4);
      };
      child.stdout.on('data', collect);
      child.stderr.on('data', collect);

      const killGroup = (killSignal: NodeJS.Signals) => {
        try {
          process.kill(-child.pid!, killSignal);
        } catch {
          // The group is gone already.
        }
      };
      onAbort = () => {
        if (child.pid === undefined) {
          return;
        }
        killGroup('SIGINT');
        killTimer = setTimeout(() => killGroup('SIGKILL'), KILL_AFTER_ABORT_MS);
        killTimer.unref();
      };
      signal?.addEventListener('abort', onAbort, { once: true });

      let settled = false;
      const settle = (result: ScriptRun) => {
        if (!settled) {
          settled = true;
          clearTimeout(killTimer);
          signal?.removeEventListener('abort', onAbort!);
          resolve(result);
        }
      };
      child.on('error', spawnError => settle({ exitCode: null, output, spawnError }));
      child.on('close', exitCode => settle({ exitCode, output }));
    });

    const aborted = new Promise<never>((_, reject) => {
      signal?.addEventListener('abort', () => reject(new AbortError('The epoch proof was aborted')), { once: true });
    });
    return { run: Promise.race([exited, aborted]), whenDone: exited };
  }
}

/** The prover of a node without an epoch prover executable configured: every epoch job fails and says what to set. */
export class UnconfiguredEpochProver implements Pick<ServerCircuitProver, 'proveEpochZkvm'> {
  public proveEpochZkvm(): Promise<EpochZkvmProofResult> {
    return Promise.reject(
      new ProvingError('Cannot prove the epoch: set EPOCH_PROVE_BIN_PATH to the epoch prover executable'),
    );
  }
}

/** The agent's prover: the epoch program through one executable, the leanVM aggregate's merges through another. */
export class ZkvmProver implements ServerCircuitProver {
  constructor(
    private readonly epoch: Pick<ServerCircuitProver, 'proveEpochZkvm'>,
    private readonly merges: Pick<ServerCircuitProver, 'proveLeanVmMerge'>,
  ) {}

  public proveEpochZkvm(inputs: EpochZkvmProofInputs, signal?: AbortSignal, epochNumber?: number) {
    return this.epoch.proveEpochZkvm(inputs, signal, epochNumber);
  }

  public proveLeanVmMerge(
    inputs: LeanVmMergeInputs,
    signal?: AbortSignal,
    epochNumber?: number,
  ): Promise<LeanVmMergeResult> {
    return this.merges.proveLeanVmMerge(inputs, signal, epochNumber);
  }
}

/** Returns the prover that runs the configured executables; a job whose executable is not configured fails. */
export function createZkvmProver(config: EpochProveConfig, bindings?: LoggerBindings): ServerCircuitProver {
  const epoch = config.epochProveBinPath
    ? new EpochProveBinProver(config.epochProveBinPath, bindings)
    : new UnconfiguredEpochProver();
  const merges =
    config.leanVmAggregatorBinPath && config.leanVmAggregatorLib
      ? new LeanVmAggregatorBinProver(
          config.leanVmAggregatorBinPath,
          config.leanVmAggregatorLib,
          config.leanVmAggregatorThreads ?? 0,
          bindings,
        )
      : new UnconfiguredLeanVmAggregator();
  return new ZkvmProver(epoch, merges);
}

function tail(output: string): string {
  return output.length > OUTPUT_TAIL_CHARS ? `...${output.slice(-OUTPUT_TAIL_CHARS)}` : output;
}

function parseSteps(output: string): number {
  const match = /steps=(\d+)/.exec(output);
  if (!match) {
    throw new ProvingError(`No step count in the epoch prover's output: ${tail(output)}`);
  }
  return Number(match[1]);
}

async function readOutput(path: string): Promise<Buffer> {
  try {
    return await readFile(path);
  } catch (err) {
    throw new ProvingError(`The epoch prover wrote no ${basename(path)}`, err as Error);
  }
}

async function readDigest(path: string, expectedDigest: Buffer32): Promise<Buffer32> {
  const bytes = await readOutput(path);
  if (bytes.length !== Buffer32.SIZE) {
    throw new ProvingError(`The epoch prover wrote a ${bytes.length}-byte digest, expected ${Buffer32.SIZE}`);
  }
  const digest = new Buffer32(bytes);
  if (!digest.equals(expectedDigest)) {
    throw new ProvingError(`The epoch program committed to ${digest} but L1 expects ${expectedDigest}`);
  }
  return digest;
}
