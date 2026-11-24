import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { type Logger, type LoggerBindings, createLogger } from '@aztec-labs/foundation/log';
import { Timer } from '@aztec-labs/foundation/timer';
import { ProvingError } from '@aztec-labs/stdlib/errors';
import type { ServerCircuitProver } from '@aztec-labs/stdlib/interfaces/server';
import { type EpochZkvmProofInputs, EpochZkvmProofResult } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { spawn } from 'child_process';
import { mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import type { ZiskExecuteConfig } from './config.js';

/** The size of the public output the epoch program writes: the 32-byte digest, then zeros. */
export const ZISK_PUBLIC_OUTPUT_BYTES = 256;

/** The size of a pilfflonk proof, so the fake proof costs L1 the calldata a real one would. */
export const FAKE_PROOF_BYTES = 6752;

const OUTPUT_TAIL_CHARS = 2000;

type EmulatorRun = { exitCode: number | null; output: string };

/**
 * Runs the zkVM epoch program in ZisK's emulator instead of proving it. It fails when the execution fails or the
 * program does not commit to the expected digest, and otherwise returns a fake proof that L1's mock verifier accepts.
 */
export class ZiskExecuteProver implements ServerCircuitProver {
  private readonly log: Logger;

  constructor(
    private readonly elfPath: string,
    private readonly ziskemuPath: string = 'ziskemu',
    bindings?: LoggerBindings,
  ) {
    this.log = createLogger('prover-client:zisk-execute', bindings);
  }

  public async proveEpochZkvm(
    inputs: EpochZkvmProofInputs,
    signal?: AbortSignal,
    epochNumber?: number,
  ): Promise<EpochZkvmProofResult> {
    signal?.throwIfAborted();
    const workDir = await mkdtemp(join(tmpdir(), 'zisk-epoch-'));
    try {
      const inputFile = join(workDir, 'input.bin');
      const outputsFile = join(workDir, 'outputs.bin');
      await writeFile(inputFile, inputs.input);

      const timer = new Timer();
      const run = await this.runEmulator(['-e', this.elfPath, '-i', inputFile, '-o', outputsFile, '-m'], signal);
      if (run.exitCode !== 0) {
        throw new ProvingError(`ziskemu exited with code ${run.exitCode}: ${tail(run.output)}`);
      }

      const steps = parseSteps(run.output);
      const digest = checkOutputs(await readFile(outputsFile), inputs.expectedDigest);
      this.log.info(`Executed the epoch program`, { epochNumber, steps, durationMs: timer.ms() });
      return new EpochZkvmProofResult(Buffer.alloc(FAKE_PROOF_BYTES), digest, steps);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }

  private runEmulator(args: string[], signal?: AbortSignal): Promise<EmulatorRun> {
    return new Promise((resolve, reject) => {
      const child = spawn(this.ziskemuPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
      let output = '';
      const collect = (chunk: Buffer) => {
        output = (output + chunk.toString()).slice(-OUTPUT_TAIL_CHARS * 4);
      };
      child.stdout.on('data', collect);
      child.stderr.on('data', collect);

      const onAbort = () => child.kill('SIGKILL');
      signal?.addEventListener('abort', onAbort, { once: true });

      child.on('error', err => {
        signal?.removeEventListener('abort', onAbort);
        reject(new ProvingError(`Cannot run ${this.ziskemuPath}: ${err.message}`, err));
      });
      child.on('close', exitCode => {
        signal?.removeEventListener('abort', onAbort);
        if (signal?.aborted) {
          reject(new AbortError('The epoch program execution was aborted'));
        } else {
          resolve({ exitCode, output });
        }
      });
    });
  }
}

/** The prover of a node without a ZisK ELF configured: every epoch job fails and says what to configure. */
export class UnconfiguredZkvmProver implements ServerCircuitProver {
  public proveEpochZkvm(): Promise<EpochZkvmProofResult> {
    return Promise.reject(
      new ProvingError(
        'Cannot prove the epoch: set ZISK_EPOCH_ELF to the ZisK ELF of the epoch program (and ZISKEMU to the ziskemu path if it is not on the PATH)',
      ),
    );
  }
}

/** Returns the emulator prover when the configuration names an ELF, and a prover that rejects otherwise. */
export function createZkvmProver(config: ZiskExecuteConfig, bindings?: LoggerBindings): ServerCircuitProver {
  return config.ziskEpochElf
    ? new ZiskExecuteProver(config.ziskEpochElf, config.ziskemuPath || undefined, bindings)
    : new UnconfiguredZkvmProver();
}

function tail(output: string): string {
  return output.length > OUTPUT_TAIL_CHARS ? `...${output.slice(-OUTPUT_TAIL_CHARS)}` : output;
}

/** Reads the step count from ziskemu's metrics line, `steps=<n> duration=<seconds>`. */
function parseSteps(output: string): number {
  const match = /steps=(\d+)/.exec(output);
  if (!match) {
    throw new ProvingError(`No step count in ziskemu's output: ${tail(output)}`);
  }
  return Number(match[1]);
}

function checkOutputs(outputs: Buffer, expectedDigest: Buffer32): Buffer32 {
  if (outputs.length !== ZISK_PUBLIC_OUTPUT_BYTES) {
    throw new ProvingError(
      `The epoch program wrote ${outputs.length} output bytes, expected ${ZISK_PUBLIC_OUTPUT_BYTES}`,
    );
  }
  const digest = new Buffer32(outputs.subarray(0, Buffer32.SIZE));
  if (!digest.equals(expectedDigest)) {
    throw new ProvingError(`The epoch program committed to ${digest} but L1 expects ${expectedDigest}`);
  }
  if (!outputs.subarray(Buffer32.SIZE).every(byte => byte === 0)) {
    throw new ProvingError('The epoch program wrote non-zero output after the digest');
  }
  return digest;
}
