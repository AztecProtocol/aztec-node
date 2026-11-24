import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { Timer } from '@aztec-labs/foundation/timer';
import { EpochZkvmProofInputs } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { existsSync } from 'fs';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { FAKE_PROOF_BYTES, ZISK_PUBLIC_OUTPUT_BYTES, ZiskExecuteProver } from './zisk_execute_prover.js';

const DIGEST = new Buffer32(Buffer.alloc(32, 0xab));

function outputsFor(digest: Buffer, trailing = Buffer.alloc(ZISK_PUBLIC_OUTPUT_BYTES - digest.length)) {
  return Buffer.concat([digest, trailing]);
}

describe('ZiskExecuteProver', () => {
  let workDir: string;
  let inputs: EpochZkvmProofInputs;

  beforeEach(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'zisk-execute-prover-test-'));
    inputs = new EpochZkvmProofInputs(Buffer.from('epoch input'), DIGEST);
  });

  afterEach(() => rm(workDir, { recursive: true, force: true }));

  /** Writes an executable that stands in for ziskemu: it copies `outputs` to the `-o` file, prints `stdout` and exits with `exitCode`. */
  const makeEmulator = async (opts: { outputs?: Buffer; stdout?: string; exitCode?: number; body?: string }) => {
    const script = join(workDir, 'ziskemu');
    const outputsFixture = join(workDir, 'fixture.bin');
    await writeFile(outputsFixture, opts.outputs ?? Buffer.alloc(0));
    await writeFile(
      script,
      [
        '#!/bin/bash',
        'while [ $# -gt 0 ]; do',
        '  case "$1" in -o) out="$2"; shift;; -i) input="$2"; shift;; esac',
        '  shift',
        'done',
        `cp "${outputsFixture}" "$out"`,
        `cp "$input" "${join(workDir, 'seen-input.bin')}"`,
        opts.body ?? '',
        `echo "${opts.stdout ?? 'steps=1234 duration=0.5'}"`,
        `exit ${opts.exitCode ?? 0}`,
      ].join('\n'),
    );
    await chmod(script, 0o755);
    return new ZiskExecuteProver('program.elf', script);
  };

  it('returns a fake proof, the digest and the step count, and gives the emulator the input', async () => {
    const prover = await makeEmulator({ outputs: outputsFor(DIGEST.toBuffer()) });

    const result = await prover.proveEpochZkvm(inputs);

    expect(result.digest.equals(DIGEST)).toBe(true);
    expect(result.steps).toBe(1234);
    expect(result.proof).toEqual(Buffer.alloc(FAKE_PROOF_BYTES));
    expect(await readFile(join(workDir, 'seen-input.bin'))).toEqual(inputs.input);
  });

  it('fails with the end of the emulator output when it exits with an error', async () => {
    const prover = await makeEmulator({ exitCode: 3, stdout: 'guest panicked at the check' });

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/code 3.*guest panicked at the check/s);
  });

  it('fails when the program commits to another digest', async () => {
    const prover = await makeEmulator({ outputs: outputsFor(Buffer.alloc(32, 0xcd)) });

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/committed to/);
  });

  it('fails when the output after the digest is not zero', async () => {
    const trailing = Buffer.alloc(ZISK_PUBLIC_OUTPUT_BYTES - 32);
    trailing[100] = 1;
    const prover = await makeEmulator({ outputs: outputsFor(DIGEST.toBuffer(), trailing) });

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/non-zero/);
  });

  it('fails when the output has the wrong size', async () => {
    const prover = await makeEmulator({ outputs: DIGEST.toBuffer() });

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/output bytes/);
  });

  it('fails when the emulator reports no steps', async () => {
    const prover = await makeEmulator({ outputs: outputsFor(DIGEST.toBuffer()), stdout: 'done' });

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/No step count/);
  });

  it('fails when the emulator cannot be started', async () => {
    const prover = new ZiskExecuteProver('program.elf', join(workDir, 'missing-ziskemu'));

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/Cannot run/);
  });

  it('kills the emulator on abort', async () => {
    const pidFile = join(workDir, 'pid');
    const prover = await makeEmulator({ body: `echo $$ > "${pidFile}"; exec sleep 30` });
    const controller = new AbortController();

    const proving = prover.proveEpochZkvm(inputs, controller.signal);
    const assertion = expect(proving).rejects.toThrow(AbortError);
    await retryFastUntil(
      async () => existsSync(pidFile) && (await readFile(pidFile, 'utf-8')).trim() !== '',
      'the emulator starts',
    );
    controller.abort();
    await assertion;

    const pid = Number((await readFile(pidFile, 'utf-8')).trim());
    expect(() => process.kill(pid, 0)).toThrow();
  });

  it('does not start the emulator when already aborted', async () => {
    const prover = await makeEmulator({ outputs: outputsFor(DIGEST.toBuffer()) });

    await expect(prover.proveEpochZkvm(inputs, AbortSignal.abort())).rejects.toThrow();
    expect(existsSync(join(workDir, 'seen-input.bin'))).toBe(false);
  });
});

describe('ZiskExecuteProver on a recorded epoch', () => {
  const elf = process.env.ZISK_EPOCH_ELF;
  const inputPath = process.env.ZISK_EPOCH_INPUT;
  const ziskemu = process.env.ZISKEMU;
  const digestPath = inputPath?.replace(/\.bin$/, '.out');
  const available =
    !!elf && !!inputPath && !!digestPath && existsSync(elf) && existsSync(inputPath) && existsSync(digestPath);

  (available ? it : it.skip)(
    'executes the epoch program and commits to the recorded digest',
    async () => {
      const input = await readFile(inputPath!);
      const digest = new Buffer32((await readFile(digestPath!)).subarray(0, 32));
      const prover = new ZiskExecuteProver(elf!, ziskemu || undefined);

      const timer = new Timer();
      const result = await prover.proveEpochZkvm(new EpochZkvmProofInputs(input, digest));
      const seconds = timer.ms() / 1000;
      // eslint-disable-next-line no-console
      console.log(`Executed the epoch program: ${result.steps} steps in ${seconds} s`);

      expect(result.digest.equals(digest)).toBe(true);
      expect(result.steps).toBeGreaterThan(0);
    },
    10 * 60_000,
  );
});
