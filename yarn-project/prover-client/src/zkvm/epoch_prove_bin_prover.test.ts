import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { EpochZkvmProofInputs } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { existsSync } from 'fs';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { EpochProveBinProver } from './epoch_prove_bin_prover.js';

const DIGEST = new Buffer32(Buffer.alloc(32, 0xab));
const PROOF = Buffer.alloc(6752, 7);

describe('EpochProveBinProver', () => {
  let workDir: string;
  let inputs: EpochZkvmProofInputs;

  beforeEach(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'epoch-prove-bin-prover-test-'));
    inputs = new EpochZkvmProofInputs(Buffer.from('epoch input'), DIGEST);
  });

  afterEach(() => rm(workDir, { recursive: true, force: true }));

  /** Writes an executable that stands in for the epoch prover: it records its input, then runs `body`. */
  const makeScript = async (body: string) => {
    const script = join(workDir, 'epoch_prove.sh');
    await writeFile(
      script,
      [
        '#!/bin/bash',
        'mode="$1"; input="$2"; out="$3"',
        '[ "$mode" = prove ] || { echo "unexpected mode $mode"; exit 2; }',
        `cp "$input" "${join(workDir, 'seen-input.bin')}"`,
        body,
      ].join('\n'),
    );
    await chmod(script, 0o755);
    return new EpochProveBinProver(script);
  };

  const writeOutputs = async (digest: Buffer32) => {
    const proofFixture = join(workDir, 'proof.fixture');
    const digestFixture = join(workDir, 'digest.fixture');
    await writeFile(proofFixture, PROOF);
    await writeFile(digestFixture, digest.toBuffer());
    return `cp "${proofFixture}" "$out/proof"; cp "${digestFixture}" "$out/digest"`;
  };

  it('returns the proof, the digest and the step count, and gives the script the input', async () => {
    const prover = await makeScript(`${await writeOutputs(DIGEST)}\necho "steps=1234"`);

    const result = await prover.proveEpochZkvm(inputs);

    expect(result.proof.equals(PROOF)).toBe(true);
    expect(result.digest.equals(DIGEST)).toBe(true);
    expect(result.steps).toBe(1234);
    expect((await readFile(join(workDir, 'seen-input.bin'))).toString()).toBe('epoch input');
  });

  it('fails with the tail of the output when the script fails', async () => {
    const prover = await makeScript('echo "the coordinator is down"; exit 3');

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/code 3: .*the coordinator is down/s);
  });

  it('fails when the digest is not the one L1 expects', async () => {
    const prover = await makeScript(`${await writeOutputs(new Buffer32(Buffer.alloc(32, 0xcd)))}\necho "steps=1"`);

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/but L1 expects/);
  });

  it('fails when the executable does not exist', async () => {
    const prover = new EpochProveBinProver(join(workDir, 'missing'));

    await expect(prover.proveEpochZkvm(inputs)).rejects.toThrow(/Cannot run/);
  });

  it('sends SIGINT to the script and its children on abort', async () => {
    const pidFile = join(workDir, 'child-pid');
    const marker = join(workDir, 'got-sigint');
    const prover = await makeScript(
      `bash -c 'trap "echo child > \\"${marker}\\"; exit 0" INT; echo $$ > "${pidFile}"; sleep 30 & wait'`,
    );
    const controller = new AbortController();

    const proving = prover.proveEpochZkvm(inputs, controller.signal);
    const assertion = expect(proving).rejects.toThrow(AbortError);
    await retryFastUntil(
      async () => existsSync(pidFile) && (await readFile(pidFile, 'utf-8')).trim() !== '',
      'the child starts',
    );
    controller.abort();
    await assertion;

    await retryFastUntil(() => existsSync(marker), 'the child gets SIGINT');
  });
});
