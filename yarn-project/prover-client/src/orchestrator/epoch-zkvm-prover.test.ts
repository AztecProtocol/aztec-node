import { CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { sleep } from '@aztec-labs/foundation/sleep';
import { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import { type EpochZkvmProofInputs, EpochZkvmProofResult } from '@aztec-labs/stdlib/proofs';
import { BlockHeader } from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';
import { writeFile } from 'fs/promises';

import {
  type CheckpointZkvmInputs,
  type EpochInputSource,
  EpochZkvmProver,
  TopTreeCancelledError,
} from './epoch-zkvm-prover.js';

describe('EpochZkvmProver', () => {
  const epoch = EpochNumber(7);
  const proverId = EthAddress.random();
  const input = Buffer.from('the epoch program input');
  const digest = Buffer32.random();

  let checkpoints: CheckpointZkvmInputs[];
  let released: EpochNumber[];
  let finished: { epoch: EpochNumber; expected: { number: number; archiveRoot: string }[] }[];
  let finishError: Error | undefined;
  let inputSource: EpochInputSource;
  let jobInput: EpochZkvmProofInputs | undefined;
  let jobSignal: AbortSignal | undefined;
  let jobResult: () => Promise<EpochZkvmProofResult>;
  let facade: { proveEpochZkvm: (i: EpochZkvmProofInputs, s?: AbortSignal) => Promise<EpochZkvmProofResult> };

  beforeEach(async () => {
    const first = await Checkpoint.random(CheckpointNumber(1), { numBlocks: 1 });
    const second = await Checkpoint.random(CheckpointNumber(2), { numBlocks: 1 });
    checkpoints = [first, second].map(checkpoint => ({
      checkpoint,
      previousInboxRollingHash: Fr.random(),
      l2ToL1MsgsPerBlock: [],
      blobFields: [],
      previousBlockHeader: BlockHeader.empty(),
      previousArchiveSiblingPath: undefined as never,
    }));
    released = [];
    finished = [];
    finishError = undefined;
    jobInput = undefined;
    jobSignal = undefined;
    jobResult = () => Promise.resolve(new EpochZkvmProofResult(Buffer.alloc(64), digest, 1234));
    inputSource = {
      finish: async (e, expected, outPath) => {
        if (finishError) {
          throw finishError;
        }
        finished.push({
          epoch: e,
          expected: expected.map(c => ({ number: c.number, archiveRoot: `${c.archive.root}` })),
        });
        await writeFile(outPath, input);
        return { outPath, digest: digest.toBuffer() };
      },
      abort: e => {
        released.push(e);
        return Promise.resolve();
      },
    };
    facade = {
      proveEpochZkvm: async (i, s) => {
        jobInput = i;
        jobSignal = s;
        return await jobResult();
      },
    };
  });

  const makeProver = (mode: 'mock' | 'zisk-execute') =>
    new EpochZkvmProver({ proverId, ...(mode === 'zisk-execute' ? { facade, inputSource } : {}) });

  it('derives the public inputs L1 checks from the checkpoints', async () => {
    const [first, second] = checkpoints;
    const { publicInputs } = await makeProver('mock').prove(epoch, checkpoints);
    expect(publicInputs).toEqual({
      previousArchiveRoot: first.checkpoint.header.lastArchiveRoot,
      endArchiveRoot: second.checkpoint.archive.root,
      outHash: second.checkpoint.header.epochOutHash,
      previousInboxRollingHash: first.previousInboxRollingHash,
      endInboxRollingHash: second.checkpoint.header.inboxRollingHash,
      proverId: proverId.toField(),
    });
  });

  it('returns a zero proof with no digest and runs no job in mock mode', async () => {
    const proof = await makeProver('mock').prove(epoch, checkpoints);
    expect(proof.digest).toBeUndefined();
    expect(proof.proof.buffer.every(byte => byte === 0)).toBe(true);
    expect(jobInput).toBeUndefined();
  });

  it('runs the epoch program on the builder input and returns its digest with the same public inputs', async () => {
    const mock = await makeProver('mock').prove(epoch, checkpoints);
    const proof = await makeProver('zisk-execute').prove(epoch, checkpoints);
    expect(proof.digest).toEqual(digest);
    expect(proof.publicInputs).toEqual(mock.publicInputs);
    expect(proof.proof.withoutPublicInputs().length).toBe(64);
    expect(jobInput?.input).toEqual(input);
    expect(jobInput?.expectedDigest).toEqual(digest);
    expect(finished).toEqual([
      {
        epoch,
        expected: checkpoints.map(c => ({ number: c.checkpoint.number, archiveRoot: `${c.checkpoint.archive.root}` })),
      },
    ]);
  });

  it('releases the builder epoch once the proof is done', async () => {
    await makeProver('zisk-execute').prove(epoch, checkpoints);
    expect(released).toEqual([epoch]);
  });

  it('passes on the feeder error of a stale session without running a job', async () => {
    finishError = Object.assign(new Error('Epoch 7 is not open in the builder'), { retryable: true });
    await expect(makeProver('zisk-execute').prove(epoch, checkpoints)).rejects.toBe(finishError);
    expect(jobInput).toBeUndefined();
    expect(released).toEqual([]);
  });

  it('does not release the builder epoch when the job fails', async () => {
    jobResult = () => Promise.reject(new Error('the program committed another digest'));
    await expect(makeProver('zisk-execute').prove(epoch, checkpoints)).rejects.toThrow(/another digest/);
    expect(released).toEqual([]);
  });

  it('aborts the job when cancelled, and leaves the builder epoch open', async () => {
    jobResult = () => new Promise(() => {});
    const prover = makeProver('zisk-execute');
    const proving = prover.prove(epoch, checkpoints);
    proving.catch(() => {});
    while (!jobSignal) {
      await sleep(10);
    }
    prover.cancel({ abortJobs: true });
    await expect(proving).rejects.toBeInstanceOf(TopTreeCancelledError);
    expect(jobSignal.aborted).toBe(true);
    expect(released).toEqual([]);
  });

  it('keeps the job when cancelled without aborting jobs', async () => {
    jobResult = () => new Promise(() => {});
    const prover = makeProver('zisk-execute');
    const proving = prover.prove(epoch, checkpoints);
    proving.catch(() => {});
    while (!jobSignal) {
      await sleep(10);
    }
    prover.cancel({ abortJobs: false });
    expect(jobSignal.aborted).toBe(false);
  });

  it('rejects a proof requested after a cancel', async () => {
    const prover = makeProver('zisk-execute');
    prover.cancel();
    await expect(prover.prove(epoch, checkpoints)).rejects.toBeInstanceOf(TopTreeCancelledError);
  });
});
