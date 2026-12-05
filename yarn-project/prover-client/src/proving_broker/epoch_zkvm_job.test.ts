import { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { promiseWithResolvers } from '@aztec-labs/foundation/promise';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { ProvingError } from '@aztec-labs/stdlib/errors';
import type { ServerCircuitProver } from '@aztec-labs/stdlib/interfaces/server';
import { EpochZkvmProofInputs, EpochZkvmProofResult } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';

import { TestBroker } from '../test/mock_prover.js';
import { BrokerCircuitProverFacade } from './broker_prover_facade.js';

type Handler = (inputs: EpochZkvmProofInputs, signal?: AbortSignal) => Promise<EpochZkvmProofResult>;

describe('epoch zkVM proving job', () => {
  let handler: Handler;
  let broker: TestBroker;
  let facade: BrokerCircuitProverFacade;

  const prover: ServerCircuitProver = {
    proveEpochZkvm: (inputs, signal) => handler(inputs, signal),
    proveLeanVmMerge: () => Promise.reject(new Error('no merges here')),
  };
  const makeInputs = (size = 1024) => new EpochZkvmProofInputs(randomBytes(size), new Buffer32(randomBytes(32)));

  beforeEach(async () => {
    broker = new TestBroker(1, prover);
    await broker.start();
    facade = new BrokerCircuitProverFacade(broker, broker.getProofStore(), undefined, 50);
    facade.start();
  });

  afterEach(async () => {
    await facade.stop();
    await broker.stop();
  });

  it('delivers the input to the agent and the result to the caller', async () => {
    handler = inputs =>
      Promise.resolve(new EpochZkvmProofResult(Buffer.alloc(16, 7), inputs.expectedDigest, inputs.input.length));
    const inputs = makeInputs(1024 * 1024);

    const result = await facade.proveEpochZkvm(inputs, undefined, EpochNumber(3));

    expect(result.toBuffer()).toEqual(
      new EpochZkvmProofResult(Buffer.alloc(16, 7), inputs.expectedDigest, inputs.input.length).toBuffer(),
    );
  });

  it('rejects the caller with the reason the agent failed with', async () => {
    handler = () => Promise.reject(new ProvingError('the epoch program failed'));

    await expect(facade.proveEpochZkvm(makeInputs())).rejects.toThrow('the epoch program failed');
  });

  it('aborts a running job and completes it when the same input is enqueued again', async () => {
    const release = promiseWithResolvers<void>();
    let started = false;
    handler = async inputs => {
      started = true;
      await release.promise;
      return new EpochZkvmProofResult(Buffer.alloc(0), inputs.expectedDigest, 5);
    };
    const inputs = makeInputs();
    const controller = new AbortController();

    const aborted = facade.proveEpochZkvm(inputs, controller.signal);
    const abortedRejection = expect(aborted).rejects.toThrow('Aborted');
    await retryFastUntil(() => started, 'the agent starts the job');
    controller.abort();
    await abortedRejection;

    const rerun = facade.proveEpochZkvm(inputs);
    release.resolve();
    expect((await rerun).steps).toBe(5);
  });
});
