import { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { retryUntil } from '@aztec-labs/foundation/retry';
import { EpochZkvmProofInputs } from '@aztec-labs/stdlib/proofs';
import { existsSync } from 'fs';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { TestBroker } from '../test/mock_prover.js';
import { EpochProveBinProver, ZkvmProver } from '../zkvm/epoch_prove_bin_prover.js';
import { UnconfiguredLeanVmAggregator } from '../zkvm/leanvm_aggregator_bin_prover.js';
import { BrokerCircuitProverFacade } from './broker_prover_facade.js';

describe('cancelling an epoch zkVM proof', () => {
  let workDir: string;
  let broker: TestBroker;
  let facade: BrokerCircuitProverFacade;

  beforeEach(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'epoch-zkvm-cancel-test-'));
    const script = join(workDir, 'epoch_prove.sh');
    await writeFile(
      script,
      [
        '#!/bin/bash',
        `echo $$ > "${join(workDir, 'pid')}"`,
        `trap 'echo interrupted > "${join(workDir, 'interrupted')}"; exit 130' INT`,
        'sleep 60 & wait',
      ].join('\n'),
    );
    await chmod(script, 0o755);

    broker = new TestBroker(
      1,
      new ZkvmProver(new EpochProveBinProver(script), new UnconfiguredLeanVmAggregator()),
      undefined,
      100,
    );
    await broker.start();
    facade = new BrokerCircuitProverFacade(broker, broker.getProofStore(), undefined, 50);
    facade.start();
  });

  afterEach(async () => {
    await facade.stop();
    await broker.stop();
    await rm(workDir, { recursive: true, force: true });
  });

  it('interrupts the epoch prover when the broker aborts the job and no other job is queued', async () => {
    const inputs = new EpochZkvmProofInputs(randomBytes(64), new Buffer32(randomBytes(32)));
    const controller = new AbortController();

    const proving = facade.proveEpochZkvm(inputs, controller.signal, EpochNumber(16));
    const rejection = expect(proving).rejects.toThrow('Aborted');
    await retryUntil(
      async () => existsSync(join(workDir, 'pid')) && (await readFile(join(workDir, 'pid'), 'utf-8')).trim() !== '',
      'the epoch prover starts',
      10,
      0.05,
    );
    controller.abort();
    await rejection;

    await retryUntil(() => existsSync(join(workDir, 'interrupted')), 'the epoch prover gets SIGINT', 5, 0.1);
  });
});
