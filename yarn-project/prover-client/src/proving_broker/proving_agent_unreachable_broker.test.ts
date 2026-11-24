import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { sleep } from '@aztec-labs/foundation/sleep';
import { makeTracedFetch } from '@aztec-labs/telemetry-client';
import { createServer } from 'http';
import type { AddressInfo } from 'net';

import { MockProver } from '../test/mock_prover.js';
import { InlineProofStore } from './proof_store/index.js';
import { ProvingAgent } from './proving_agent.js';
import { createProvingJobBrokerClient, proverBrokerBackoff } from './rpc.js';

describe('proving agent with an unreachable broker', () => {
  const STOP_WITHIN_MS = 3000;

  let requests: number;
  let url: string;
  let server: ReturnType<typeof createServer>;
  let agent: ProvingAgent;

  beforeEach(async () => {
    requests = 0;
    // What a reverse proxy that is not the broker answers: a 405 with an HTML body.
    server = createServer((req, res) => {
      req.resume();
      requests++;
      res.writeHead(405, { 'content-type': 'text/html' }).end('<html>405 Not Allowed</html>');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const broker = createProvingJobBrokerClient(url, {}, makeTracedFetch(proverBrokerBackoff, false));
    agent = new ProvingAgent(broker, new InlineProofStore(), new MockProver(), undefined, 50);
    agent.start();
    await retryFastUntil(() => requests > 0, 'the agent calls the broker');
  });

  afterEach(async () => {
    await new Promise(resolve => server.close(resolve));
  });

  const returnsPromptly = async (stopping: Promise<void>) => {
    const outcome = await Promise.race([stopping.then(() => 'stopped'), sleep(STOP_WITHIN_MS).then(() => 'hung')]);
    expect(outcome).toBe('stopped');
  };

  it('stops while the broker keeps answering 405', async () => {
    await returnsPromptly(agent.stop());
  });

  it('drains while the broker keeps answering 405', async () => {
    await returnsPromptly(agent.drain());
  });
});
