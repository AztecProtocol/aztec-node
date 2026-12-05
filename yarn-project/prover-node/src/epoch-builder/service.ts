import { UdsIpcClient } from '@aztec-foundation/ipc-runtime';

import { type ChildProcess, spawn } from 'node:child_process';

import { AsyncApi } from './generated/async.js';

/**
 * A running `aztec-epoch-builder` process and a client of it.
 *
 * The client in `./generated` is produced from the service's schema
 * (`aztec-rs/input-builders/aztec-epoch-builder/epoch_builder_schema.jsonc`) by
 * `aztec-rs/scripts/gen_epoch_builder_client.sh <this directory>/generated`; regenerate it after the schema changes.
 */
export class EpochBuilderService {
  private constructor(
    private readonly process: ChildProcess,
    private readonly client: UdsIpcClient,
    readonly api: AsyncApi,
  ) {}

  /** Starts the binary on `socket` (a `.sock` path under 108 bytes) and connects to it. */
  static async start(binary: string, socket: string, log: (message: string) => void = () => {}, args: string[] = []) {
    const child = spawn(binary, ['--socket', socket, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const exited = new Promise<never>((_, reject) => {
      child.on('exit', (code, signal) => reject(new Error(`${binary} exited early (${code ?? signal})`)));
    });
    child.stdout!.on('data', d => log(`builder: ${String(d).trimEnd()}`));
    child.stderr!.on('data', d => log(`builder: ${String(d).trimEnd()}`));
    const client = await Promise.race([UdsIpcClient.connect(socket, { connectTimeoutMs: 120_000 }), exited]);
    child.removeAllListeners('exit');
    return new EpochBuilderService(child, client, new AsyncApi(client));
  }

  /** Stops the process. */
  async stop() {
    await this.client.destroy().catch(() => {});
    this.process.kill('SIGTERM');
    await new Promise<void>(resolve => {
      if (this.process.exitCode !== null) {
        resolve();
      } else {
        this.process.once('exit', () => resolve());
      }
    });
  }
}
