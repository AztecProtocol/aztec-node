import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { type Logger, type LoggerBindings, createLogger } from '@aztec-labs/foundation/log';
import { SerialQueue } from '@aztec-labs/foundation/queue';
import { Timer } from '@aztec-labs/foundation/timer';
import { ProvingError } from '@aztec-labs/stdlib/errors';
import { type LeanVmMergeInputs, LeanVmMergeResult } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { type ChildProcessWithoutNullStreams, spawn } from 'child_process';
import { mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { createInterface } from 'readline';

const OUTPUT_TAIL_CHARS = 2000;

/** What one `serve` request answered. */
type Answer = { ok: true; json: Record<string, unknown> } | { ok: false; error: string };

/**
 * A `leanvm-aggregator serve` process: one command a line on stdin, one `ok <json>` or `err <message>` line on stdout
 * per command. The process compiles the merge program once, so it is kept across jobs.
 */
class ServeProcess {
  private readonly answers: ((line: string | undefined) => void)[] = [];
  private stderr = '';
  readonly exited: Promise<number | null>;

  constructor(private readonly child: ChildProcessWithoutNullStreams) {
    const lines = createInterface({ input: child.stdout });
    lines.on('line', line => this.answers.shift()?.(line));
    child.stderr.on('data', (d: Buffer) => {
      this.stderr = (this.stderr + d.toString()).slice(-OUTPUT_TAIL_CHARS);
    });
    this.exited = new Promise(resolve => {
      const done = (code: number | null) => {
        for (const answer of this.answers.splice(0)) {
          answer(undefined);
        }
        resolve(code);
      };
      child.on('close', done);
      child.on('error', () => done(null));
    });
  }

  get alive(): boolean {
    return this.child.exitCode === null && this.child.signalCode === null && !this.child.killed;
  }

  request(line: string): Promise<Answer> {
    return new Promise(resolve => {
      this.answers.push(answer => {
        if (answer === undefined) {
          resolve({ ok: false, error: `the aggregator exited: ${this.stderr.trim()}` });
        } else if (answer.startsWith('ok ')) {
          resolve({ ok: true, json: JSON.parse(answer.slice(3)) });
        } else {
          resolve({ ok: false, error: answer.replace(/^err /, '') });
        }
      });
      this.child.stdin.write(line + '\n');
    });
  }

  /** Kills the process and anything it started (it leads its own process group). */
  kill() {
    try {
      process.kill(-this.child.pid!, 'SIGKILL');
    } catch {
      this.child.kill('SIGKILL');
    }
  }
}

/**
 * Runs the epoch aggregate's merges (`LEANVM_MERGE` jobs) with the leanVM aggregator executable. The agent keeps one
 * `serve` process and sends it one job at a time: client proofs are wrapped (`leaf`), then merged from the chain of the
 * statements before them (`merge --prefix`); merge nodes are merged as they are. An abort kills the process; the next
 * job starts a new one.
 */
export class LeanVmAggregatorBinProver {
  private readonly log: Logger;
  private process?: ServeProcess;
  private readonly queue = new SerialQueue();

  constructor(
    private readonly binPath: string,
    private readonly lib: string,
    private readonly threads = 0,
    bindings?: LoggerBindings,
  ) {
    this.log = createLogger('prover-client:leanvm-aggregator-bin', bindings);
    this.queue.start();
  }

  public proveLeanVmMerge(inputs: LeanVmMergeInputs, signal?: AbortSignal, epochNumber?: number) {
    signal?.throwIfAborted();
    return this.queue.put(() => this.run(inputs, signal, epochNumber));
  }

  public async stop(): Promise<void> {
    this.process?.kill();
    this.process = undefined;
    await this.queue.end();
  }

  private serve(): ServeProcess {
    if (!this.process?.alive) {
      const child = spawn(this.binPath, ['--lib', this.lib, '--threads', String(this.threads), 'serve'], {
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: true,
      });
      this.process = new ServeProcess(child);
    }
    return this.process;
  }

  private async run(inputs: LeanVmMergeInputs, signal?: AbortSignal, epochNumber?: number) {
    signal?.throwIfAborted();
    const workDir = await mkdtemp(join(tmpdir(), 'leanvm-merge-'));
    const timer = new Timer();
    const proc = this.serve();
    let onAbort = () => {};
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => {
        proc.kill();
        reject(new AbortError('The leanVM merge was aborted'));
      };
    });
    aborted.catch(() => {});
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      const ask = async (line: string) => {
        const answer = await Promise.race([proc.request(line), aborted]);
        if (!answer.ok) {
          // A refused merge (children that do not verify or chain) fails the same way on every agent.
          const exited = !proc.alive;
          throw new ProvingError(`leanvm-aggregator: ${answer.error}`, undefined, /* retry */ exited);
        }
        return answer.json;
      };
      const out = join(workDir, 'out.node');
      let line = `merge --out ${out}`;
      if (inputs.isLeaf) {
        const names = ['left', 'right'];
        for (const [i, client] of inputs.clients.entries()) {
          const raw = join(workDir, `client${i}.vm`);
          const node = join(workDir, `client${i}.node`);
          await writeFile(raw, client.proof);
          await ask(
            `leaf --kind ${client.statement.kind} --d ${client.statement.digest.toString().replace(/^0x/, '')} --proof ${raw} --out ${node}`,
          );
          line += ` --${names[i]} ${node}`;
        }
        const prefix = join(workDir, 'prefix.json');
        const txs = inputs.prefix.map(s => ({ kind: s.kind, d: s.digest.toString().replace(/^0x/, '') }));
        await writeFile(prefix, JSON.stringify({ txs }));
        line += ` --prefix ${prefix}`;
      } else {
        for (const [i, merge] of inputs.merges.entries()) {
          const node = join(workDir, `child${i}.node`);
          await writeFile(node, merge);
          line += ` --${i === 0 ? 'left' : 'right'} ${node}`;
        }
      }
      const json = await ask(line);
      const result = new LeanVmMergeResult(
        await readFile(out),
        Buffer32.fromString(String(json.in)),
        Buffer32.fromString(String(json.out)),
        Number(json.cycles ?? 0),
      );
      this.log.verbose(`Merged ${inputs.isLeaf ? 'client proofs' : 'merges'}`, {
        epochNumber,
        cycles: result.cycles,
        mergeMs: json.ms,
        durationMs: timer.ms(),
      });
      return result;
    } finally {
      signal?.removeEventListener('abort', onAbort);
      if (signal?.aborted) {
        this.process = undefined;
      }
      await rm(workDir, { recursive: true, force: true });
    }
  }
}

/** The merges of a node without an aggregator configured: every merge fails and says what to set. */
export class UnconfiguredLeanVmAggregator {
  public proveLeanVmMerge(): Promise<LeanVmMergeResult> {
    return Promise.reject(
      new ProvingError(
        'Cannot merge leanVM proofs: set LEANVM_AGGREGATOR_BIN_PATH and LEANVM_AGGREGATOR_LIB',
        undefined,
        false,
      ),
    );
  }
}
