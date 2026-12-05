import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { AbortError } from '@aztec-labs/foundation/error';
import { retryFastUntil } from '@aztec-labs/foundation/retry';
import { ProvingError } from '@aztec-labs/stdlib/errors';
import { LeanVmClientProof, LeanVmMergeInputs, LeanVmTxStatement } from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';
import { existsSync } from 'fs';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { LeanVmAggregatorBinProver } from './leanvm_aggregator_bin_prover.js';

const IN = 'aa'.repeat(32);
const OUT = 'bb'.repeat(32);

describe('LeanVmAggregatorBinProver', () => {
  let workDir: string;
  let prover: LeanVmAggregatorBinProver | undefined;

  beforeEach(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'leanvm-aggregator-bin-test-'));
  });

  afterEach(async () => {
    await prover?.stop();
    prover = undefined;
    await rm(workDir, { recursive: true, force: true });
  });

  /**
   * An executable standing in for `leanvm-aggregator serve`: it logs its arguments and each command, keeps a copy of
   * any `--prefix` file, writes `--out`, and answers with `onMerge` (a bash snippet run for `merge`).
   */
  const makeServe = async (
    onMerge = `echo "ok {\\"ms\\":1,\\"cycles\\":7,\\"in\\":\\"${IN}\\",\\"out\\":\\"${OUT}\\"}"`,
  ) => {
    const script = join(workDir, 'aggregator.sh');
    await writeFile(
      script,
      [
        '#!/bin/bash',
        `echo "$@" >> "${join(workDir, 'argv')}"`,
        'while read -r cmd rest; do',
        `  echo "$cmd $rest" >> "${join(workDir, 'commands')}"`,
        '  set -- $rest; out=""; prefix=""',
        '  while [ $# -gt 0 ]; do case "$1" in --out) out="$2"; shift 2;; --prefix) prefix="$2"; shift 2;; *) shift;; esac; done',
        `  [ -n "$prefix" ] && cp "$prefix" "${join(workDir, 'seen-prefix.json')}"`,
        '  if [ "$cmd" = leaf ]; then echo leafnode > "$out"; echo "ok {\\"op\\":\\"leaf\\"}"; continue; fi',
        '  printf "\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00node" > "$out"',
        `  ${onMerge}`,
        'done',
      ].join('\n'),
    );
    await chmod(script, 0o755);
    prover = new LeanVmAggregatorBinProver(script, '/lib/agg.manifest', 2);
    return prover;
  };

  const statement = (kind: number, byte: number) => new LeanVmTxStatement(kind, new Buffer32(Buffer.alloc(32, byte)));
  const leafInputs = () =>
    LeanVmMergeInputs.ofClients(
      [
        new LeanVmClientProof(statement(0, 2), Buffer.from('p2')),
        new LeanVmClientProof(statement(1, 3), Buffer.from('p3')),
      ],
      [statement(1, 0), statement(0, 1)],
    );

  it('wraps the clients, merges them from their prefix and returns the node and its chain pair', async () => {
    const p = await makeServe();

    const result = await p.proveLeanVmMerge(leafInputs());

    expect(result.chainIn.equals(Buffer32.fromString(IN))).toBe(true);
    expect(result.chainOut.equals(Buffer32.fromString(OUT))).toBe(true);
    expect(result.cycles).toBe(7);
    expect(result.aggregateProof().toString()).toBe('node');
    const commands = (await readFile(join(workDir, 'commands'), 'utf-8')).trim().split('\n');
    expect(commands.map(c => c.split(' ')[0])).toEqual(['leaf', 'leaf', 'merge']);
    expect(commands[0]).toContain(`--kind 0 --d ${'02'.repeat(32)}`);
    expect(commands[1]).toContain(`--kind 1 --d ${'03'.repeat(32)}`);
    expect(commands[2]).toMatch(/--left \S+client0.node --right \S+client1.node --prefix/);
    const prefix = JSON.parse(await readFile(join(workDir, 'seen-prefix.json'), 'utf-8'));
    expect(prefix.txs).toEqual([
      { kind: 1, d: '00'.repeat(32) },
      { kind: 0, d: '01'.repeat(32) },
    ]);
    expect(await readFile(join(workDir, 'argv'), 'utf-8')).toBe('--lib /lib/agg.manifest --threads 2 serve\n');
  });

  it('merges two merge nodes and keeps one process for every job', async () => {
    const p = await makeServe();

    await p.proveLeanVmMerge(LeanVmMergeInputs.ofMerges(Buffer.from('L'), Buffer.from('R')));
    await p.proveLeanVmMerge(leafInputs());

    const commands = (await readFile(join(workDir, 'commands'), 'utf-8')).trim().split('\n');
    expect(commands[0]).toMatch(/^merge --out \S+ --left \S+child0.node --right \S+child1.node$/);
    expect((await readFile(join(workDir, 'argv'), 'utf-8')).trim().split('\n')).toHaveLength(1);
  });

  it('fails without a retry when the aggregator refuses the merge', async () => {
    const p = await makeServe('echo "err the merge refused: ProvingFailed"');

    const err = await p.proveLeanVmMerge(leafInputs()).catch(e => e);

    expect(err).toBeInstanceOf(ProvingError);
    expect(err.message).toMatch(/the merge refused/);
    expect(err.retry).toBe(false);
  });

  it('fails with a retry when the aggregator dies, and starts a new one for the next job', async () => {
    const marker = join(workDir, 'died-once');
    const p = await makeServe(
      `if [ ! -e "${marker}" ]; then touch "${marker}"; exit 1; fi; echo "ok {\\"in\\":\\"${IN}\\",\\"out\\":\\"${OUT}\\"}"`,
    );

    const err = await p.proveLeanVmMerge(leafInputs()).catch(e => e);
    expect(err).toBeInstanceOf(ProvingError);
    expect(err.retry).toBe(true);

    await expect(p.proveLeanVmMerge(leafInputs())).resolves.toBeDefined();
    expect((await readFile(join(workDir, 'argv'), 'utf-8')).trim().split('\n')).toHaveLength(2);
  });

  it('kills the aggregator on abort and rejects with an AbortError', async () => {
    const started = join(workDir, 'merging');
    const p = await makeServe(`touch "${started}"; sleep 30`);
    const controller = new AbortController();

    const proving = p.proveLeanVmMerge(leafInputs(), controller.signal);
    const assertion = expect(proving).rejects.toThrow(AbortError);
    await retryFastUntil(() => existsSync(started), 'the merge starts');
    controller.abort();
    await assertion;
  });
});
