import { CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { existsSync } from 'fs';
import { mkdtemp, readFile, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { type AggInputTranscoder, LeanVmAggInputSource, LeanVmNativeInputSource } from './input-source.js';

describe('LeanVmAggInputSource', () => {
  let dir: string;
  const epoch = EpochNumber(3);
  const checkpoints = [1, 2].map(n => ({ number: CheckpointNumber(n), archive: { root: new Fr(n) } }));
  const digest = Buffer.alloc(32, 9);

  const builder = {
    finish: async (_epoch: EpochNumber, _expected: unknown, outPath: string) => {
      await writeFile(outPath, 'chonk input');
      return { outPath, digest };
    },
    abort: () => Promise.resolve(),
  };
  /** Writes `<chonk input> + <aggregate>` to the output. */
  const transcode: AggInputTranscoder = async (chonk, aggregate, out) =>
    writeFile(out, Buffer.concat([await readFile(chonk), Buffer.from(' + '), await readFile(aggregate)]));

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'agg-input-source-test-'));
  });

  afterEach(() => rm(dir, { recursive: true, force: true }));

  it("writes the builder's input with the aggregate of the same checkpoints and keeps the builder's digest", async () => {
    const asked: unknown[] = [];
    const aggregator = {
      getAggregate: (e: EpochNumber, expected: readonly { number: number; archiveRoot: string }[]) => {
        asked.push({ e, expected });
        return Promise.resolve(Buffer.from('aggregate'));
      },
    };
    const source = new LeanVmAggInputSource(builder, aggregator, transcode);
    const out = join(dir, 'input.bin');

    const result = await source.finish(epoch, checkpoints, out);

    expect(result.digest.equals(digest)).toBe(true);
    expect((await readFile(out)).toString()).toBe('chonk input + aggregate');
    expect(asked).toEqual([
      {
        e: epoch,
        expected: [
          { number: 1, archiveRoot: new Fr(1).toString() },
          { number: 2, archiveRoot: new Fr(2).toString() },
        ],
      },
    ]);
    expect(existsSync(`${out}.chonk`) || existsSync(`${out}.agg`)).toBe(false);
  });

  it('fails when the aggregate cannot be had, and leaves no file behind', async () => {
    const aggregator = { getAggregate: () => Promise.reject(new Error('no aggregate')) };
    const source = new LeanVmAggInputSource(builder, aggregator, transcode);
    const out = join(dir, 'input.bin');

    await expect(source.finish(epoch, checkpoints, out)).rejects.toThrow('no aggregate');
    expect(existsSync(out) || existsSync(`${out}.chonk`)).toBe(false);
  });
});

describe('LeanVmNativeInputSource', () => {
  let dir: string;
  const epoch = EpochNumber(4);
  const checkpoints = [5, 6].map(n => ({ number: CheckpointNumber(n), archive: { root: new Fr(n) } }));
  const digest = Buffer.alloc(32, 7);

  /** A builder on the aggregate route: its input is its frames followed by the aggregate it was given. */
  const builder = {
    finish: async (_e: EpochNumber, _x: unknown, outPath: string, options: { aggregatePath?: string }) => {
      const aggregate = options.aggregatePath ? await readFile(options.aggregatePath) : Buffer.alloc(0);
      await writeFile(outPath, Buffer.concat([Buffer.from('frames + '), aggregate]));
      return { outPath, digest };
    },
    abort: () => Promise.resolve(),
  };

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'agg-native-source-test-'));
  });

  afterEach(() => rm(dir, { recursive: true, force: true }));

  it('gives the builder the aggregate of the same checkpoints at its finish, with no transcoding', async () => {
    const asked: unknown[] = [];
    const aggregator = {
      getAggregate: (e: EpochNumber, expected: readonly { number: number; archiveRoot: string }[]) => {
        asked.push({ e, expected: expected.map(c => c.number) });
        return Promise.resolve(Buffer.from('root'));
      },
    };
    const out = join(dir, 'input.bin');
    const result = await new LeanVmNativeInputSource(builder, aggregator).finish(epoch, checkpoints, out);
    expect(result).toEqual({ outPath: out, digest });
    expect((await readFile(out)).toString()).toBe('frames + root');
    expect(asked).toEqual([{ e: epoch, expected: [5, 6] }]);
    expect(existsSync(`${out}.agg`)).toBe(false);
  });

  it('fails when the builder refuses the aggregate, and leaves no aggregate file', async () => {
    const refusing = { ...builder, finish: () => Promise.reject(new Error('the aggregate does not verify')) };
    const aggregator = { getAggregate: () => Promise.resolve(Buffer.from('bad')) };
    const out = join(dir, 'input.bin');
    await expect(new LeanVmNativeInputSource(refusing, aggregator).finish(epoch, checkpoints, out)).rejects.toThrow(
      'does not verify',
    );
    expect(existsSync(`${out}.agg`)).toBe(false);
  });
});
