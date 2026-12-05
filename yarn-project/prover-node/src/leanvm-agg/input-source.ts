import type { CheckpointNumber, EpochNumber } from '@aztec-labs/foundation/branded-types';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EpochInputSource } from '@aztec-labs/prover-client/orchestrator';
import { spawn } from 'node:child_process';
import { rm, writeFile } from 'node:fs/promises';

import type { LeanVmAggregator } from './aggregator.js';

/** Writes the leanVM aggregate epoch input from the builder's chonk-epoch input and the epoch's aggregate proof. */
export type AggInputTranscoder = (chonkInput: string, aggregate: string, outPath: string) => Promise<void>;

/**
 * The epoch input of the aggregate route: the epoch input builder writes the epoch's input as it does for Chonk
 * transactions, the aggregator supplies the root of the epoch's leanVM merge tree, and the transcoder replaces each
 * transaction's proof frames with its kernel public inputs and the tail with the aggregate. The digest is the builder's:
 * the aggregate route commits to the same output.
 */
export class LeanVmAggInputSource implements EpochInputSource {
  constructor(
    private readonly builder: EpochInputSource,
    private readonly aggregator: Pick<LeanVmAggregator, 'getAggregate'>,
    private readonly transcode: AggInputTranscoder,
  ) {}

  public async finish(
    epoch: EpochNumber,
    expected: readonly { number: CheckpointNumber; archive: { root: Fr } }[],
    outPath: string,
  ): Promise<{ outPath: string; digest: Buffer }> {
    const chonkPath = `${outPath}.chonk`;
    const aggPath = `${outPath}.agg`;
    try {
      const [built, aggregate] = await Promise.all([
        this.builder.finish(epoch, expected, chonkPath),
        this.aggregator.getAggregate(
          epoch,
          expected.map(c => ({ number: c.number, archiveRoot: c.archive.root.toString() })),
        ),
      ]);
      await writeFile(aggPath, aggregate);
      await this.transcode(built.outPath, aggPath, outPath);
      return { outPath, digest: built.digest };
    } finally {
      await Promise.all([rm(chonkPath, { force: true }), rm(aggPath, { force: true })]);
    }
  }

  /** Releases the builder's epoch. The aggregator keeps its nodes until the epoch expires: a later session reuses them. */
  public abort(epoch: EpochNumber): Promise<void> {
    return this.builder.abort(epoch);
  }
}

/** The epoch input builder of the leanVM aggregate route, which takes the epoch's aggregate at its finish. */
export interface AggregateTakingBuilder {
  finish(
    epoch: EpochNumber,
    expected: readonly { number: CheckpointNumber; archive: { root: Fr } }[],
    outPath: string,
    options: { aggregatePath?: string },
  ): Promise<{ outPath: string; digest: Buffer }>;
  abort(epoch: EpochNumber): Promise<void>;
}

/**
 * The epoch input of the aggregate route, built natively: the builder runs the leanVM aggregate route (its
 * transactions carry their leanVM statements, no Chonk proof), and its finish takes the root of the epoch's merge tree
 * as the input's tail. Nothing is transcoded. The builder verifies the aggregate against the epoch's statement before
 * it writes the input.
 */
export class LeanVmNativeInputSource implements EpochInputSource {
  constructor(
    private readonly builder: AggregateTakingBuilder,
    private readonly aggregator: Pick<LeanVmAggregator, 'getAggregate'>,
  ) {}

  public async finish(
    epoch: EpochNumber,
    expected: readonly { number: CheckpointNumber; archive: { root: Fr } }[],
    outPath: string,
  ): Promise<{ outPath: string; digest: Buffer }> {
    const aggPath = `${outPath}.agg`;
    try {
      const aggregate = await this.aggregator.getAggregate(
        epoch,
        expected.map(c => ({ number: c.number, archiveRoot: c.archive.root.toString() })),
      );
      await writeFile(aggPath, aggregate);
      const built = await this.builder.finish(epoch, expected, outPath, { aggregatePath: aggPath });
      return { outPath, digest: built.digest };
    } finally {
      await rm(aggPath, { force: true });
    }
  }

  /** Releases the builder's epoch; the aggregator keeps its nodes until the epoch expires. */
  public abort(epoch: EpochNumber): Promise<void> {
    return this.builder.abort(epoch);
  }
}

/** Runs Turbo's `leanvm-agg-epoch-input-builder --chonk-input <in> --aggregate <agg> -o <out>`. */
export function binaryTranscoder(binary: string): AggInputTranscoder {
  return (chonkInput, aggregate, outPath) =>
    new Promise((resolve, reject) => {
      const child = spawn(binary, ['--chonk-input', chonkInput, '--aggregate', aggregate, '-o', outPath], {
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      let stderr = '';
      child.stderr.on('data', (d: Buffer) => (stderr = (stderr + d.toString()).slice(-4000)));
      child.on('error', reject);
      child.on('close', code =>
        code === 0 ? resolve() : reject(new Error(`${binary} exited with code ${code}: ${stderr.trim()}`)),
      );
    });
}
