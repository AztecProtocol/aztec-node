import { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { retryUntil } from '@aztec-labs/foundation/retry';
import { LeanVmAggregatorBinProver } from '@aztec-labs/prover-client';
import { LeanVmClientProof, LeanVmTxStatement } from '@aztec-labs/stdlib/proofs';
import { readFileSync } from 'fs';

import { LeanVmAggregator } from './aggregator.js';

/**
 * The aggregator against the real `leanvm-aggregator` (leanvm-bake `crates/turbo_aggregator`) on an epoch manifest of
 * raw client proofs (`aztec_turbo/aggregator/make_manifest.py --raw`): checkpoints arrive one after another and the
 * root must be the batch aggregate, byte for byte. Skipped unless LEANVM_AGGREGATOR_BIN_PATH, LEANVM_AGGREGATOR_LIB,
 * LEANVM_AGG_TEST_MANIFEST and LEANVM_AGG_TEST_EXPECTED (the batch aggregate of the manifest's first
 * LEANVM_AGG_TEST_N txs) are set.
 */
const { LEANVM_AGGREGATOR_BIN_PATH: bin, LEANVM_AGGREGATOR_LIB: lib } = process.env;
const { LEANVM_AGG_TEST_MANIFEST: manifest, LEANVM_AGG_TEST_EXPECTED: expectedPath } = process.env;
const run = bin && lib && manifest && expectedPath ? it : it.skip;

describe('LeanVmAggregator with leanvm-aggregator', () => {
  run(
    'gives the batch aggregate when checkpoints arrive one at a time',
    async () => {
      const n = Number(process.env.LEANVM_AGG_TEST_N ?? 8);
      const entries: { kind: number; d: string; proof: string }[] = JSON.parse(readFileSync(manifest!, 'utf-8')).txs;
      const txs = entries.slice(0, n).map((e, i) => ({
        getTxHash: () => `tx${i}`,
        leanVmClientProof: new LeanVmClientProof(
          new LeanVmTxStatement(e.kind, Buffer32.fromString(e.d)),
          readFileSync(e.proof),
        ),
      }));
      const prover = new LeanVmAggregatorBinProver(bin!, lib!);
      const agg = new LeanVmAggregator(() => prover);
      const epoch = EpochNumber(72);
      // Checkpoints of 3, 1, 4, 3, 1, ... txs; the last one only once every merge before it has finished, so the time
      // after it is the right edge's alone.
      const sizes = [3, 1, 4];
      const checkpoints: { number: number; archiveRoot: string }[] = [];
      let started = Date.now();
      for (let start = 0, k = 0; start < n; k++) {
        const size = Math.min(sizes[k % sizes.length], n - start);
        const number = k + 1;
        if (start + size === n) {
          await retryUntil(() => agg.getStatus(epoch).running.length === 0, 'the merges so far', 3600, 0.1);
        }
        const tail = Date.now();
        agg.addCheckpoint(
          epoch,
          { number, archiveRoot: `a${number}`, lastArchiveRoot: `a${number - 1}`, lastBlock: number },
          txs.slice(start, start + size),
        );
        checkpoints.push({ number, archiveRoot: `a${number}` });
        start += size;
        started = tail;
      }
      const proof = await agg.getAggregate(epoch, checkpoints);
      // eslint-disable-next-line no-console
      console.log(
        `aggregate of ${n} txs: ${proof.length} bytes, ${(Date.now() - started) / 1000} s after the last checkpoint (${agg.getStatus(epoch).done.length} nodes)`,
      );
      expect(proof.equals(readFileSync(expectedPath!))).toBe(true);
      await agg.stop();
      await prover.stop();
    },
    3_600_000,
  );
});
