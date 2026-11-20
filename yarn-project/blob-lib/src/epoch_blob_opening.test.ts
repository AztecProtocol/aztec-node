import { Buffer } from 'buffer';
import { BLOBS_PER_CHECKPOINT, FIELDS_PER_BLOB } from '@aztec-labs/constants';
import { times } from '@aztec-labs/foundation/collection';
import { BLS12Point } from '@aztec-labs/foundation/curves/bls12';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { bufferToHex } from '@aztec-labs/foundation/string';
import { fileURLToPath } from '@aztec-labs/foundation/url';
import { readFileSync } from 'fs';
import { dirname, resolve } from 'path';

import {
  computeEpochBlobOpening,
  getEpochBlobOpeningInputs,
  hashCheckpointBlobData,
  verifyEpochBlobOpening,
} from './epoch_blob_opening.js';

type Hex = `0x${string}`;
type VectorBlock = Hex[] | { count: number; seed: number };
type VectorCheckpoint = {
  blocks: VectorBlock[];
  blockHashes: Hex[];
  endMarker: Hex;
  f: Hex;
  commitments: Hex[];
  z: Hex;
  ys: Hex[];
  gamma: Hex;
  q: Hex;
  alpha: Hex;
};
type VectorCase = { name: string; checkpoints: VectorCheckpoint[]; d: Hex; e: Hex };

const vectors: { cases: VectorCase[] } = JSON.parse(
  readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures/epoch_blob_opening.json'), 'utf8'),
);

function blockFields(block: VectorBlock): Fr[] {
  return Array.isArray(block)
    ? block.map(f => Fr.fromHexString(f))
    : times(block.count, i => new Fr(BigInt(block.seed) + BigInt(i + 1)));
}

function blocksOf(vectorCase: VectorCase): Fr[][][] {
  return vectorCase.checkpoints.map(checkpoint => checkpoint.blocks.map(blockFields));
}

const compressed = (point: BLS12Point) => bufferToHex(point.compress());

describe('epoch blob opening', () => {
  describe.each(vectors.cases.map(c => [c.name, c] as const))('%s', (_name, vectorCase) => {
    let opening: Awaited<ReturnType<typeof computeEpochBlobOpening>>;

    beforeAll(async () => {
      opening = await computeEpochBlobOpening(blocksOf(vectorCase));
    });

    it('computes every checkpoint value of the epoch program', () => {
      const actual = opening.checkpoints.map(c => ({
        blockHashes: c.blockHashes.map(h => bufferToHex(h)),
        endMarker: c.endMarker.toString(),
        f: bufferToHex(c.dataHash),
        commitments: c.commitments.map(compressed),
        z: c.z.toString(),
        ys: c.ys.map(y => y.toString()),
        gamma: c.gamma.toString(),
        q: compressed(c.q),
        alpha: c.alpha.toString(),
      }));
      const expected = vectorCase.checkpoints.map(({ blocks: _blocks, ...values }) => values);
      expect(actual).toEqual(expected);
    });

    it("computes the epoch program's D and E, which the point evaluation accepts", () => {
      expect({ d: compressed(opening.d), e: compressed(opening.e) }).toEqual({ d: vectorCase.d, e: vectorCase.e });
      expect(verifyEpochBlobOpening(opening)).toBe(true);
      expect(getEpochBlobOpeningInputs(opening)).toEqual(vectorCase.d + vectorCase.e.slice(2));
    });

    it('a range that ends one checkpoint early opens to the prefix values', async () => {
      if (vectorCase.checkpoints.length < 2) {
        return;
      }
      const prefix = await computeEpochBlobOpening(blocksOf(vectorCase).slice(0, -1));
      expect(prefix.checkpoints).toEqual(opening.checkpoints.slice(0, -1));
      expect(verifyEpochBlobOpening(prefix)).toBe(true);
    });
  });

  it('the point evaluation rejects an opening whose D and E are of different ranges', () => {
    const [first, second] = vectors.cases;
    const d = BLS12Point.decompress(Buffer.from(first.d.slice(2), 'hex'));
    const e = BLS12Point.decompress(Buffer.from(second.e.slice(2), 'hex'));
    expect(verifyEpochBlobOpening({ d, e })).toBe(false);
    expect(verifyEpochBlobOpening({ d: e, e: d })).toBe(false);
  });

  it('a checkpoint without blocks, or with more fields than its blobs hold, is rejected', () => {
    expect(() => hashCheckpointBlobData([])).toThrow();
    const full = times(BLOBS_PER_CHECKPOINT * FIELDS_PER_BLOB - 1, i => new Fr(i + 1));
    expect(hashCheckpointBlobData([full]).fields).toHaveLength(BLOBS_PER_CHECKPOINT * FIELDS_PER_BLOB);
    expect(() => hashCheckpointBlobData([full, [Fr.ONE]])).toThrow();
  });
});
