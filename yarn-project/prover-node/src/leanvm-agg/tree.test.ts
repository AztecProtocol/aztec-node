import { fullNodes, nodeKey, nodeName, plan, resolve, root, step } from './tree.js';

/** The batch tree of `leanvm-bench turbo-agg --arity 2`: pairs at each level, an odd node carried up. */
function batchMerges(n: number): number {
  let level = Math.ceil(n / 2);
  let merges = level;
  while (level > 1) {
    merges += Math.floor(level / 2);
    level = Math.ceil(level / 2);
  }
  return merges;
}

describe('canonical leanVM merge tree', () => {
  it('has the batch aggregator merge count for every size', () => {
    for (let n = 1; n < 300; n++) {
      expect(plan(n).length).toBe(batchMerges(n));
    }
  });

  it('builds epoch-72 (79 txs) in 79 merges over 7 levels', () => {
    const p = plan(79);
    const perLevel = [1, 2, 3, 4, 5, 6, 7].map(l => p.filter(x => x.id.level === l).length);
    expect(perLevel).toEqual([40, 20, 10, 5, 2, 1, 1]);
    expect(root(79)).toEqual({ level: 7, index: 0 });
    expect(step(79, { level: 1, index: 39 })).toEqual({ kind: 'leaf', lo: 78, hi: 79 });
  });

  it('carries an odd node up', () => {
    expect(step(5, { level: 2, index: 1 })).toEqual({ kind: 'carry', child: { level: 1, index: 2 } });
    expect(resolve(5, { level: 2, index: 1 })).toEqual({ level: 1, index: 2 });
    expect(nodeName(resolve(1, root(1)))).toBe('L1-0');
  });

  it('fixes a full node for every larger epoch', () => {
    for (let m = 1; m < 70; m++) {
      for (const { id, step: s } of fullNodes(m)) {
        for (let n = m; n < 140; n += 7) {
          expect(step(n, id)).toEqual(s);
          expect(nodeKey(id, n)).toBe(nodeKey(id, m));
        }
      }
    }
  });

  it('builds the batch tree from the full nodes of the prefixes plus the right edge', () => {
    for (let n = 1; n < 70; n++) {
      const keys = new Set<string>();
      for (let m = 1; m <= n; m++) {
        fullNodes(m).forEach(({ id }) => keys.add(nodeKey(id, m)));
      }
      plan(n).forEach(({ id }) => keys.add(nodeKey(id, n)));
      expect(keys).toEqual(new Set(plan(n).map(({ id }) => nodeKey(id, n))));
    }
  });
});
