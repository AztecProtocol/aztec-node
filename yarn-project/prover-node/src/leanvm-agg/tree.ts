/**
 * The canonical merge tree of an epoch aggregate of `n` transactions (leanvm-bake `crates/turbo_aggregator/src/shape.rs`,
 * `aztec_turbo/AGGREGATOR.md`): fixed by `n`, built left to right.
 *
 * Node `(level, index)` covers the transactions `[index * 2^level, min((index + 1) * 2^level, n))` and exists when that
 * range is not empty. Level 1 merges the client proofs of its range (two, or one for an odd last one) from the chain of
 * the transactions before it. A higher node merges its two children when the right one exists and otherwise carries its
 * left child up unchanged. The root is `(level, 0)` for the least `level >= 1` with `2^level >= n`.
 *
 * A node whose range is full is the same node for every epoch that contains its range, so it can be merged before the
 * epoch's size is known: only the right edge waits for it.
 */

export type NodeId = { level: number; index: number };

export type Step =
  | { kind: 'leaf'; lo: number; hi: number }
  | { kind: 'merge'; left: NodeId; right: NodeId }
  | { kind: 'carry'; child: NodeId };

export const nodeName = (id: NodeId) => `L${id.level}-${id.index}`;

/** The node's range in an epoch of `n` transactions. */
export function range(id: NodeId, n: number): { lo: number; hi: number } {
  const size = 2 ** id.level;
  return { lo: Math.min(id.index * size, n), hi: Math.min((id.index + 1) * size, n) };
}

export function exists(id: NodeId, n: number): boolean {
  return id.level >= 1 && id.index * 2 ** id.level < n;
}

export function rootLevel(n: number): number {
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`An epoch aggregate needs a transaction, got ${n}`);
  }
  let level = 1;
  while (2 ** level < n) {
    level++;
  }
  return level;
}

export function root(n: number): NodeId {
  return { level: rootLevel(n), index: 0 };
}

export function step(n: number, id: NodeId): Step {
  if (!exists(id, n)) {
    throw new Error(`${nodeName(id)} is not a node of an epoch of ${n}`);
  }
  if (id.level === 1) {
    return { kind: 'leaf', ...range(id, n) };
  }
  const left = { level: id.level - 1, index: 2 * id.index };
  const right = { level: id.level - 1, index: 2 * id.index + 1 };
  return exists(right, n) ? { kind: 'merge', left, right } : { kind: 'carry', child: left };
}

/** The node whose proof stands for `id`: carries followed down. */
export function resolve(n: number, id: NodeId): NodeId {
  let s = step(n, id);
  while (s.kind === 'carry') {
    id = s.child;
    s = step(n, id);
  }
  return id;
}

/** Every merge of the epoch's tree (leaves and merges, no carries), children before parents. */
export function plan(n: number): { id: NodeId; step: Step }[] {
  const out: { id: NodeId; step: Step }[] = [];
  for (let level = 1; level <= rootLevel(n); level++) {
    const count = Math.ceil(n / 2 ** level);
    for (let index = 0; index < count; index++) {
      const id = { level, index };
      const s = step(n, id);
      if (s.kind !== 'carry') {
        out.push({ id, step: s });
      }
    }
  }
  return out;
}

/** The merges a prefix of `m` transactions fixes: every node whose full range lies in `[0, m)`, children first. */
export function fullNodes(m: number): { id: NodeId; step: Step }[] {
  const out: { id: NodeId; step: Step }[] = [];
  for (let level = 1; 2 ** level <= m; level++) {
    for (let index = 0; index < Math.floor(m / 2 ** level); index++) {
      const id = { level, index };
      out.push({ id, step: step(m, id) });
    }
  }
  return out;
}

/**
 * A node's identity across epoch sizes: its position and the end of its range. A full node has the same key in every
 * epoch that holds its range; a right-edge node's key names the size it was built for.
 */
export function nodeKey(id: NodeId, n: number): string {
  return `${nodeName(id)}@${range(id, n).hi}`;
}
