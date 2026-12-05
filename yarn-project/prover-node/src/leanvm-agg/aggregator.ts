import type { EpochNumber } from '@aztec-labs/foundation/branded-types';
import { type Logger, createLogger } from '@aztec-labs/foundation/log';
import { type PromiseWithResolvers, promiseWithResolvers } from '@aztec-labs/foundation/promise';
import {
  type LeanVmClientProof,
  LeanVmMergeInputs,
  type LeanVmMergeResult,
  getLeanVmClientProof,
} from '@aztec-labs/stdlib/proofs';
import { Buffer } from 'buffer';

import { type NodeId, type Step, fullNodes, nodeKey, nodeName, plan, range, resolve, root } from './tree.js';

/** Runs one merge of the aggregate: the broker facade in a node, a stand-in in tests. */
export interface LeanVmMergeProver {
  /** Merges the inputs' children and returns the node. */
  proveLeanVmMerge(
    inputs: LeanVmMergeInputs,
    signal?: AbortSignal,
    epochNumber?: EpochNumber,
  ): Promise<LeanVmMergeResult>;
}

/** A checkpoint as the aggregator orders it. */
export interface AggCheckpoint {
  number: number;
  archiveRoot: string;
  /** The archive root before it: its predecessor's `archiveRoot`. */
  lastArchiveRoot: string;
  /** Its last block's number, for prunes. */
  lastBlock: number;
}

/** A transaction in epoch order: its hash and its client proof (undefined until the tx carries one). */
export interface AggTx {
  hash: string;
  client: LeanVmClientProof | undefined;
}

/** The checkpoints the aggregator holds for the epoch are not the ones the session expected. */
export class StaleAggregateError extends Error {
  readonly retryable = true;
  constructor(message: string) {
    super(message);
    this.name = 'StaleAggregateError';
  }
}

/** A transaction of the epoch has no leanVM client proof, so the epoch has no aggregate. */
export class MissingClientProofError extends Error {
  constructor(
    message: string,
    public readonly txHash: string,
  ) {
    super(message);
    this.name = 'MissingClientProofError';
  }
}

/** A merge failed on every attempt. */
export class MergeFailedError extends Error {
  constructor(
    message: string,
    public readonly node: string,
  ) {
    super(message);
    this.name = 'MergeFailedError';
  }
}

type Running = { token: number; controller: AbortController; attempts: number };
type Target = { n: number; waiters: PromiseWithResolvers<Buffer>[] };

type EpochTree = {
  epoch: EpochNumber;
  checkpoints: (AggCheckpoint & { txEnd: number })[];
  /** Checkpoints that arrived before their predecessor. */
  pending: { checkpoint: AggCheckpoint; txs: AggTx[] }[];
  txs: AggTx[];
  /** Finished nodes by `nodeKey`. */
  done: Map<string, LeanVmMergeResult>;
  running: Map<string, Running>;
  attempts: Map<string, number>;
  /** Epoch sizes a session waits for the root of. */
  targets: Map<number, Target>;
};

export interface LeanVmAggregatorConfig {
  /** Attempts per merge before the epoch's waiters are failed (the broker retries a failed job on its own too). */
  maxAttempts?: number;
}

/**
 * The prover node's leanVM epoch aggregate (plan node R5). As checkpoints are fed, their transactions are appended to
 * their epoch in order and every merge of the canonical tree (`tree.ts`) that the prefix fixes goes to the prover as a
 * `LEANVM_MERGE` job. A session asks for the root of the epoch's first `n` transactions with `getAggregate`, which merges
 * the right edge for that `n` and resolves with the aggregate proof the epoch program verifies.
 *
 * Prunes drop the transactions above the last block kept and every node whose range reaches them; the nodes below
 * stay. Nothing is persisted: a restarted node merges the epoch again (the broker answers jobs it still holds).
 */
export class LeanVmAggregator {
  private readonly log: Logger;
  private readonly trees = new Map<EpochNumber, EpochTree>();
  private nextToken = 1;
  private readonly maxAttempts: number;

  constructor(
    private readonly prover: () => LeanVmMergeProver,
    config: LeanVmAggregatorConfig = {},
    private readonly clientProofOf: (tx: object) => LeanVmClientProof | undefined = getLeanVmClientProof,
    log?: Logger,
  ) {
    this.log = log ?? createLogger('prover-node:leanvm-aggregator');
    this.maxAttempts = config.maxAttempts ?? 3;
  }

  public stop(): Promise<void> {
    for (const epoch of [...this.trees.keys()]) {
      this.abort(epoch);
    }
    return Promise.resolve();
  }

  /** Adds a checkpoint's transactions, in block and tx order, to its epoch. Checkpoints may arrive out of order. */
  public addCheckpoint(
    epoch: EpochNumber,
    checkpoint: AggCheckpoint,
    txs: readonly { getTxHash(): { toString(): string } }[],
  ) {
    const tree = this.tree(epoch);
    const known = tree.checkpoints.find(c => c.number === checkpoint.number);
    if (known) {
      if (known.archiveRoot !== checkpoint.archiveRoot) {
        throw new Error(`Epoch ${epoch} already holds a different checkpoint ${checkpoint.number}; prune it first`);
      }
      return;
    }
    const entries = txs.map(tx => ({ hash: tx.getTxHash().toString(), client: this.clientProofOf(tx) }));
    tree.pending = tree.pending.filter(p => p.checkpoint.number !== checkpoint.number);
    tree.pending.push({ checkpoint, txs: entries });
    for (let next = this.nextPending(tree); next; next = this.nextPending(tree)) {
      tree.pending.splice(tree.pending.indexOf(next), 1);
      tree.txs.push(...next.txs);
      tree.checkpoints.push({ ...next.checkpoint, txEnd: tree.txs.length });
    }
    this.schedule(tree);
  }

  /**
   * The aggregate proof of the epoch made of exactly `expected` (its first checkpoints, in order): the root of the
   * canonical tree over their transactions. Resolves with an empty buffer for an epoch without transactions.
   */
  public getAggregate(
    epoch: EpochNumber,
    expected: readonly { number: number; archiveRoot: string }[],
  ): Promise<Buffer> {
    const tree = this.trees.get(epoch);
    const have = tree?.checkpoints.slice(0, expected.length) ?? [];
    if (
      !tree ||
      have.length !== expected.length ||
      have.some((c, i) => c.number !== expected[i].number || c.archiveRoot !== expected[i].archiveRoot)
    ) {
      return Promise.reject(
        new StaleAggregateError(
          `Epoch ${epoch} holds checkpoints [${have.map(c => c.number).join(', ')}], not [${expected.map(c => c.number).join(', ')}]`,
        ),
      );
    }
    const n = have.at(-1)?.txEnd ?? 0;
    if (n === 0) {
      return Promise.resolve(Buffer.alloc(0));
    }
    const missing = tree.txs.slice(0, n).find(tx => !tx.client);
    if (missing) {
      return Promise.reject(
        new MissingClientProofError(
          `Transaction ${missing.hash} of epoch ${epoch} has no leanVM client proof`,
          missing.hash,
        ),
      );
    }
    const target = tree.targets.get(n) ?? { n, waiters: [] };
    tree.targets.set(n, target);
    const waiter = promiseWithResolvers<Buffer>();
    target.waiters.push(waiter);
    // A new request gets fresh attempts for merges that failed before.
    tree.attempts.clear();
    this.schedule(tree);
    this.settleTargets(tree);
    return waiter.promise;
  }

  /** Drops every transaction above `lastKeptBlock` and the nodes whose range reaches one. */
  public prune(lastKeptBlock: number): void {
    for (const tree of this.trees.values()) {
      const keep = tree.checkpoints.filter(c => c.lastBlock <= lastKeptBlock);
      tree.pending = tree.pending.filter(p => p.checkpoint.lastBlock <= lastKeptBlock);
      if (keep.length === tree.checkpoints.length) {
        continue;
      }
      const m = keep.at(-1)?.txEnd ?? 0;
      this.log.info(`Pruning epoch ${tree.epoch}'s aggregate to ${m} transactions`, {
        epoch: tree.epoch,
        txs: m,
        lastKeptBlock,
      });
      tree.checkpoints = keep;
      tree.txs = tree.txs.slice(0, m);
      for (const key of [...tree.done.keys()]) {
        if (hiOf(key) > m) {
          tree.done.delete(key);
        }
      }
      for (const [key, job] of [...tree.running]) {
        if (hiOf(key) > m) {
          job.controller.abort();
          tree.running.delete(key);
        }
      }
      for (const [n, target] of [...tree.targets]) {
        if (n > m) {
          tree.targets.delete(n);
          for (const w of target.waiters) {
            w.reject(new StaleAggregateError(`Epoch ${tree.epoch} was pruned below ${n} transactions`));
          }
        }
      }
      this.schedule(tree);
    }
  }

  /** Forgets every epoch up to `epoch`, aborting their merges. */
  public expire(epoch: EpochNumber): void {
    for (const e of [...this.trees.keys()]) {
      if (e <= epoch) {
        this.abort(e);
      }
    }
  }

  /** Forgets the epoch, aborting its merges and failing its waiters. */
  public abort(epoch: EpochNumber): void {
    const tree = this.trees.get(epoch);
    if (!tree) {
      return;
    }
    this.trees.delete(epoch);
    for (const job of tree.running.values()) {
      job.controller.abort();
    }
    for (const target of tree.targets.values()) {
      for (const w of target.waiters) {
        w.reject(new StaleAggregateError(`Epoch ${epoch}'s aggregate was aborted`));
      }
    }
  }

  /** What the aggregator holds for an epoch: for metrics and tests. */
  public getStatus(epoch: EpochNumber) {
    const tree = this.trees.get(epoch);
    return {
      txs: tree?.txs.length ?? 0,
      checkpoints: tree?.checkpoints.map(c => c.number) ?? [],
      done: [...(tree?.done.keys() ?? [])].sort(),
      running: [...(tree?.running.keys() ?? [])].sort(),
    };
  }

  private tree(epoch: EpochNumber): EpochTree {
    let tree = this.trees.get(epoch);
    if (!tree) {
      tree = {
        epoch,
        checkpoints: [],
        pending: [],
        txs: [],
        done: new Map(),
        running: new Map(),
        attempts: new Map(),
        targets: new Map(),
      };
      this.trees.set(epoch, tree);
    }
    return tree;
  }

  private nextPending(tree: EpochTree) {
    const last = tree.checkpoints.at(-1);
    if (!last) {
      // The epoch's first checkpoint: the feeder hands checkpoints over in chain order, so the lowest one waiting.
      return tree.pending.reduce<EpochTree['pending'][number] | undefined>(
        (low, p) => (!low || p.checkpoint.number < low.checkpoint.number ? p : low),
        undefined,
      );
    }
    return tree.pending.find(
      p => p.checkpoint.number === last.number + 1 && p.checkpoint.lastArchiveRoot === last.archiveRoot,
    );
  }

  /** The number of leading transactions whose client proof is known. */
  private prefix(tree: EpochTree): number {
    const i = tree.txs.findIndex(tx => !tx.client);
    return i === -1 ? tree.txs.length : i;
  }

  /** Starts every merge whose children are done and that is not running, done or out of attempts. */
  private schedule(tree: EpochTree): void {
    if (this.trees.get(tree.epoch) !== tree) {
      return;
    }
    const m = this.prefix(tree);
    const candidates = new Map<string, { id: NodeId; step: Step; n: number }>();
    for (const { id, step } of fullNodes(m)) {
      candidates.set(nodeKey(id, m), { id, step, n: m });
    }
    for (const n of tree.targets.keys()) {
      if (n <= m) {
        for (const { id, step } of plan(n)) {
          candidates.set(nodeKey(id, n), { id, step, n });
        }
      }
    }
    for (const [key, c] of candidates) {
      if (tree.done.has(key) || tree.running.has(key) || (tree.attempts.get(key) ?? 0) >= this.maxAttempts) {
        continue;
      }
      const inputs = this.inputsOf(tree, c.step, c.n);
      if (inputs) {
        this.start(tree, key, c.id, inputs);
      }
    }
  }

  private childOf(tree: EpochTree, id: NodeId, n: number): LeanVmMergeResult | undefined {
    return tree.done.get(nodeKey(resolve(n, id), n));
  }

  private inputsOf(tree: EpochTree, step: Step, n: number): LeanVmMergeInputs | undefined {
    if (step.kind === 'leaf') {
      const clients = tree.txs.slice(step.lo, step.hi).map(tx => tx.client!);
      const prefix = tree.txs.slice(0, step.lo).map(tx => tx.client!.statement);
      return LeanVmMergeInputs.ofClients(clients, prefix);
    }
    if (step.kind === 'merge') {
      const left = this.childOf(tree, step.left, n);
      const right = this.childOf(tree, step.right, n);
      if (!left || !right) {
        return undefined;
      }
      return LeanVmMergeInputs.ofMerges(left.node, right.node);
    }
    return undefined;
  }

  private start(tree: EpochTree, key: string, id: NodeId, inputs: LeanVmMergeInputs) {
    const job: Running = {
      token: this.nextToken++,
      controller: new AbortController(),
      attempts: (tree.attempts.get(key) ?? 0) + 1,
    };
    tree.running.set(key, job);
    tree.attempts.set(key, job.attempts);
    void this.prover()
      .proveLeanVmMerge(inputs, job.controller.signal, tree.epoch)
      .then(
        result => this.finished(tree, key, id, job, result),
        err => this.failed(tree, key, job, err),
      );
  }

  private isCurrent(tree: EpochTree, key: string, job: Running) {
    return this.trees.get(tree.epoch) === tree && tree.running.get(key)?.token === job.token;
  }

  private finished(tree: EpochTree, key: string, id: NodeId, job: Running, result: LeanVmMergeResult) {
    if (!this.isCurrent(tree, key, job)) {
      return;
    }
    tree.running.delete(key);
    if (id.level === 1 && range(id, hiOf(key)).lo === 0 && !result.chainIn.isZero()) {
      this.failed(tree, key, job, new Error(`${nodeName(id)} does not start the chain at zero`));
      return;
    }
    tree.done.set(key, result);
    this.log.debug(`Merged ${key} of epoch ${tree.epoch}`, { epoch: tree.epoch, node: key, cycles: result.cycles });
    this.schedule(tree);
    this.settleTargets(tree);
  }

  private failed(tree: EpochTree, key: string, job: Running, err: unknown) {
    if (!this.isCurrent(tree, key, job)) {
      return;
    }
    tree.running.delete(key);
    const message = err instanceof Error ? err.message : String(err);
    if (job.attempts < this.maxAttempts) {
      this.log.warn(`Merge ${key} of epoch ${tree.epoch} failed, retrying`, { epoch: tree.epoch, node: key, message });
      this.schedule(tree);
      return;
    }
    this.log.error(`Merge ${key} of epoch ${tree.epoch} failed ${job.attempts} times`, err, { node: key });
    for (const [n, target] of [...tree.targets]) {
      if (plan(n).some(p => nodeKey(p.id, n) === key)) {
        tree.targets.delete(n);
        for (const w of target.waiters) {
          w.reject(new MergeFailedError(`Merge ${key} of epoch ${tree.epoch} failed: ${message}`, key));
        }
      }
    }
  }

  private settleTargets(tree: EpochTree) {
    for (const [n, target] of [...tree.targets]) {
      const r = resolve(n, root(n));
      const result = tree.done.get(nodeKey(r, n));
      if (!result) {
        continue;
      }
      tree.targets.delete(n);
      if (!result.chainIn.isZero()) {
        for (const w of target.waiters) {
          w.reject(new Error(`The root of epoch ${tree.epoch} does not start the chain at zero`));
        }
        continue;
      }
      const proof = result.aggregateProof();
      this.log.info(`The aggregate of epoch ${tree.epoch} over ${n} transactions is ready`, {
        epoch: tree.epoch,
        txs: n,
        bytes: proof.length,
      });
      for (const w of target.waiters) {
        w.resolve(proof);
      }
    }
  }
}

function hiOf(key: string): number {
  return Number(key.slice(key.indexOf('@') + 1));
}
