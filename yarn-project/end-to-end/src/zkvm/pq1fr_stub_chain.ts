import { MAX_NOTE_HASHES_PER_TX, MAX_NULLIFIERS_PER_TX, PUBLIC_DATA_TREE_HEIGHT } from '@aztec-labs/constants';
import { BlockNumber, CheckpointNumber, IndexWithinCheckpoint } from '@aztec-labs/foundation/branded-types';
import { times } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { SiblingPath } from '@aztec-labs/foundation/trees';
import { ProtocolContractAddress } from '@aztec-labs/protocol-contracts';
import { STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS } from '@aztec-labs/standard-contracts/multi-call-entrypoint';
import { BlockHash, GENESIS_CHECKPOINT_HEADER_HASH } from '@aztec-labs/stdlib/block';
import { GasFees } from '@aztec-labs/stdlib/gas';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import type { PrivateKernelTailCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { LogCursor, type LogResult, type PrivateLogsQuery, SiloedTag } from '@aztec-labs/stdlib/logs';
import {
  AppendOnlyTreeSnapshot,
  MerkleTreeId,
  PublicDataTreeLeafPreimage,
  PublicDataWitness,
} from '@aztec-labs/stdlib/trees';
import {
  BlockHeader,
  GlobalVariables,
  type PrivateExecutionResult,
  PrivateSimulationResult,
  type Tx,
  TxHash,
} from '@aztec-labs/stdlib/tx';
import { Buffer } from 'buffer';

/** The effects of a mined tx: unique note hashes, siloed nullifiers (protocol nullifier first) and private logs. */
export type MinedTx = { txHash: TxHash; noteHashes: Fr[]; nullifiers: Fr[]; privateLogs: Fr[][] };

type Block = { header: BlockHeader; hash: BlockHash; txs: MinedTx[] };

/** Rewrites (or drops, by returning undefined) a private log as one node view serves it. */
export type LogView = (logData: Fr[], tx: MinedTx, logIndex: number) => Fr[] | undefined;

const MAX_LOGS_PER_TAG = 20;

/**
 * An in-process chain for PXE tests: blocks of mined tx effects, served through the AztecNode calls a PXE makes to sync
 * and discover notes (headers and tips, tagged private logs with their tx effects, note hash and nullifier lookups).
 * Txs are mined from the PXE's own simulated tail outputs. There is no world state: no public storage, no membership
 * witnesses, no public execution.
 */
export class StubChain {
  readonly blocks: Block[] = [];
  readonly calls: Record<string, number> = {};
  readonly sent: Tx[] = [];

  private constructor(
    private readonly chainId: number,
    private readonly version: number,
  ) {}

  /** A chain with the empty genesis block 0 and `emptyBlocks - 1` more empty blocks. */
  static async create(chainId: number, version: number, emptyBlocks = 2): Promise<StubChain> {
    const chain = new StubChain(chainId, version);
    for (let i = 0; i < emptyBlocks; i++) {
      await chain.mine([]);
    }
    return chain;
  }

  get tip(): BlockNumber {
    return BlockNumber(this.blocks.length - 1);
  }

  /** Appends a block holding `txs`; refuses a tx whose nullifier is already in the chain, as a sequencer does. */
  async mine(txs: MinedTx[]): Promise<BlockNumber> {
    const seen = new Set(this.blocks.flatMap(b => b.txs.flatMap(tx => tx.nullifiers.map(n => n.toString()))));
    for (const tx of txs) {
      for (const n of tx.nullifiers) {
        if (seen.has(n.toString())) {
          throw new Error(`stub chain: duplicate nullifier ${n} in tx ${tx.txHash}`);
        }
        seen.add(n.toString());
      }
    }
    const blockNumber = BlockNumber(this.blocks.length);
    const header = BlockHeader.empty({
      globalVariables: GlobalVariables.empty({
        blockNumber,
        chainId: new Fr(this.chainId),
        version: new Fr(this.version),
        timestamp: BigInt(blockNumber),
      }),
    });
    this.blocks.push({ header, hash: await header.hash(), txs });
    return blockNumber;
  }

  /** The tx a simulation describes (its tail public inputs: unique note hashes, siloed nullifiers and logs). */
  static async minedTxOf(
    privateExecutionResult: PrivateExecutionResult,
    publicInputs: PrivateKernelTailCircuitPublicInputs,
  ): Promise<MinedTx> {
    const tx = await new PrivateSimulationResult(privateExecutionResult, publicInputs).toSimulatedTx();
    const end = publicInputs.forRollup?.end;
    if (!end) {
      throw new Error('stub chain: only private-only txs can be mined');
    }
    return {
      txHash: tx.getTxHash(),
      noteHashes: end.noteHashes.filter(h => !h.isZero()),
      nullifiers: end.nullifiers.filter(n => !n.isZero()),
      privateLogs: end.privateLogs.filter(l => !l.isEmpty()).map(l => l.getEmittedFields()),
    };
  }

  /** The private logs of the chain whose tag (field 0) is `tag`. */
  logsWithTag(tag: Fr): { tx: MinedTx; logIndex: number; logData: Fr[] }[] {
    return this.blocks.flatMap(b =>
      b.txs.flatMap(tx =>
        tx.privateLogs.flatMap((logData, logIndex) => (logData[0].equals(tag) ? [{ tx, logIndex, logData }] : [])),
      ),
    );
  }

  /** An AztecNode served from this chain; `view` rewrites the private logs this node returns. */
  node(view?: LogView): AztecNode {
    const impl: Record<string, (...args: any[]) => unknown> = {
      getNodeInfo: () => ({
        nodeVersion: 'pq1fr-stub-chain',
        l1ChainId: this.chainId,
        rollupVersion: this.version,
        enr: undefined,
        l1ContractAddresses: {
          rollupAddress: EthAddress.ZERO,
          registryAddress: EthAddress.ZERO,
          inboxAddress: EthAddress.ZERO,
          outboxAddress: EthAddress.ZERO,
          feeJuiceAddress: EthAddress.ZERO,
          stakingAssetAddress: EthAddress.ZERO,
          feeJuicePortalAddress: EthAddress.ZERO,
          governanceAddress: EthAddress.ZERO,
          coinIssuerAddress: EthAddress.ZERO,
          rewardDistributorAddress: EthAddress.ZERO,
          governanceProposerAddress: EthAddress.ZERO,
        },
        protocolContractAddresses: {
          classRegistry: ProtocolContractAddress.ContractClassRegistry,
          feeJuice: ProtocolContractAddress.FeeJuice,
          instanceRegistry: ProtocolContractAddress.ContractInstanceRegistry,
          multiCallEntrypoint: STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS,
        },
        realProofs: true,
        txsLimits: { gas: { daGas: 117_668, l2Gas: 6_540_000 } },
      }),
      getBlock: (param: unknown) => {
        const d = this.blockData(param);
        return d && { ...d, hash: d.blockHash, number: d.header.getBlockNumber() };
      },
      getBlockData: (param: unknown) => this.blockData(param),
      getBlockNumber: () => this.tip,
      getChainTips: () => {
        const tip = { number: this.tip, hash: this.blocks[this.tip].hash.toString() };
        const checkpointed = {
          block: tip,
          checkpoint: {
            number: CheckpointNumber.fromBlockNumber(this.tip),
            hash: GENESIS_CHECKPOINT_HEADER_HASH.toString(),
          },
        };
        return { proposed: tip, checkpointed, proven: checkpointed, finalized: checkpointed };
      },
      getContract: () => undefined,
      getContractClass: () => undefined,
      getPrivateLogsByTags: (query: PrivateLogsQuery) => this.privateLogsByTags(query, view),
      getPublicLogsByTags: (query: { tags: unknown[] }) => query.tags.map(() => []),
      findLeavesIndexes: (ref: unknown, treeId: MerkleTreeId, leaves: Fr[]) => this.findLeaves(ref, treeId, leaves),
      getCurrentMinFees: () => new GasFees(1, 1),
      getPredictedMinFees: () => [new GasFees(1, 1)],
      getMaxPriorityFees: () => GasFees.empty(),
      getPublicStorageAt: () => Fr.ZERO,
      // Public data is empty: every slot's low leaf is the zero leaf (no contract was ever updated).
      getPublicDataWitness: () =>
        new PublicDataWitness(
          0n,
          PublicDataTreeLeafPreimage.empty(),
          new SiblingPath(
            PUBLIC_DATA_TREE_HEIGHT,
            times(PUBLIC_DATA_TREE_HEIGHT, () => Buffer.alloc(32)),
          ),
        ),
      // The stub has no world state to validate simulated txs against.
      isValidTx: () => ({ result: 'valid' }),
      sendTx: (tx: Tx) => {
        this.sent.push(tx);
      },
    };
    return new Proxy({} as AztecNode, {
      get: (_obj, prop) => {
        if (typeof prop !== 'string' || prop === 'then') {
          return undefined;
        }
        return (...args: unknown[]) => {
          this.calls[prop] = (this.calls[prop] ?? 0) + 1;
          const fn = impl[prop];
          if (!fn) {
            throw new Error(`stub chain: ${prop} not implemented`);
          }
          return Promise.resolve(fn(...args));
        };
      },
    });
  }

  private numberOf(param: unknown): number {
    if (param === undefined || param === 'latest') {
      return this.tip;
    }
    if (typeof param === 'number') {
      return param;
    }
    if (param instanceof BlockHash) {
      return this.blocks.findIndex(b => b.hash.equals(param));
    }
    if (param && typeof param === 'object') {
      if ('hash' in param) {
        return this.numberOf((param as { hash: unknown }).hash);
      }
      if ('number' in param) {
        return this.numberOf((param as { number: unknown }).number);
      }
      if ('blockNumber' in param) {
        return this.numberOf((param as { blockNumber: unknown }).blockNumber);
      }
    }
    throw new Error(`stub chain: unsupported block parameter ${JSON.stringify(param)}`);
  }

  private blockData(param: unknown) {
    const n = this.numberOf(param);
    if (n < 0 || n > this.tip) {
      return undefined;
    }
    const b = this.blocks[n];
    return {
      header: b.header,
      archive: AppendOnlyTreeSnapshot.empty(),
      blockHash: b.hash,
      checkpointNumber: CheckpointNumber.fromBlockNumber(BlockNumber(n)),
      indexWithinCheckpoint: IndexWithinCheckpoint.ZERO,
    };
  }

  private privateLogsByTags(query: PrivateLogsQuery, view?: LogView): LogResult[][] {
    const last = Math.min(
      query.referenceBlock === undefined ? this.tip : this.numberOf(query.referenceBlock),
      query.toBlock === undefined ? this.tip : query.toBlock - 1,
    );
    const limit = query.limitPerTag ?? MAX_LOGS_PER_TAG;
    return query.tags.map(tq => {
      const { tag, afterLog } = tq instanceof SiloedTag ? { tag: tq, afterLog: undefined } : tq;
      const out: LogResult[] = [];
      for (let n = query.fromBlock ?? 0; n <= last && out.length < limit; n++) {
        const b = this.blocks[n];
        b.txs.forEach((tx, txIndex) => {
          if (query.txHash && !query.txHash.equals(tx.txHash)) {
            return;
          }
          tx.privateLogs.forEach((raw, logIndex) => {
            const logData = view ? view(raw, tx, logIndex) : raw;
            if (!logData || !logData[0].equals(tag.value) || out.length >= limit) {
              return;
            }
            if (afterLog && isAtOrBefore(n, txIndex, logIndex, afterLog)) {
              return;
            }
            out.push({
              logData,
              blockNumber: BlockNumber(n),
              blockHash: b.hash,
              blockTimestamp: b.header.globalVariables.timestamp,
              txHash: tx.txHash,
              txIndexWithinBlock: txIndex,
              logIndexWithinTx: logIndex,
              ...(query.includeEffects ? { noteHashes: tx.noteHashes, nullifiers: tx.nullifiers } : {}),
            });
          });
        });
      }
      return out;
    });
  }

  private findLeaves(ref: unknown, treeId: MerkleTreeId, leaves: Fr[]) {
    const last = this.numberOf(ref);
    const width =
      treeId === MerkleTreeId.NOTE_HASH_TREE
        ? MAX_NOTE_HASHES_PER_TX
        : treeId === MerkleTreeId.NULLIFIER_TREE
          ? MAX_NULLIFIERS_PER_TX
          : undefined;
    if (width === undefined) {
      throw new Error(`stub chain: findLeavesIndexes on tree ${treeId} not implemented`);
    }
    const found = new Map<string, { data: bigint; l2BlockNumber: BlockNumber; l2BlockHash: BlockHash }>();
    let txOrdinal = 0;
    for (let n = 0; n <= last; n++) {
      for (const tx of this.blocks[n].txs) {
        const values = treeId === MerkleTreeId.NOTE_HASH_TREE ? tx.noteHashes : tx.nullifiers;
        values.forEach((v, i) =>
          found.set(v.toString(), {
            data: BigInt(txOrdinal * width + i),
            l2BlockNumber: BlockNumber(n),
            l2BlockHash: this.blocks[n].hash,
          }),
        );
        txOrdinal++;
      }
    }
    return leaves.map(l => found.get(l.toString()));
  }
}

function isAtOrBefore(blockNumber: number, txIndex: number, logIndex: number, cursor: LogCursor) {
  if (blockNumber !== cursor.blockNumber) {
    return blockNumber < cursor.blockNumber;
  }
  if (txIndex !== cursor.txIndexWithinBlock) {
    return txIndex < cursor.txIndexWithinBlock;
  }
  return logIndex <= cursor.logIndexWithinTx;
}
