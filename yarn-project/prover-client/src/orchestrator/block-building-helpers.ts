import { encodeBlockBlobData } from '@aztec-labs/blob-lib';
import { MAX_NOTE_HASHES_PER_TX, MAX_NULLIFIERS_PER_TX, NULLIFIER_SUBTREE_HEIGHT } from '@aztec-labs/constants';
import { TreeLeafIndex } from '@aztec-labs/foundation/branded-types';
import { padArrayEnd } from '@aztec-labs/foundation/collection';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { toFriendlyJSON } from '@aztec-labs/foundation/serialize';
import { Body } from '@aztec-labs/stdlib/block';
import type { MerkleTreeWriteOperations } from '@aztec-labs/stdlib/interfaces/server';
import { AppendOnlyTreeSnapshot, MerkleTreeId, getTreeHeight } from '@aztec-labs/stdlib/trees';
import { BlockHeader, type GlobalVariables, type ProcessedTx, type StateReference } from '@aztec-labs/stdlib/tx';
import { Attributes, type Span, runInSpan } from '@aztec-labs/telemetry-client';
import type { MerkleTreeReadOperations } from '@aztec-labs/world-state';

export const insertSideEffects = runInSpan(
  'BlockBuilderHelpers',
  'buildBaseRollupHints',
  async (span: Span, tx: ProcessedTx, db: MerkleTreeWriteOperations) => {
    span.setAttribute(Attributes.TX_HASH, tx.hash.toString());

    // Insert the note hashes. Padded with zeros to the max number of note hashes per tx.
    const noteHashes = padArrayEnd(tx.txEffect.noteHashes, Fr.ZERO, MAX_NOTE_HASHES_PER_TX);
    await db.appendLeaves(MerkleTreeId.NOTE_HASH_TREE, noteHashes);

    // Insert the nullifiers. Padded with zeros to the max number of nullifiers per tx.
    // Capturing the low nullifier info for each individual operation.
    const nullifierInsertionResult = await db.batchInsert(
      MerkleTreeId.NULLIFIER_TREE,
      padArrayEnd(tx.txEffect.nullifiers, Fr.ZERO, MAX_NULLIFIERS_PER_TX).map(n => n.toBuffer()),
      NULLIFIER_SUBTREE_HEIGHT,
    );
    if (nullifierInsertionResult.lowLeavesWitnessData === undefined) {
      throw new Error(`Failed to batch insert nullifiers.`);
    }

    if (tx.txEffect.publicDataWrites.some(write => write.isEmpty())) {
      throw new Error(`Empty public data write in tx: ${toFriendlyJSON(tx)}.`);
    }
    // Insert the public data writes sequentially. No need to pad them to the max array size.
    // Capturing the low leaf info for each individual operation.
    const publicDataInsertionResult = await db.sequentialInsert(
      MerkleTreeId.PUBLIC_DATA_TREE,
      tx.txEffect.publicDataWrites.map(write => write.toBuffer()),
    );

    return {
      nullifierInsertionResult,
      publicDataInsertionResult,
    };
  },
);

export const buildHeaderAndBodyFromTxs = runInSpan(
  'BlockBuilderHelpers',
  'buildHeaderAndBodyFromTxs',
  async (
    span,
    txs: ProcessedTx[],
    lastArchive: AppendOnlyTreeSnapshot,
    endState: StateReference,
    globalVariables: GlobalVariables,
  ) => {
    span.setAttribute(Attributes.BLOCK_NUMBER, globalVariables.blockNumber);

    const txEffects = txs.map(tx => tx.txEffect);
    const body = new Body(txEffects);

    const totalFees = txEffects.reduce((acc, tx) => acc.add(tx.transactionFee), Fr.ZERO);
    const totalManaUsed = txs.reduce((acc, tx) => acc.add(new Fr(tx.gasUsed.billedGas.l2Gas)), Fr.ZERO);

    const { l1ToL2MessageTree, partial } = endState;

    const blockBlobFields = encodeBlockBlobData({
      blockEndMarker: {
        timestamp: globalVariables.timestamp,
        blockNumber: globalVariables.blockNumber,
        numTxs: txs.length,
      },
      blockEndStateField: {
        l1ToL2MessageNextAvailableLeafIndex: l1ToL2MessageTree.nextAvailableLeafIndex,
        noteHashNextAvailableLeafIndex: partial.noteHashTree.nextAvailableLeafIndex,
        nullifierNextAvailableLeafIndex: partial.nullifierTree.nextAvailableLeafIndex,
        publicDataNextAvailableLeafIndex: partial.publicDataTree.nextAvailableLeafIndex,
        totalManaUsed: totalManaUsed.toBigInt(),
      },
      lastArchiveRoot: lastArchive.root,
      noteHashRoot: partial.noteHashTree.root,
      nullifierRoot: partial.nullifierTree.root,
      publicDataRoot: partial.publicDataTree.root,
      // Every block carries its own post-bundle l1-to-l2 message tree root.
      l1ToL2MessageRoot: l1ToL2MessageTree.root,
      txs: body.toTxBlobData(),
    });

    const header = BlockHeader.from({
      lastArchive,
      state: endState,
      spongeBlobHash: Fr.ZERO,
      txEffectsTreeRoot: await body.computeTxEffectsTreeRoot(),
      globalVariables,
      totalFees,
      totalManaUsed,
    });

    return { header, body, blockBlobFields };
  },
);

export async function getLastSiblingPath<TID extends MerkleTreeId>(treeId: TID, db: MerkleTreeReadOperations) {
  const { size } = await db.getTreeInfo(treeId);
  const path = await db.getSiblingPath(treeId, size - 1n);
  return padArrayEnd(path.toFields(), Fr.ZERO, getTreeHeight(treeId));
}

export async function getTreeSnapshot(id: MerkleTreeId, db: MerkleTreeReadOperations): Promise<AppendOnlyTreeSnapshot> {
  const treeInfo = await db.getTreeInfo(id);
  return new AppendOnlyTreeSnapshot(Fr.fromBuffer(treeInfo.root), TreeLeafIndex.fromBigInt(BigInt(treeInfo.size)));
}
