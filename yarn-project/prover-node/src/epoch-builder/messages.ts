import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { CheckpointHeader } from '@aztec-labs/stdlib/rollup';
import type { BlockHeader, Tx } from '@aztec-labs/stdlib/tx';

import type * as wire from './generated/api_types.js';

/** A field element, or a number that is one, as the schema's `Fr`. */
export const field = (value: { toBuffer(): Uint8Array } | bigint | number): wire.Fr =>
  typeof value === 'bigint' || typeof value === 'number' ? new Fr(value).toBuffer() : value.toBuffer();

const tree = (t: { root: Fr; nextAvailableLeafIndex: bigint | number }): wire.TreeSnapshot => ({
  root: field(t.root),
  nextAvailableLeafIndex: Number(t.nextAvailableLeafIndex),
});

const gasFees = (g: { feePerDaGas: bigint; feePerL2Gas: bigint }): wire.GasFees => ({
  feePerDaGas: field(g.feePerDaGas),
  feePerL2Gas: field(g.feePerL2Gas),
});

/** A block header as the schema's `BlockHeader`. */
export function blockHeader(h: BlockHeader): wire.BlockHeader {
  const g = h.globalVariables;
  return {
    lastArchive: tree(h.lastArchive),
    state: {
      l1ToL2MessageTree: tree(h.state.l1ToL2MessageTree),
      partial: {
        noteHashTree: tree(h.state.partial.noteHashTree),
        nullifierTree: tree(h.state.partial.nullifierTree),
        publicDataTree: tree(h.state.partial.publicDataTree),
      },
    },
    spongeBlobHash: field(h.spongeBlobHash),
    txEffectsTreeRoot: field(h.txEffectsTreeRoot),
    globalVariables: {
      chainId: field(g.chainId),
      version: field(g.version),
      blockNumber: Number(g.blockNumber),
      slotNumber: Number(g.slotNumber),
      timestamp: Number(g.timestamp),
      coinbase: field(g.coinbase.toField()),
      feeRecipient: field(g.feeRecipient.toField()),
      gasFees: gasFees(g.gasFees),
    },
    totalFees: field(h.totalFees),
    totalManaUsed: field(h.totalManaUsed),
  };
}

/** A checkpoint header as the schema's `CheckpointHeader`. */
export function checkpointHeader(h: CheckpointHeader): wire.CheckpointHeader {
  return {
    lastArchiveRoot: field(h.lastArchiveRoot),
    blockHeadersHash: field(h.blockHeadersHash),
    blobsHash: field(h.blobsHash),
    inboxRollingHash: field(h.inboxRollingHash),
    epochOutHash: field(h.epochOutHash),
    slotNumber: Number(h.slotNumber),
    timestamp: Number(h.timestamp),
    coinbase: field(h.coinbase.toField()),
    feeRecipient: field(h.feeRecipient.toField()),
    gasFees: gasFees(h.gasFees),
    totalManaUsed: field(h.totalManaUsed),
    accumulatedFees: field(h.accumulatedFees),
  };
}

/** A transaction as the schema's `Tx`. */
export function txMessage(tx: Tx): wire.Tx {
  return {
    isPublic: tx.data.forPublic !== undefined,
    publicInputs: tx.data.publicInputs().toFields().map(field),
    proof: tx.chonkProof.fields.map(field),
    calldata: tx.publicFunctionCalldata.map(c => ({
      hash: field(c.hash),
      values: c.values.map(field),
    })),
    contractClassLogFields: tx.contractClassLogFields.map(log => log.fields.map(field)),
  };
}
