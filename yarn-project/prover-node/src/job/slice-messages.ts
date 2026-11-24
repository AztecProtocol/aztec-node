import { MAX_L1_TO_L2_MSGS_PER_BLOCK } from '@aztec-labs/constants';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { Checkpoint } from '@aztec-labs/stdlib/checkpoint';
import type { BlockHeader } from '@aztec-labs/stdlib/tx';

/**
 * Splits a checkpoint's L1-to-L2 messages into the slice each of its blocks consumes, rejecting a span that does not
 * describe the checkpoint.
 *
 * The messages are consumed contiguously across the checkpoint's blocks, so each block's slice runs from its
 * parent block's L1-to-L2 leaf count to its own (compact indices make leaf count equal cumulative message count).
 * The supplied list must cover exactly the range from the previous block to the last one and the per-block counts
 * must not rewind, or the slices would be silently misassigned and only caught by a header mismatch later.
 */
export function sliceMessagesPerBlock(
  checkpoint: Pick<Checkpoint, 'number' | 'blocks'>,
  previousBlockHeader: BlockHeader,
  l1ToL2Messages: Fr[],
): Fr[][] {
  const l1ToL2LeafCount = (header: BlockHeader) => Number(header.state.l1ToL2MessageTree.nextAvailableLeafIndex);
  const checkpointStartLeafCount = l1ToL2LeafCount(previousBlockHeader);
  const checkpointEndLeafCount = l1ToL2LeafCount(checkpoint.blocks.at(-1)!.header);
  if (l1ToL2Messages.length !== checkpointEndLeafCount - checkpointStartLeafCount) {
    throw new Error(
      `Checkpoint ${checkpoint.number} consumed ${checkpointEndLeafCount - checkpointStartLeafCount} L1 to L2 messages ` +
        `(leaf counts ${checkpointStartLeafCount} to ${checkpointEndLeafCount}) but ${l1ToL2Messages.length} were supplied`,
    );
  }

  let previousBlockLeafCount = checkpointStartLeafCount;
  return checkpoint.blocks.map(block => {
    const blockEndLeafCount = l1ToL2LeafCount(block.header);
    if (blockEndLeafCount < previousBlockLeafCount) {
      throw new Error(
        `Block ${block.number} L1 to L2 leaf count ${blockEndLeafCount} is below its parent's ${previousBlockLeafCount}`,
      );
    }
    // The live p2p path enforces this cap; the Ethereum-ingest path must too, or an over-cap block
    // is accepted here and only fails later in bundle construction.
    if (blockEndLeafCount - previousBlockLeafCount > MAX_L1_TO_L2_MSGS_PER_BLOCK) {
      throw new Error(
        `Block ${block.number} consumes ${blockEndLeafCount - previousBlockLeafCount} L1 to L2 messages, above the per-block cap of ${MAX_L1_TO_L2_MSGS_PER_BLOCK}`,
      );
    }
    const blockMessages = l1ToL2Messages.slice(
      previousBlockLeafCount - checkpointStartLeafCount,
      blockEndLeafCount - checkpointStartLeafCount,
    );
    previousBlockLeafCount = blockEndLeafCount;
    return blockMessages;
  });
}
