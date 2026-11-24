import {
  HIDING_KERNEL_TO_PUBLIC_VK_INDEX,
  HIDING_KERNEL_TO_ROLLUP_VK_INDEX,
  PRIVATE_KERNEL_INIT_2_VK_INDEX,
  PRIVATE_KERNEL_INIT_3_VK_INDEX,
  PRIVATE_KERNEL_INIT_4_VK_INDEX,
  PRIVATE_KERNEL_INIT_5_VK_INDEX,
  PRIVATE_KERNEL_INIT_VK_INDEX,
  PRIVATE_KERNEL_INNER_2_VK_INDEX,
  PRIVATE_KERNEL_INNER_3_VK_INDEX,
  PRIVATE_KERNEL_INNER_4_VK_INDEX,
  PRIVATE_KERNEL_INNER_5_VK_INDEX,
  PRIVATE_KERNEL_INNER_VK_INDEX,
} from '@aztec-labs/constants';

import {
  PrivateKernelResetTailToPublicVkIndexes,
  PrivateKernelResetTailVkIndexes,
  PrivateKernelResetVkIndexes,
} from '../../private_kernel_reset_vks.js';
import type { ProtocolCircuitName } from '../types.js';

export const ProtocolCircuitVkIndexes: Record<ProtocolCircuitName, number> = {
  PrivateKernelInitArtifact: PRIVATE_KERNEL_INIT_VK_INDEX,
  PrivateKernelInit2Artifact: PRIVATE_KERNEL_INIT_2_VK_INDEX,
  PrivateKernelInit3Artifact: PRIVATE_KERNEL_INIT_3_VK_INDEX,
  PrivateKernelInit4Artifact: PRIVATE_KERNEL_INIT_4_VK_INDEX,
  PrivateKernelInit5Artifact: PRIVATE_KERNEL_INIT_5_VK_INDEX,
  PrivateKernelInnerArtifact: PRIVATE_KERNEL_INNER_VK_INDEX,
  PrivateKernelInner2Artifact: PRIVATE_KERNEL_INNER_2_VK_INDEX,
  PrivateKernelInner3Artifact: PRIVATE_KERNEL_INNER_3_VK_INDEX,
  PrivateKernelInner4Artifact: PRIVATE_KERNEL_INNER_4_VK_INDEX,
  PrivateKernelInner5Artifact: PRIVATE_KERNEL_INNER_5_VK_INDEX,
  // Tail and tail-to-public are produced by the PrivateKernelResetTail* / PrivateKernelResetTailToPublic*
  // families below.
  HidingKernelToRollup: HIDING_KERNEL_TO_ROLLUP_VK_INDEX,
  HidingKernelToPublic: HIDING_KERNEL_TO_PUBLIC_VK_INDEX,
  ...PrivateKernelResetVkIndexes,
  ...PrivateKernelResetTailVkIndexes,
  ...PrivateKernelResetTailToPublicVkIndexes,
};
