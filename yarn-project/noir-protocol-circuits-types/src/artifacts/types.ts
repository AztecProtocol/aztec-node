import type { NoirCompiledCircuitWithName } from '@aztec-labs/stdlib/noir';
import type { CircuitName } from '@aztec-labs/stdlib/stats';
import type { VerificationKeyData } from '@aztec-labs/stdlib/vks';

import type {
  PrivateResetArtifact,
  PrivateResetTailArtifact,
  PrivateResetTailToPublicArtifact,
} from '../private_kernel_reset_types.js';

export type ClientProtocolArtifact =
  | 'PrivateKernelInitArtifact'
  | 'PrivateKernelInit2Artifact'
  | 'PrivateKernelInit3Artifact'
  | 'PrivateKernelInit4Artifact'
  | 'PrivateKernelInit5Artifact'
  | 'PrivateKernelInnerArtifact'
  | 'PrivateKernelInner2Artifact'
  | 'PrivateKernelInner3Artifact'
  | 'PrivateKernelInner4Artifact'
  | 'PrivateKernelInner5Artifact'
  | 'HidingKernelToRollup'
  | 'HidingKernelToPublic'
  | PrivateResetArtifact
  | PrivateResetTailArtifact
  | PrivateResetTailToPublicArtifact;

export type ProtocolArtifact = ClientProtocolArtifact;

// TODO: Change the names in the Artifact types above to not include the word 'Artifact'.
export type ProtocolCircuitName = ProtocolArtifact;

export interface ArtifactProvider {
  getClientCircuitArtifactByName(artifact: ClientProtocolArtifact): Promise<NoirCompiledCircuitWithName>;
  getSimulatedClientCircuitArtifactByName(artifact: ClientProtocolArtifact): Promise<NoirCompiledCircuitWithName>;
  getCircuitVkByName(artifact: ClientProtocolArtifact): Promise<VerificationKeyData>;
}

export function mapProtocolArtifactNameToCircuitName(artifact: ProtocolArtifact): CircuitName {
  switch (artifact) {
    case 'PrivateKernelInitArtifact':
      return 'private-kernel-init';
    case 'PrivateKernelInit2Artifact':
      return 'private-kernel-init-2';
    case 'PrivateKernelInit3Artifact':
      return 'private-kernel-init-3';
    case 'PrivateKernelInit4Artifact':
      return 'private-kernel-init-4';
    case 'PrivateKernelInit5Artifact':
      return 'private-kernel-init-5';
    case 'PrivateKernelInnerArtifact':
      return 'private-kernel-inner';
    case 'PrivateKernelInner2Artifact':
      return 'private-kernel-inner-2';
    case 'PrivateKernelInner3Artifact':
      return 'private-kernel-inner-3';
    case 'PrivateKernelInner4Artifact':
      return 'private-kernel-inner-4';
    case 'PrivateKernelInner5Artifact':
      return 'private-kernel-inner-5';
    case 'HidingKernelToRollup':
      return 'hiding-kernel-to-rollup';
    case 'HidingKernelToPublic':
      return 'hiding-kernel-to-public';
    default: {
      if (artifact.startsWith('PrivateKernelResetTailToPublicArtifact')) {
        return 'private-kernel-reset-tail-to-public';
      }
      if (artifact.startsWith('PrivateKernelResetTailArtifact')) {
        return 'private-kernel-reset-tail';
      }
      if (artifact.startsWith('PrivateKernelResetArtifact')) {
        return 'private-kernel-reset';
      }
      throw new Error(`Unknown circuit type: ${artifact}`);
    }
  }
}
