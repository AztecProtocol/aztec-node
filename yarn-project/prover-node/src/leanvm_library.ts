import type { LeanVmNativeVerifier } from '@aztec-labs/bb-prover/verifier';
import { getEnv } from '@aztec-labs/foundation/config/env';
import { LeanVmProgramLibrary } from '@aztec-labs/stdlib/proofs';

import type { SpecificProverNodeConfig } from './config.js';

/**
 * The aggregate key's client programs and their key indexes: derived from the aggregator library's manifest with the
 * leanVM addon (so a node and the aggregator agree on every id), or listed in PROVER_NODE_LEANVM_PROGRAM_IDS. With
 * both set they must agree.
 */
export function leanVmProgramLibraryOf(
  config: Pick<SpecificProverNodeConfig, 'proverNodeLeanVmLibraryManifest' | 'proverNodeLeanVmProgramIds'>,
  loadAddon: (path: string) => Pick<LeanVmNativeVerifier, 'loadLibrary'>,
  addonPath = getEnv().LEANVM_VERIFIER_ADDON,
): LeanVmProgramLibrary {
  const listed = config.proverNodeLeanVmProgramIds
    ? LeanVmProgramLibrary.fromHexList(config.proverNodeLeanVmProgramIds)
    : undefined;
  if (!config.proverNodeLeanVmLibraryManifest) {
    if (!listed) {
      throw new Error('PROVER_NODE_LEANVM_LIBRARY_MANIFEST or PROVER_NODE_LEANVM_PROGRAM_IDS must be set');
    }
    return listed;
  }
  if (!addonPath) {
    throw new Error('PROVER_NODE_LEANVM_LIBRARY_MANIFEST needs LEANVM_VERIFIER_ADDON');
  }
  const native = loadAddon(addonPath);
  if (!native.loadLibrary) {
    throw new Error('the leanVM addon predates library programs');
  }
  const derived = LeanVmProgramLibrary.fromIndexed(native.loadLibrary(config.proverNodeLeanVmLibraryManifest, []));
  if (listed && !listed.equals(derived)) {
    throw new Error('PROVER_NODE_LEANVM_PROGRAM_IDS disagrees with the library manifest');
  }
  return derived;
}
