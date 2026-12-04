import { unique } from '@aztec-labs/foundation/collection';
import { getEnv } from '@aztec-labs/foundation/config/env';
import type { Logger } from '@aztec-labs/foundation/log';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { protocolContractsHash } from '@aztec-labs/protocol-contracts';
import type { ChainConfig } from '@aztec-labs/stdlib/config';
import {
  type ComponentsVersions,
  ComponentsVersionsError,
  checkCompressedComponentVersion,
  compressComponentVersions,
  getComponentsVersionsFromConfig,
} from '@aztec-labs/stdlib/versioning';
import type { BaseENR, SignableENR } from '@nethermindeth/enr';
import { Buffer } from 'buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { AZTEC_ENR_CLIENT_VERSION_KEY, AZTEC_ENR_KEY } from './types/index.js';

/**
 * On a node verifying leanVM client proofs (integration plan N2b, `LEANVM_PROGRAMS_FILE` set), the commitment that
 * takes the place of the circuits' VK tree root in the versions: SHA-256 over "leanvm-v1" and the sorted program ids
 * the node accepts. So nodes on different proof systems or program sets get different gossip topics and ENR versions,
 * and never penalise each other for proofs the other side cannot check. Every program must state its `expectedId`.
 */
export function getLeanVmProgramSetRoot(env: Record<string, string | undefined> = getEnv()): string | undefined {
  const file = env.LEANVM_PROGRAMS_FILE;
  if (!env.LEANVM_VERIFIER_ADDON || !file) {
    return undefined;
  }
  const programs = JSON.parse(readFileSync(file, 'utf8')) as { expectedId?: string; source: string }[];
  const ids = programs.map(p => {
    if (!p.expectedId) {
      throw new Error(`leanVM program ${p.source} needs an expectedId: the program set is part of the p2p version`);
    }
    return p.expectedId.replace(/^0x/, '').toLowerCase();
  });
  const h = createHash('sha256').update('leanvm-v1');
  for (const id of unique(ids).sort()) {
    h.update(Buffer.from(id, 'hex'));
  }
  return '0x' + h.digest('hex');
}

/** Returns the component versions based on config and this build. */
export function getVersions(config: ChainConfig) {
  return getComponentsVersionsFromConfig(config, protocolContractsHash, getLeanVmProgramSetRoot() ?? getVKTreeRoot());
}

/** Sets the aztec key on the ENR record with versioning info. */
export function setAztecEnrKey(enr: SignableENR, config: ChainConfig) {
  const versions = getVersions(config);
  enr.set(AZTEC_ENR_KEY, Buffer.from(compressComponentVersions(versions)));
  return versions;
}

/** Validates the Aztec ENR key against the supplied component versions. */
export function validateAztecEnrVersion(enr: BaseENR, expected: Partial<ComponentsVersions>, logger: Logger): boolean {
  const value = enr.kvs.get(AZTEC_ENR_KEY);
  if (!value) {
    logger.debug(`Peer node ${enr.nodeId} does not have aztec key in ENR`, { nodeId: enr.nodeId });
    return false;
  }

  let compressedVersion;
  try {
    compressedVersion = Buffer.from(value).toString();
    checkCompressedComponentVersion(compressedVersion, expected);
    return true;
  } catch (err) {
    if (err instanceof ComponentsVersionsError) {
      logger.debug(`Peer node ${enr.nodeId} has incorrect version: ${err.message}`, {
        nodeId: enr.nodeId,
        compressedVersion,
        expected,
      });
    } else {
      logger.error(`Error checking peer version`, { nodeId: enr.nodeId, err });
    }
    return false;
  }
}

/** Sets the Aztec client version on ENR record **/
export function setAztecClientVersionEnrKey(enr: SignableENR, clientVersion: string) {
  if (clientVersion) {
    enr.set(AZTEC_ENR_CLIENT_VERSION_KEY, Buffer.from(clientVersion));
  }
}
