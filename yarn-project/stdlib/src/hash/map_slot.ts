import { DomainSeparator } from '@aztec-labs/constants';
import { poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import { isPq1frSelected, pq1frHashAsync } from '@aztec-labs/foundation/crypto/pq1fr';
import type { Fr } from '@aztec-labs/foundation/curves/bn254';

/**
 * Computes the resulting storage slot for an entry in a map.
 * @param mapSlot - The slot of the map within state.
 * @param key - The key of the map.
 * @returns The slot in the contract storage where the value is stored.
 */
export function deriveStorageSlotInMap(
  mapSlot: Fr | bigint,
  key: {
    /** Convert key to a field. */
    toField: () => Fr;
  },
): Promise<Fr> {
  if (isPq1frSelected()) {
    return pq1frHashAsync('PUBLIC_STORAGE_MAP_SLOT', [mapSlot, key.toField()]);
  }
  return poseidon2HashWithSeparator([mapSlot, key.toField()], DomainSeparator.PUBLIC_STORAGE_MAP_SLOT);
}
