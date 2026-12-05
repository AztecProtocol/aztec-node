import { z } from 'zod';

import { AztecAddress } from '../aztec-address/index.js';
import type { ZodFor } from '../schemas/index.js';

/**
 * A pq1-fr unconstrained message to `recipient` went out under a random secret instead of a handshake, because the
 * node reported no post-quantum public key registered for `recipient` at the anchor block. The recipient cannot find
 * that message. A node that withholds the registry's logs, or an anchor block older than the registration, produces
 * the same result, so a wallet should surface it.
 */
export type Pq1frRecipientUnregisteredWarning = {
  kind: 'Pq1frRecipientUnregistered';
  /** The contract whose message delivery fell back. */
  contractAddress: AztecAddress;
  /** The recipient with no registered key. */
  recipient: AztecAddress;
};

/** A warning PXE attaches to a simulation or proving result for the wallet to see. */
export type PxeWarning = Pq1frRecipientUnregisteredWarning;

export const PxeWarningSchema: ZodFor<PxeWarning> = z.object({
  kind: z.literal('Pq1frRecipientUnregistered'),
  contractAddress: AztecAddress.schema,
  recipient: AztecAddress.schema,
});
