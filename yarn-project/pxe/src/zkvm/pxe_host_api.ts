import { MAX_TX_LIFETIME } from '@aztec-labs/constants';
import { BlockNumber } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { KeyStore } from '@aztec-labs/key-store';
import { PqPublicKeys } from '@aztec-labs/stdlib/keys';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import { NoteStatus } from '@aztec-labs/stdlib/note';
import type { BlockHeader, TxExecutionRequest } from '@aztec-labs/stdlib/tx';

import type { CapsuleStore } from '../storage/capsule_store/capsule_store.js';
import type { ContractStore } from '../storage/contract_store/contract_store.js';
import type { NoteStore } from '../storage/note_store/note_store.js';
import type { ChangeSetId } from '../storage/staged_write_coordinator.js';

/**
 * What the PXE hands a zkVM host factory besides the tx (P2-real): its stores, key store and node client, in the
 * operation the tx is proved in. A PXE-backed host answers every host call from these.
 */
export type ZkVmPxeContext = {
  keyStore: KeyStore;
  contractStore: ContractStore;
  noteStore: NoteStore;
  capsuleStore: CapsuleStore;
  node: Pick<AztecNode, 'getNoteHashMembershipWitness' | 'getPublicDataWitness'>;
  /** The change set of the proving operation (store reads see its staged writes). */
  changeSetId: ChangeSetId;
};

/** A membership witness: leaf index, siblings leaf level first. */
export type ZkVmPxeWitness = { leafIndex: bigint; siblingPath: bigint[] };

/** A public data witness: the leaf's index, its preimage and its siblings (leaf level first). */
export type ZkVmPxePublicDataWitness = ZkVmPxeWitness & {
  leafPreimage: { slot: bigint; value: bigint; nextSlot: bigint; nextIndex: bigint };
};

/**
 * The PXE as the PXE-backed host of `@aztec/zkvm-pxe-host` (leanVM-bake bindings/zkvm-js/pxe-host, `PxeApi`) reads
 * it, values as bigints. Each member is one PXE call; see {@link createZkVmPxeHostApi}.
 */
export type ZkVmPxeHostApi = {
  anchorHeader: {
    blockNumber: number;
    archiveRoot: bigint;
    noteHashTreeRoot: bigint;
    nullifierTreeRoot: bigint;
    publicDataTreeRoot: bigint;
    /** globalVariables.timestamp; set for GEN_FR programs only (getBlockHeader's 5th value). */
    timestamp?: bigint;
  };
  txRequest: {
    origin: bigint;
    chainId: bigint;
    version: bigint;
    authWitnesses: { requestHash: bigint; witness: bigint[] }[];
    argsOfCalls: { hash: bigint; values: bigint[] }[];
    capsules: { contract: bigint; slot: bigint; data: bigint[] }[];
    /** The tx's expiration timestamp, anchor timestamp + MAX_TX_LIFETIME; set for GEN_FR programs only (zkvm_input's
     * last value). */
    expirationTimestamp?: bigint;
  };
  account?: bigint;
  getNotes(
    contract: bigint,
    storageSlot: bigint | undefined,
    scope: bigint,
  ): Promise<{ items: bigint[]; randomness: bigint; nonce: bigint; noteHash: bigint }[]>;
  getContractInstance(address: bigint): Promise<
    | {
        currentContractClassId: bigint;
        salt: bigint;
        deployer: bigint;
        initializationHash: bigint;
        /** Set for GEN_FR programs, with the pq1-fr key hashes `ivpkMHash` and `fbpkMHash`. */
        immutablesHash?: bigint;
        publicKeys: {
          npkMHash: bigint;
          ivpkMHash?: bigint;
          ovpkMHash: bigint;
          tpkMHash: bigint;
          mspkMHash: bigint;
          fbpkMHash?: bigint;
        };
      }
    | undefined
  >;
  getContractClass(
    classId: bigint,
  ): Promise<{ artifactHash: bigint; privateFunctionsRoot: bigint; publicBytecodeCommitment: bigint } | undefined>;
  getMasterNullifierSecretKey(account: bigint): Promise<bigint | undefined>;
  getNoteHashMembershipWitness(blockNumber: number, leaf: bigint): Promise<ZkVmPxeWitness | undefined>;
  getPublicDataWitness(blockNumber: number, leafSlot: bigint): Promise<ZkVmPxePublicDataWitness | undefined>;
  getCapsule(contract: bigint, slot: bigint, scope: bigint): Promise<bigint[] | undefined>;
};

const big = (f: { toBigInt(): bigint }) => f.toBigInt();
const addr = (v: bigint) => AztecAddress.fromBigIntUnsafe(v);

/**
 * Adapts the PXE (stores, key store, node client) and one tx (request, anchor header) to {@link ZkVmPxeHostApi}:
 * - anchor header: `lastArchive.root` and the partial state roots of the synced anchor block;
 * - tx request: origin, `txContext.{chainId, version}`, auth witnesses, args preimages (`argsOfCalls`), capsules;
 * - notes: `NoteStore.getNotes` (ACTIVE, one scope; store order);
 * - contract instances and classes: `ContractStore.getContractInstance` (its original class id) and
 *   `ContractStore.getContractClassWithPreimage`;
 * - the master nullifier(-hiding) secret key: `KeyStore.getAccountSecretKeys(account)`;
 * - membership witnesses: `AztecNode.getNoteHashMembershipWitness` / `getPublicDataWitness` at the anchor block; the
 *   public data witness carries its leaf preimage (slot, value, next slot, next index), which GEN_FR's class read asks
 *   by slot (`aztec_utl_getPublicDataWitness`, leanVM-bake S3-hostcall-abi.md §13.9);
 * - capsules: `CapsuleStore.getCapsule` in the proving operation's change set.
 *
 * `account` is the PXE account the program proves for (the notes' scope and the key owner); default the tx origin.
 * `genFr`: the program is a GEN_FR one (leanVM-bake genfr-align "Expiration timestamp"), which also reads the anchor
 * timestamp (`globalVariables.timestamp`) and the tx's expiration timestamp, anchor timestamp + `MAX_TX_LIFETIME`: the
 * kernel tail's include_by_timestamp under the PXE's default rounding (`roundDownTxExpirationTimestamp`) when no call
 * or class-upgrade horizon sets an earlier one. Its contract instances also carry the immutables hash and, from
 * pq1-fr public keys (`PqPublicKeys`), the ivpk and fallback key hashes (the address preimage of pq1fr.rs).
 */
export function createZkVmPxeHostApi(
  pxe: ZkVmPxeContext,
  tx: { txRequest: TxExecutionRequest; anchorBlockHeader: BlockHeader },
  opts: { account?: AztecAddress; genFr?: boolean } = {},
): ZkVmPxeHostApi {
  const h = tx.anchorBlockHeader;
  const ts = h.globalVariables.timestamp;
  const r = tx.txRequest;
  const partial = h.state.partial;
  return {
    anchorHeader: {
      blockNumber: h.getBlockNumber(),
      archiveRoot: big(h.lastArchive.root),
      noteHashTreeRoot: big(partial.noteHashTree.root),
      nullifierTreeRoot: big(partial.nullifierTree.root),
      publicDataTreeRoot: big(partial.publicDataTree.root),
      ...(opts.genFr ? { timestamp: ts } : {}),
    },
    txRequest: {
      origin: big(r.origin),
      chainId: big(r.txContext.chainId),
      version: big(r.txContext.version),
      authWitnesses: r.authWitnesses.map(a => ({ requestHash: big(a.requestHash), witness: a.witness.map(big) })),
      argsOfCalls: r.argsOfCalls.map(a => ({ hash: big(a.hash), values: a.values.map(big) })),
      capsules: r.capsules.map(c => ({
        contract: big(c.contractAddress),
        slot: big(c.storageSlot),
        data: c.data.map(big),
      })),
      ...(opts.genFr ? { expirationTimestamp: ts + BigInt(MAX_TX_LIFETIME) } : {}),
    },
    account: opts.account ? big(opts.account) : undefined,
    async getNotes(contract, storageSlot, scope) {
      const notes = await pxe.noteStore.getNotes(
        {
          contractAddress: addr(contract),
          storageSlot: storageSlot === undefined ? undefined : new Fr(storageSlot),
          status: NoteStatus.ACTIVE,
          scopes: [addr(scope)],
        },
        pxe.changeSetId,
      );
      return notes.map(n => ({
        items: n.note.items.map(big),
        randomness: big(n.randomness),
        nonce: big(n.noteNonce),
        noteHash: big(n.noteHash),
      }));
    },
    async getContractInstance(address) {
      const i = await pxe.contractStore.getContractInstance(addr(address));
      if (!i) {
        return undefined;
      }
      const pk = i.publicKeys;
      return {
        currentContractClassId: big(i.originalContractClassId),
        salt: big(i.salt),
        deployer: big(i.deployer),
        initializationHash: big(i.initializationHash),
        ...(opts.genFr ? { immutablesHash: big(i.immutablesHash) } : {}),
        publicKeys: {
          npkMHash: big(pk.npkMHash),
          ...(opts.genFr && pk instanceof PqPublicKeys ? { ivpkMHash: big(pk.ivpkMHash) } : {}),
          ovpkMHash: big(pk.ovpkMHash),
          tpkMHash: big(pk.tpkMHash),
          mspkMHash: big(pk.mspkMHash),
          ...(opts.genFr ? { fbpkMHash: big(pk.fbpkMHash) } : {}),
        },
      };
    },
    async getContractClass(classId) {
      const c = await pxe.contractStore.getContractClassWithPreimage(new Fr(classId));
      return (
        c && {
          artifactHash: big(c.artifactHash),
          privateFunctionsRoot: big(c.privateFunctionsRoot),
          publicBytecodeCommitment: big(c.publicBytecodeCommitment),
        }
      );
    },
    async getMasterNullifierSecretKey(account) {
      if (!(await pxe.keyStore.hasAccount(addr(account)))) {
        return undefined;
      }
      return big((await pxe.keyStore.getAccountSecretKeys(addr(account))).masterNullifierHidingSecretKey);
    },
    async getNoteHashMembershipWitness(blockNumber, leaf) {
      const w = await pxe.node.getNoteHashMembershipWitness(BlockNumber(blockNumber), new Fr(leaf));
      return w && { leafIndex: w.leafIndex, siblingPath: w.siblingPath.map(big) };
    },
    async getPublicDataWitness(blockNumber, leafSlot) {
      const w = await pxe.node.getPublicDataWitness(BlockNumber(blockNumber), new Fr(leafSlot));
      const p = w?.leafPreimage;
      return (
        w && {
          leafIndex: w.index,
          siblingPath: w.siblingPath.toFields().map(big),
          leafPreimage: {
            slot: big(p!.leaf.slot),
            value: big(p!.leaf.value),
            nextSlot: big(p!.nextKey),
            nextIndex: p!.nextIndex,
          },
        }
      );
    },
    async getCapsule(contract, slot, scope) {
      const c = await pxe.capsuleStore.getCapsule(addr(contract), new Fr(slot), pxe.changeSetId, addr(scope));
      return c ? c.map(big) : undefined;
    },
  };
}
