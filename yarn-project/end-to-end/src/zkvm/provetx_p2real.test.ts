// PXE-bridge P2-real: the real `PXE.proveTx` (PXE_PROVER_BACKEND=zkvm) with the zkVM host answered by the PXE itself.
// Skipped unless ZKVM_P2REAL_TX is set.
//
// The host is `@aztec/zkvm-pxe-host`'s PXE-backed session over `createZkVmPxeHostApi`: every host call is a call to
// this PXE's NoteStore, ContractStore, CapsuleStore, KeyStore, node client, anchor block header or the tx's
// TxExecutionRequest (prefetched, then answered synchronously). It reads no fixture.
//
// The proved program is still gen.py's hand-written transfer (pq1-fr, config bfr), so its world is seeded into the
// PXE here, through the stores' and wallet's public APIs, from gen.py's world records (`genpyWorld`, read from gen.py's
// fixture by this test, never by the host):
// - KeyStore: an account registered with gen.py's master nullifier secret key (PXE.registerAccount, raw keys); the
//   host proves for it (notes' scope, key owner);
// - ContractStore: gen.py's two contract classes (id + preimage, no code) and instances at gen.py's addresses;
// - NoteStore: gen.py's three notes (the P-256 signing-key note as 128-bit limbs, two balance notes), keyed by their
//   unique note hashes;
// - CapsuleStore: the private-function-tree paths of gen.py's two classes;
// - node (stub): block 1's header carries gen.py's anchor roots; it serves gen.py's note hash and class-registry paths;
// - the tx (ContractFunctionInteraction.with): gen.py's ECDSA auth witness (64 byte-fields), its args preimages
//   (extraHashedArgs) and three capsules (tx request, call contexts, random fields).
// The Token.transfer the ACVM simulates is the real one (as in provetx_real.test.ts); the proof is not of it.
//
// Env: ZKVM_P2REAL_TX=<gen.py output base> (.host.json for seeding, .stmt; PXE_ZKVM_TX_PROGRAM=<base>.py),
// ZKVM_E2E_PKG=<@aztec/zkvm dist/native.js>, ZKVM_E2E_HOST=<@aztec/zkvm-pxe-host dist/index.js>,
// ZKVM_E2E_OUT=<dir for tx.bin, prove.json, provenance.json, sim.json, node_calls.json>, plus PXE_* env.
import { Contract, NO_WAIT } from '@aztec-labs/aztec.js/contracts';
import { NOTE_HASH_TREE_HEIGHT, PUBLIC_DATA_TREE_HEIGHT } from '@aztec-labs/constants';
import {
  BlockNumber,
  CheckpointNumber,
  IndexWithinCheckpoint,
  TreeLeafIndex,
} from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar, Point } from '@aztec-labs/foundation/curves/grumpkin';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { createLogger } from '@aztec-labs/foundation/log';
import { assertLength } from '@aztec-labs/foundation/serialize';
import { MembershipWitness, SiblingPath } from '@aztec-labs/foundation/trees';
import { TokenContractArtifact } from '@aztec-labs/noir-contracts.js/Token';
import { ProtocolContractAddress } from '@aztec-labs/protocol-contracts';
import {
  type ZkVmHostCallbacks,
  type ZkVmModule,
  type ZkVmPxeHostApi,
  type ZkVmTxHostFactory,
  createZkVmPxeHostApi,
} from '@aztec-labs/pxe/server';
import { STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS } from '@aztec-labs/standard-contracts/multi-call-entrypoint';
import { FunctionSelector } from '@aztec-labs/stdlib/abi';
import { AuthWitness } from '@aztec-labs/stdlib/auth-witness';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { BlockHash, GENESIS_CHECKPOINT_HEADER_HASH } from '@aztec-labs/stdlib/block';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/stdlib/contract';
import { GasFees } from '@aztec-labs/stdlib/gas';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import { PublicKeys } from '@aztec-labs/stdlib/keys';
import { Note, NoteDao } from '@aztec-labs/stdlib/note';
import { parseLeanVmStatementV1a } from '@aztec-labs/stdlib/proofs';
import {
  AppendOnlyTreeSnapshot,
  PublicDataTreeLeaf,
  PublicDataTreeLeafPreimage,
  PublicDataWitness,
} from '@aztec-labs/stdlib/trees';
import {
  BlockHeader,
  Capsule,
  GlobalVariables,
  HashedValues,
  PartialStateReference,
  type PrivateCallExecutionResult,
  StateReference,
  type Tx,
  TxHash,
  type TxProvingResult,
} from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { TestWallet } from '../test-wallet/test_wallet.js';

const TX = process.env.ZKVM_P2REAL_TX;
const CHAIN_ID = 31337; // gen.py's chain id (0x7a69) and version 1
const ROLLUP_VERSION = 1;
const ANCHOR = BlockNumber(1);

/** gen.py's world records (`@aztec/zkvm-pxe-host` genpy_world.ts), as this test seeds them. */
type GenpyPath = { leaf: bigint; root: bigint; leafIndex: bigint; siblings: bigint[] };
type GenpyWorld = {
  account: bigint;
  header: {
    archiveRoot: bigint;
    noteHashTreeRoot: bigint;
    nullifierTreeRoot: bigint;
    publicDataTreeRoot: bigint;
    timestamp?: bigint;
  };
  expirationTimestamp?: bigint;
  contracts: {
    address: bigint;
    classId: bigint;
    artifactHash: bigint;
    privateFunctionsRoot: bigint;
    publicBytecodeCommitment: bigint;
    salt: bigint;
    deployer: bigint;
    initializationHash: bigint;
    publicKeys: bigint[];
    immutablesHash?: bigint;
  }[];
  notes: { contract: bigint; slot?: bigint; items: bigint[]; randomness: bigint; nonce: bigint; noteHash: bigint }[];
  nskM: bigint;
  authWitness: { requestHash: bigint; witness: bigint[] };
  preimages: { hash: bigint; values: bigint[] }[];
  noteHashPaths: GenpyPath[];
  publicDataPaths: GenpyPath[];
  publicDataLeaves: { slot: bigint; value: bigint; nextSlot: bigint; nextIndex: bigint; path: GenpyPath }[];
  functionPaths: (GenpyPath & { contract: bigint })[];
  txRequestCapsule: bigint[];
  callContextsCapsule: bigint[];
  randomCapsule: bigint[];
  nonFr: string[];
};
type PxeHostModule = {
  loadFixture: (src: string) => unknown;
  genpyWorld: (f: unknown) => GenpyWorld;
  genpyChain: (f: unknown) => { chainId: bigint; version: bigint };
  ZKVM_CAPSULE_SLOTS: { txRequest: bigint; callContexts: bigint; random: bigint };
  PxePrefetchedSession: new (api: ZkVmPxeHostApi) => {
    prepare(run: (h: ZkVmHostCallbacks) => unknown): Promise<number>;
    host(): ZkVmHostCallbacks & { calls: [string, number][] };
    provenance: { table(): { oracle: string; api: string; calls: number }[] };
  };
};

/** In-process node stub: answers what the PXE asks at an empty block 1, records every call, throws on the rest. */
function makeStubNode(calls: Record<string, number>, sent: Tx[], world: GenpyWorld) {
  const snap = (root: bigint) => new AppendOnlyTreeSnapshot(new Fr(root), TreeLeafIndex(0));
  const h = world.header;
  // Block 1 (the anchor) carries the roots of gen.py's world: the trees its paths are in.
  const headers = [BlockNumber.ZERO, ANCHOR].map(blockNumber =>
    BlockHeader.empty({
      globalVariables: GlobalVariables.empty({
        blockNumber,
        chainId: new Fr(CHAIN_ID),
        version: new Fr(ROLLUP_VERSION),
        // GEN_FR: gen.py's anchor timestamp (its anchor hash and expiration bound read it)
        ...(blockNumber === ANCHOR && h.timestamp !== undefined ? { timestamp: h.timestamp } : {}),
      }),
      ...(blockNumber === ANCHOR
        ? {
            lastArchive: snap(h.archiveRoot),
            state: new StateReference(
              AppendOnlyTreeSnapshot.empty(),
              new PartialStateReference(
                snap(h.noteHashTreeRoot),
                snap(h.nullifierTreeRoot),
                snap(h.publicDataTreeRoot),
              ),
            ),
          }
        : {}),
    }),
  );
  const pathOf = (paths: GenpyPath[], leaf: Fr) => paths.find(p => p.leaf === leaf.toBigInt());
  const hashes: BlockHash[] = [];
  const blockHashOf = async (n: number) => (hashes[n] ??= await headers[n].hash());
  // Block parameters are numbers, tags ('latest', ...), block hashes, or `{ number }` / `{ hash }` queries.
  const numberOf = async (param: unknown): Promise<number> => {
    if (typeof param === 'number') {
      return param;
    }
    if (param instanceof BlockHash) {
      return param.equals(await blockHashOf(0)) ? 0 : param.equals(await blockHashOf(ANCHOR)) ? ANCHOR : -1;
    }
    if (param && typeof param === 'object') {
      if ('number' in param) {
        return numberOf(param.number);
      }
      if ('hash' in param) {
        return numberOf(param.hash);
      }
    }
    return ANCHOR;
  };
  const blockData = async (param: unknown) => {
    const n = await numberOf(param);
    if (n < 0 || n > ANCHOR) {
      return undefined;
    }
    return {
      header: headers[n],
      archive: AppendOnlyTreeSnapshot.empty(),
      blockHash: await blockHashOf(n),
      checkpointNumber: CheckpointNumber.fromBlockNumber(BlockNumber(n)),
      indexWithinCheckpoint: IndexWithinCheckpoint.ZERO,
    };
  };
  const impl: Record<string, (...args: any[]) => unknown> = {
    getNodeInfo: () => ({
      nodeVersion: 'p2-real-stub',
      l1ChainId: CHAIN_ID,
      rollupVersion: ROLLUP_VERSION,
      enr: undefined,
      l1ContractAddresses: {
        rollupAddress: EthAddress.ZERO,
        registryAddress: EthAddress.ZERO,
        inboxAddress: EthAddress.ZERO,
        outboxAddress: EthAddress.ZERO,
        feeJuiceAddress: EthAddress.ZERO,
        stakingAssetAddress: EthAddress.ZERO,
        feeJuicePortalAddress: EthAddress.ZERO,
        governanceAddress: EthAddress.ZERO,
        coinIssuerAddress: EthAddress.ZERO,
        rewardDistributorAddress: EthAddress.ZERO,
        governanceProposerAddress: EthAddress.ZERO,
      },
      protocolContractAddresses: {
        classRegistry: ProtocolContractAddress.ContractClassRegistry,
        feeJuice: ProtocolContractAddress.FeeJuice,
        instanceRegistry: ProtocolContractAddress.ContractInstanceRegistry,
        multiCallEntrypoint: STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS,
      },
      realProofs: true,
      txsLimits: { gas: { daGas: 117_668, l2Gas: 6_540_000 } },
    }),
    getBlock: async (param: unknown) => {
      const d = await blockData(param);
      return d && { ...d, hash: d.blockHash, number: d.header.getBlockNumber() };
    },
    getBlockData: blockData,
    getBlockNumber: () => ANCHOR,
    getChainTips: async () => {
      const tip = { number: ANCHOR, hash: (await blockHashOf(ANCHOR)).toString() };
      const checkpointed = {
        block: tip,
        checkpoint: {
          number: CheckpointNumber.fromBlockNumber(ANCHOR),
          hash: GENESIS_CHECKPOINT_HEADER_HASH.toString(),
        },
      };
      return { proposed: tip, checkpointed, proven: checkpointed, finalized: checkpointed };
    },
    getContract: () => undefined,
    getContractClass: () => undefined,
    getPrivateLogsByTags: (query: { tags: unknown[] }) => query.tags.map(() => []),
    getPublicLogsByTags: (query: { tags: unknown[] }) => query.tags.map(() => []),
    findLeavesIndexes: (_block: unknown, _treeId: unknown, leaves: unknown[]) => leaves.map(() => undefined),
    getCurrentMinFees: () => new GasFees(1, 1),
    getPredictedMinFees: () => [new GasFees(1, 1)],
    getMaxPriorityFees: () => GasFees.empty(),
    getPublicStorageAt: () => Fr.ZERO,
    // gen.py's anchor trees, served as the node's: note hash tree by leaf, its class-registry tree by leaf hash; a
    // class-update leaf asked by its slot (GEN_FR's class read) is served with its preimage, as a real node does.
    getNoteHashMembershipWitness: async (block: unknown, leaf: Fr) => {
      const p = (await numberOf(block)) === ANCHOR ? pathOf(world.noteHashPaths, leaf) : undefined;
      return (
        p &&
        new MembershipWitness(
          NOTE_HASH_TREE_HEIGHT,
          p.leafIndex,
          assertLength(
            p.siblings.map(s => new Fr(s)),
            NOTE_HASH_TREE_HEIGHT,
          ),
        )
      );
    },
    getPublicDataWitness: async (block: unknown, leaf: Fr) => {
      const atAnchor = (await numberOf(block)) === ANCHOR;
      const l = atAnchor ? world.publicDataLeaves.find(x => x.slot === leaf.toBigInt()) : undefined;
      const p = l?.path ?? (atAnchor ? pathOf(world.publicDataPaths, leaf) : undefined);
      return (
        p &&
        new PublicDataWitness(
          p.leafIndex,
          l
            ? new PublicDataTreeLeafPreimage(
                new PublicDataTreeLeaf(new Fr(l.slot), new Fr(l.value)),
                new Fr(l.nextSlot),
                l.nextIndex,
              )
            : PublicDataTreeLeafPreimage.empty(),
          new SiblingPath(
            PUBLIC_DATA_TREE_HEIGHT,
            p.siblings.map(s => new Fr(s).toBuffer()),
          ),
        )
      );
    },
    sendTx: (tx: Tx) => {
      sent.push(tx);
    },
  };
  return new Proxy({} as AztecNode, {
    get: (_obj, prop) => {
      if (typeof prop !== 'string' || prop === 'then') {
        return undefined;
      }
      return (...args: unknown[]) => {
        calls[prop] = (calls[prop] ?? 0) + 1;
        const fn = impl[prop];
        if (!fn) {
          throw new Error(`stub node: ${prop} not implemented (P2-real)`);
        }
        return Promise.resolve(fn(...args));
      };
    },
  });
}

/** Flattens the private call tree of a simulation into per-call side-effect counts. */
function summarizeCalls(
  call: PrivateCallExecutionResult,
  names: Map<string, string>,
  out: ({ fn: string } & Record<string, unknown>)[] = [],
) {
  const pi = call.publicInputs;
  const key = `${pi.callContext.contractAddress.toString()}:${pi.callContext.functionSelector.toString()}`;
  out.push({
    fn: names.get(key) ?? key,
    acirBytes: call.acir.length,
    witnessSize: call.partialWitness.size,
    noteHashReadRequests: pi.noteHashReadRequests.claimedLength,
    // App-level (unsiloed) values the circuit produced; the kernel would silo and unique-ify them.
    noteHashValues: pi.noteHashes.getActiveItems().map(n => n.value.toString()),
    nullifierValues: pi.nullifiers.getActiveItems().map(n => n.value.toString()),
    nullifierReadRequests: pi.nullifierReadRequests.claimedLength,
    keyValidationRequests: pi.keyValidationRequestsAndSeparators.claimedLength,
    privateCallRequests: pi.privateCallRequests.claimedLength,
    publicCallRequests: pi.publicCallRequests.claimedLength,
    noteHashes: pi.noteHashes.claimedLength,
    nullifiers: pi.nullifiers.claimedLength,
    privateLogs: pi.privateLogs.claimedLength,
    newNotes: call.newNotes.length,
    isFeePayer: pi.isFeePayer,
    returnValues: call.returnValues.map(v => v.toString()),
  });
  for (const nested of call.nestedExecutionResults) {
    summarizeCalls(nested, names, out);
  }
  return out;
}

(TX ? describe : describe.skip)('PXE.proveTx with the zkVM host answered by the PXE (P2-real)', () => {
  jest.setTimeout(900_000);
  const log = createLogger('e2e:zkvm:provetx-p2real');

  it('seeds gen.py world into the PXE, proves Token.transfer with the PXE-backed host', async () => {
    const out = process.env.ZKVM_E2E_OUT!;
    mkdirSync(out, { recursive: true });
    const p2 = (await import(pathToFileURL(process.env.ZKVM_E2E_HOST!).href)) as PxeHostModule;
    const fixture = p2.loadFixture(readFileSync(`${TX}.host.json`, 'utf8'));
    const world = p2.genpyWorld(fixture);
    expect(world.nonFr).toEqual([]);
    // GEN_FR (genfr-align): the anchor timestamp, the expiration, the instances' immutables hash and six key hashes
    const genFr = world.header.timestamp !== undefined;
    expect(p2.genpyChain(fixture)).toEqual({ chainId: BigInt(CHAIN_ID), version: BigInt(ROLLUP_VERSION) });

    const calls: Record<string, number> = {};
    const sent: Tx[] = [];
    const node = makeStubNode(calls, sent, world);

    const zkvm = (await import(pathToFileURL(process.env.ZKVM_E2E_PKG!).href)) as ZkVmModule & {
      initThreads?: (n: number) => number;
      configureVerifier?: (c: { classes: number[] }) => void;
    };
    zkvm.initThreads?.(Number(process.env.ZKVM_E2E_THREADS ?? 8));
    // The local verify-after-prove checks a classed proof under the same class policy the node uses.
    const sizeClass = Number(process.env.PXE_ZKVM_SIZE_CLASS ?? 0);
    if (sizeClass > 0) {
      zkvm.configureVerifier?.({ classes: [sizeClass] });
    }
    // Stand-in: the v1a statement is gen.py's (the host would compute it as the guest does; pxe-host has no statement
    // builder yet). The host answers come from the PXE only.
    const statementBytes = readFileSync(`${TX}.stmt`);
    const statement = parseLeanVmStatementV1a(statementBytes);

    let programAccount: AztecAddress | undefined;
    let session: InstanceType<PxeHostModule['PxePrefetchedSession']> | undefined;
    let handler: (ZkVmHostCallbacks & { calls: [string, number][] }) | undefined;
    let rounds = 0;
    let openArgs: Record<string, unknown> = {};
    const hostFactory: ZkVmTxHostFactory = {
      open: args => {
        if (!args.pxe) {
          throw new Error('the PXE passed no store context');
        }
        const api = createZkVmPxeHostApi(args.pxe, args, { account: programAccount, genFr });
        if (genFr) {
          expect(api.anchorHeader.timestamp).toBe(world.header.timestamp);
          expect(api.txRequest.expirationTimestamp).toBe(world.expirationTimestamp);
          // Stand-in: this PXE runs the poseidon2 protocol hash, whose PublicKeys hold the incoming viewing key as a
          // Grumpkin point, so the store cannot hold gen.py's pq1-fr ivpk hash (PqPublicKeys needs
          // AZTEC_PROTOCOL_HASH=pq1fr). Every other instance field is the ContractStore's.
          const getInstance = api.getContractInstance.bind(api);
          api.getContractInstance = async address => {
            const i = await getInstance(address);
            const c = world.contracts.find(x => x.address === address);
            return i && c && i.publicKeys.ivpkMHash === undefined
              ? { ...i, publicKeys: { ...i.publicKeys, ivpkMHash: c.publicKeys[1] } }
              : i;
          };
        }
        openArgs = {
          origin: args.txRequest.origin.toString(),
          programAccount: programAccount?.toString(),
          anchorBlockNumber: api.anchorHeader.blockNumber,
          capsules: args.txRequest.capsules.length,
          authWitnesses: args.txRequest.authWitnesses.length,
          argsOfCalls: args.txRequest.argsOfCalls.length,
        };
        const s = new p2.PxePrefetchedSession(api);
        session = s;
        return Promise.resolve({
          statement: () => statement,
          prepare: async run => {
            rounds = await s.prepare(run);
            handler = s.host();
          },
          call: (o, a, n, phase) => {
            if (!handler) {
              throw new Error('host call before prefetch');
            }
            return handler.call(o, a, n, phase);
          },
        });
      },
    };

    const wallet = await TestWallet.create(
      node,
      { proverEnabled: true },
      { loggers: {}, zkvm: { module: zkvm, hostFactory } },
    );
    // The PXE's stores are private members; seeding writes through their public methods.
    const pxe = wallet['pxe'];
    expect(pxe['zkvm']).toBeDefined();

    const sender = await wallet.createSchnorrInitializerlessAccount(Fr.random(), Fr.random(), GrumpkinScalar.random());
    const recipient = await wallet.createSchnorrInitializerlessAccount(
      Fr.random(),
      Fr.random(),
      GrumpkinScalar.random(),
    );
    const from = sender.address;
    const to = recipient.address;

    // KeyStore: the program's account, registered with gen.py's nsk_m as its master nullifier-hiding secret key.
    const keyAccount = await pxe.registerAccount(
      {
        masterNullifierHidingSecretKey: new GrumpkinScalar(world.nskM),
        masterIncomingViewingSecretKey: GrumpkinScalar.random(),
        masterOutgoingViewingSecretKey: GrumpkinScalar.random(),
        masterTaggingSecretKey: GrumpkinScalar.random(),
        masterMessageSigningPublicKey: await Point.random(),
        masterFallbackPublicKey: await Point.random(),
      },
      Fr.random(),
    );
    programAccount = keyAccount.address;
    expect((await pxe['keyStore'].getAccountSecretKeys(programAccount)).masterNullifierHidingSecretKey.toBigInt()).toBe(
      world.nskM,
    );

    const tokenInstance = await getContractInstanceFromInstantiationParams(TokenContractArtifact, {
      constructorArtifact: 'constructor',
      constructorArgs: [from, 'TestToken', 'TT', 18],
      salt: Fr.random(),
      deployer: from,
    });
    await wallet.registerContract(tokenInstance, TokenContractArtifact);
    const token = Contract.at(tokenInstance.address, TokenContractArtifact, wallet);

    // ContractStore: gen.py's classes (id + preimage; a code-less artifact, as the store needs one) and instances.
    for (const c of world.contracts) {
      const artifact = {
        name: `GenpyContract_${c.address.toString(16).slice(0, 8)}`,
        aztecVersion: '',
        functions: [],
        nonDispatchPublicFunctions: [],
        outputs: { structs: {}, globals: {} },
        storageLayout: {},
        fileMap: {},
      };
      await pxe['contractStore'].addContractArtifact(artifact, {
        version: 1,
        id: new Fr(c.classId),
        artifactHash: new Fr(c.artifactHash),
        privateFunctionsRoot: new Fr(c.privateFunctionsRoot),
        publicBytecodeCommitment: new Fr(c.publicBytecodeCommitment),
        privateFunctions: [],
        packedBytecode: Buffer.alloc(0),
      });
      const fr = c.immutablesHash !== undefined;
      const [npk, ovpk, tpk, mspk, fbpk] = fr
        ? [0, 2, 3, 4, 5].map(k => new Fr(c.publicKeys[k]))
        : [...c.publicKeys.map(v => new Fr(v)), Fr.ZERO];
      await pxe['contractStore'].addContractInstance({
        version: 2,
        address: AztecAddress.fromBigIntUnsafe(c.address),
        salt: new Fr(c.salt),
        deployer: AztecAddress.fromBigIntUnsafe(c.deployer),
        originalContractClassId: new Fr(c.classId),
        initializationHash: new Fr(c.initializationHash),
        immutablesHash: new Fr(c.immutablesHash ?? 0n),
        publicKeys: new PublicKeys(npk, await Point.random(), ovpk, tpk, mspk, fbpk),
      });
    }

    // NoteStore + CapsuleStore, in one synced operation.
    const anchorHash = (await node.getBlockData(ANCHOR))!.blockHash.toString();
    const notes = world.notes.map(
      (n, i) =>
        new NoteDao(
          new Note(n.items.map(v => new Fr(v))),
          AztecAddress.fromBigIntUnsafe(n.contract),
          programAccount!,
          new Fr(n.slot ?? 0n),
          new Fr(n.randomness),
          new Fr(n.nonce),
          new Fr(n.noteHash),
          Fr.random(), // siloed nullifier: a store key here (the guest computes its nullifiers)
          TxHash.random(),
          ANCHOR,
          anchorHash,
          0,
          i,
        ),
    );
    // The simulated Token.transfer's own inputs, as in provetx_real.test.ts: two balance notes of `from` (60 + 70).
    const balancesSlot = TokenContractArtifact.storageLayout['balances'].slot;
    const simNotes = [60n, 70n].map(
      (value, i) =>
        new NoteDao(
          new Note([new Fr(value)]),
          tokenInstance.address,
          from,
          balancesSlot,
          Fr.random(),
          Fr.random(),
          Fr.random(),
          Fr.random(),
          TxHash.random(),
          ANCHOR,
          anchorHash,
          0,
          i,
        ),
    );
    await pxe['operationQueue'].runSynced(async (ctx: { changeSetId: string }) => {
      await pxe['noteStore'].addNotes(simNotes, from, ctx.changeSetId);
      await pxe['noteStore'].addNotes(notes, programAccount!, ctx.changeSetId);
      for (const p of world.functionPaths) {
        await pxe['capsuleStore'].setCapsule(
          AztecAddress.fromBigIntUnsafe(p.contract),
          new Fr(p.leaf),
          [p.leafIndex, ...p.siblings].map(v => new Fr(v)),
          ctx.changeSetId,
          programAccount!,
        );
      }
    });

    let proven: TxProvingResult | undefined;
    const proveTx = pxe.proveTx.bind(pxe);
    pxe.proveTx = async (...args: Parameters<typeof proveTx>) => {
      proven = await proveTx(...args);
      return proven;
    };

    // The tx carries gen.py's auth witness, args preimages and tx-level capsules (TxExecutionRequest fields).
    const S = p2.ZKVM_CAPSULE_SLOTS;
    const capsule = (slot: bigint, data: bigint[]) =>
      new Capsule(
        from,
        new Fr(slot),
        data.map(v => new Fr(v)),
      );
    const interaction = token.methods.transfer(to, 100n).with({
      authWitnesses: [
        new AuthWitness(
          new Fr(world.authWitness.requestHash),
          world.authWitness.witness.map(v => new Fr(v)),
        ),
      ],
      extraHashedArgs: world.preimages.map(
        p =>
          new HashedValues(
            p.values.map(v => new Fr(v)),
            new Fr(p.hash),
          ),
      ),
      capsules: [
        capsule(S.txRequest, world.txRequestCapsule),
        capsule(S.callContexts, world.callContextsCapsule),
        capsule(S.random, world.randomCapsule),
      ],
    });
    log.info(`sending Token.transfer(${to}, 100) from ${from}`);
    const { txHash } = await interaction.send({ from, wait: NO_WAIT });

    expect(proven).toBeDefined();
    expect(sent.length).toBe(1);
    const tx = sent[0];
    expect(tx.getTxHash().equals(txHash)).toBe(true);
    expect(proven!.leanVmProof!.statement.equals(statementBytes)).toBe(true);
    const provenance = session!.provenance.table();
    // every host call the proved run made was answered by a PXE API
    const answered = new Set(provenance.map(r => r.oracle));
    for (const [oracle] of handler!.calls) {
      expect(answered.has(oracle)).toBe(true);
    }

    writeFileSync(join(out, 'tx.bin'), tx.toBuffer());
    const names = new Map<string, string>();
    const nameCalls = async (call: PrivateCallExecutionResult) => {
      const { contractAddress, functionSelector } = call.publicInputs.callContext;
      const instance = await pxe.getContractInstance(contractAddress);
      const artifact = instance && (await pxe.getContractArtifact(instance.originalContractClassId));
      for (const f of artifact?.functions ?? []) {
        const sel = await FunctionSelector.fromNameAndParameters(f.name, f.parameters);
        if (sel.equals(functionSelector)) {
          names.set(`${contractAddress.toString()}:${sel.toString()}`, `${artifact!.name}.${f.name}`);
        }
      }
      for (const nested of call.nestedExecutionResults) {
        await nameCalls(nested);
      }
    };
    await nameCalls(proven!.privateExecutionResult.entrypoint);
    writeFileSync(
      join(out, 'sim.json'),
      JSON.stringify(
        {
          from: from.toString(),
          to: to.toString(),
          token: tokenInstance.address.toString(),
          calls: summarizeCalls(proven!.privateExecutionResult.entrypoint, names),
          hostOpenArgs: openArgs,
        },
        null,
        1,
      ),
    );
    const prove = {
      txHash: tx.getTxHash().toString(),
      txBytes: tx.toBuffer().length,
      programId: proven!.leanVmProof!.programId.toString('hex'),
      sizeClass: proven!.leanVmProof!.sizeClass,
      statementBytes: proven!.leanVmProof!.statement.length,
      proofBytes: proven!.leanVmProof!.proof.length,
      hostCalls: handler!.calls.reduce((n, [, k]) => n + k, 0),
      prefetchRounds: rounds,
    };
    writeFileSync(join(out, 'prove.json'), JSON.stringify(prove, null, 1));
    writeFileSync(join(out, 'provenance.json'), JSON.stringify(provenance, null, 1));
    writeFileSync(join(out, 'node_calls.json'), JSON.stringify(calls, null, 1));
    log.info(`P2-real tx sent`, { prove, provenance });
  });
});
