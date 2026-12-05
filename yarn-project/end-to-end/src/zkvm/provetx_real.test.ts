// PXE-bridge P3-real: the real `PXE.proveTx`, with `PXE_PROVER_BACKEND=zkvm`, on a private Token transfer. Skipped
// unless ZKVM_REAL_TX is set.
//
// Real: the wallet path (TestWallet.sendTx -> PXE.proveTx -> TxProvingResult.toTx -> node.sendTx), the PXE and its
// stores (in-memory LMDB), key derivation, contract registration, and the ACVM simulation of the account entrypoint
// (SchnorrInitializerlessAccount) and Token.transfer from the compiled noir-contracts artifacts, plus the
// zkVM backend (createPXE -> createZkVmBackend -> proveTxWithZkVm) with the native @aztec/zkvm prover.
//
// Stand-ins: the node is an in-process stub at a genesis-like block 1 (no L1, no world state); the sender's two
// Token balance notes are written straight into the PXE note store (no mint tx, no note discovery); the proof is of
// gen.py's hand-written transfer program (config b) with P2's PxeHostHandler answering host calls from gen.py's
// fixture, so the Tx's public data is gen.py's v1a statement, not this simulation's output.
//
// Env: ZKVM_REAL_TX=<gen.py output base> (.stmt, .host.json; PXE_ZKVM_TX_PROGRAM=<base>.py),
// ZKVM_E2E_PKG=<@aztec/zkvm dist/native.js>, ZKVM_E2E_HOST=<@aztec/zkvm-pxe-host dist/index.js>,
// ZKVM_E2E_OUT=<dir for tx.bin, prove.json, sim.json, node_calls.json>, plus PXE_PROVER_BACKEND=zkvm / PXE_ZKVM_*.
import { Contract, NO_WAIT } from '@aztec-labs/aztec.js/contracts';
import { BlockNumber, CheckpointNumber, IndexWithinCheckpoint } from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar } from '@aztec-labs/foundation/curves/grumpkin';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { createLogger } from '@aztec-labs/foundation/log';
import { TokenContractArtifact } from '@aztec-labs/noir-contracts.js/Token';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { ProtocolContractAddress } from '@aztec-labs/protocol-contracts';
import type { ZkVmHostCallbacks, ZkVmModule, ZkVmTxHostFactory } from '@aztec-labs/pxe/server';
import { STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS } from '@aztec-labs/standard-contracts/multi-call-entrypoint';
import { FunctionSelector, loadContractArtifact } from '@aztec-labs/stdlib/abi';
import { BlockHash, GENESIS_CHECKPOINT_HEADER_HASH } from '@aztec-labs/stdlib/block';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/stdlib/contract';
import { GasFees } from '@aztec-labs/stdlib/gas';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import type { NoirCompiledContract } from '@aztec-labs/stdlib/noir';
import { Note, NoteDao } from '@aztec-labs/stdlib/note';
import { parseLeanVmStatementV1a } from '@aztec-labs/stdlib/proofs';
import { AppendOnlyTreeSnapshot } from '@aztec-labs/stdlib/trees';
import {
  BlockHeader,
  GlobalVariables,
  type PrivateCallExecutionResult,
  type Tx,
  TxHash,
  type TxProvingResult,
} from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { TestWallet } from '../test-wallet/test_wallet.js';

const TX = process.env.ZKVM_REAL_TX;
const CHAIN_ID = 31337; // gen.py's statement chain id (0x7a69) and version 1
const ROLLUP_VERSION = 1;
const ANCHOR = BlockNumber(1);

/** In-process node stub: answers what the PXE asks at an empty block 1, records every call, throws on the rest. */
function makeStubNode(calls: Record<string, number>, sent: Tx[]) {
  const headers = [BlockNumber.ZERO, ANCHOR].map(blockNumber =>
    BlockHeader.empty({
      globalVariables: GlobalVariables.empty({
        blockNumber,
        chainId: new Fr(CHAIN_ID),
        version: new Fr(ROLLUP_VERSION),
      }),
    }),
  );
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
      nodeVersion: 'p3-real-stub',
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
          throw new Error(`stub node: ${prop} not implemented (P3-real)`);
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

(TX ? describe : describe.skip)('PXE.proveTx with the zkVM backend on a real Token transfer simulation', () => {
  jest.setTimeout(900_000);
  const log = createLogger('e2e:zkvm:provetx-real');

  it('simulates Token.transfer through the ACVM and proves with the zkVM backend', async () => {
    const out = process.env.ZKVM_E2E_OUT!;
    mkdirSync(out, { recursive: true });
    const calls: Record<string, number> = {};
    const sent: Tx[] = [];
    const node = makeStubNode(calls, sent);

    // zkVM backend: native @aztec/zkvm, P2's PxeHostHandler over gen.py's fixture, gen.py's v1a statement.
    const zkvm = (await import(pathToFileURL(process.env.ZKVM_E2E_PKG!).href)) as ZkVmModule & {
      initThreads?: (n: number) => number;
    };
    zkvm.initThreads?.(Number(process.env.ZKVM_E2E_THREADS ?? 8));
    const p2 = (await import(pathToFileURL(process.env.ZKVM_E2E_HOST!).href)) as {
      PxeHostHandler: new (services: unknown) => ZkVmHostCallbacks & { calls: [string, number][] };
      fixtureServices: (f: unknown) => unknown;
      loadFixture: (src: string) => unknown;
    };
    const statementBytes = readFileSync(`${TX}.stmt`);
    const statement = parseLeanVmStatementV1a(statementBytes);
    const fixture = readFileSync(`${TX}.host.json`, 'utf8');
    let handler: (ZkVmHostCallbacks & { calls: [string, number][] }) | undefined;
    let hostOpenArgs: { protocolNullifier?: string; entrypointFn?: string; anchorBlockNumber?: number } = {};
    const hostFactory: ZkVmTxHostFactory = {
      open: async args => {
        // The fixture host ignores what the PXE hands it; record it so the write-up can show what a real host gets.
        hostOpenArgs = {
          protocolNullifier: (await args.txRequest.toTxRequest().computeProtocolNullifier()).toString(),
          entrypointFn: args.privateExecutionResult.entrypoint.publicInputs.callContext.functionSelector.toString(),
          anchorBlockNumber: args.anchorBlockHeader.getBlockNumber(),
        };
        handler = new p2.PxeHostHandler(p2.fixtureServices(p2.loadFixture(fixture)));
        const h = handler;
        return { call: (o, a, n) => h.call(o, a, n), statement: () => statement };
      },
    };

    // PXE: createPXE (server entrypoint) with in-memory stores; proverBackend etc. from the PXE_* env.
    const wallet = await TestWallet.create(
      node,
      { proverEnabled: true },
      { loggers: {}, zkvm: { module: zkvm, hostFactory } },
    );
    // The harness reaches into the wallet's PXE for three things a wallet does not expose: the zkVM backend check,
    // the note store (stand-in notes), and proveTx (to keep the PrivateExecutionResult that sendTx discards).
    const pxe = wallet['pxe'];
    expect(pxe['zkvm']).toBeDefined();

    // Accounts: initializerless Schnorr (no deployment tx; the signing key is stored by a local utility call).
    const sender = await wallet.createSchnorrInitializerlessAccount(Fr.random(), Fr.random(), GrumpkinScalar.random());
    const recipient = await wallet.createSchnorrInitializerlessAccount(
      Fr.random(),
      Fr.random(),
      GrumpkinScalar.random(),
    );
    const from = sender.address;
    const to = recipient.address;

    // Token: the compiled noir-contracts artifact, registered (class + instance) but not deployed on the stub node.
    // ZKVM_REAL_TOKEN_ARTIFACT swaps in another build of the same contract (e.g. aztec-nr on pq1-fr hashes).
    const tokenArtifact = process.env.ZKVM_REAL_TOKEN_ARTIFACT
      ? loadContractArtifact(
          JSON.parse(readFileSync(process.env.ZKVM_REAL_TOKEN_ARTIFACT, 'utf8')) as NoirCompiledContract,
        )
      : TokenContractArtifact;
    const tokenInstance = await getContractInstanceFromInstantiationParams(tokenArtifact, {
      constructorArtifact: 'constructor',
      constructorArgs: [from, 'TestToken', 'TT', 18],
      salt: Fr.random(),
      deployer: from,
    });
    await wallet.registerContract(tokenInstance, tokenArtifact);
    const token = Contract.at(tokenInstance.address, tokenArtifact, wallet);

    // Balance notes for `from` (60 + 70), written straight into the PXE note store: a stand-in for a mint and note
    // discovery. The simulation reads them through the getNotes oracle and recomputes their hashes and nullifiers
    // in-circuit; noteHash / siloedNullifier here are store keys only.
    const balancesSlot = tokenArtifact.storageLayout['balances'].slot;
    const notes = await Promise.all(
      [60n, 70n].map(
        async (value, i) =>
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
            (await node.getBlockData(ANCHOR))!.blockHash.toString(),
            0,
            i,
          ),
      ),
    );
    // Private PXE members are untyped in its declarations; the change set id is a string.
    await pxe['operationQueue'].runSynced((ctx: { changeSetId: string }) =>
      pxe['noteStore'].addNotes(notes, from, ctx.changeSetId),
    );

    // Capture the proving result inside the wallet's own sendTx path.
    let proven: TxProvingResult | undefined;
    const proveTx = pxe.proveTx.bind(pxe);
    pxe.proveTx = async (...args: Parameters<typeof proveTx>) => {
      proven = await proveTx(...args);
      return proven;
    };

    log.info(`sending Token.transfer(${to}, 100) from ${from}`);
    const { txHash } = await token.methods.transfer(to, 100n).send({ from, wait: NO_WAIT });

    // Names every call in the simulated tree from the PXE's own contract registry.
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
    expect(proven).toBeDefined();
    expect(sent.length).toBe(1);
    const tx = sent[0];
    expect(tx.getTxHash().equals(txHash)).toBe(true);
    expect(proven!.leanVmProof!.statement.equals(statementBytes)).toBe(true);

    writeFileSync(join(out, 'tx.bin'), tx.toBuffer());
    const per = proven!.privateExecutionResult;
    await nameCalls(per.entrypoint);
    const sim = {
      from: from.toString(),
      to: to.toString(),
      token: tokenInstance.address.toString(),
      tokenArtifact: process.env.ZKVM_REAL_TOKEN_ARTIFACT ?? '@aztec-labs/noir-contracts.js/Token',
      tokenClassId: tokenInstance.currentContractClassId.toString(),
      calls: summarizeCalls(per.entrypoint, names),
      firstNullifier: per.firstNullifier.toString(),
      hostOpenArgs,
      vkTreeRoot: getVKTreeRoot().toString(),
      kernelTail: {
        // What the Tx carries: rebuilt from gen.py's statement by the S1 map, not from the simulation above.
        noteHashes: tx.data.forRollup?.end.noteHashes.filter(h => !h.isZero()).length,
        nullifiers: tx.data.forRollup?.end.nullifiers.filter(h => !h.isZero()).length,
        feePayer: tx.data.feePayer.toString(),
        vkTreeRoot: tx.data.constants.vkTreeRoot.toString(),
        chainId: tx.data.constants.txContext.chainId.toString(),
      },
    };
    writeFileSync(join(out, 'sim.json'), JSON.stringify(sim, null, 1));
    const prove = {
      txHash: tx.getTxHash().toString(),
      txBytes: tx.toBuffer().length,
      programId: proven!.leanVmProof!.programId.toString('hex'),
      sizeClass: proven!.leanVmProof!.sizeClass,
      statementBytes: proven!.leanVmProof!.statement.length,
      proofBytes: proven!.leanVmProof!.proof.length,
      hostCalls: handler!.calls.reduce((n, [, k]) => n + k, 0),
    };
    writeFileSync(join(out, 'prove.json'), JSON.stringify(prove, null, 1));
    writeFileSync(join(out, 'node_calls.json'), JSON.stringify(calls, null, 1));
    log.info(`P3-real tx sent`, { prove, calls: sim.calls.map(c => c.fn) });
  });
});
