// PXE-bridge pq1fr-real: the real `PXE.proveTx` (`PXE_PROVER_BACKEND=zkvm`) under `AZTEC_PROTOCOL_HASH=pq1fr`, on a
// private Token transfer whose contracts (Token, EcdsaRAccount and the standard contracts, including
// HandshakeRegistry and PostQuantumPublicKeyRegistry) all come from ONE aztec-nr pq1-fr build. The zkVM proof is in
// size class c20 with zero knowledge, and the PXE binds the statement strictly. Skipped unless ZKVM_PQ1_TX is set.
//
// Real: the wallet path (wallet.sendTx -> PXE.proveTx -> TxProvingResult.toTx -> node.sendTx), the PXE and its
// stores, pq1-fr key derivation and addresses, the pq1-fr key store, contract registration, the ACVM simulation of the
// pq1 artifacts, the pq1-fr notes v1 scheme (ML-KEM-768 handshake to the recipient's registered key, salted field
// cipher with MAC, pq1-fr tags), note discovery by normal sync, and the zkVM backend (native @aztec/zkvm, c20, ZK,
// strict).
//
// The chain is an in-process stub (pq1fr_stub_chain.ts) whose blocks hold the effects of the txs the PXEs simulate:
//   block 2: the sender's EcdsaR account deployment; its constructor delivers the signing-key note to the account,
//            and the sender's PXE finds it by normal sync (recipient-tsk tag) before the transfer reads it.
//   block 3: the recipient's EcdsaR account deployment, found the same way by the recipient's PXE.
//   block 4: the recipient registers its ML-KEM-768 key in the PostQuantumPublicKeyRegistry, with the rest of its
//            address preimage (constrained against its address).
//   block 5: Token's deployment, a stand-in holding only its initialization nullifiers (its constructor is public).
//   block 6: Token.transfer(to, 100): the sender's PXE checks the registered key against the recipient's address and
//            HandshakeRegistry encapsulates to it (handshake nullifier, 3 masked handshake logs), the note goes to
//            the recipient under the handshake's secret, the change note to the sender under its tsk secret.
//   block 7: a third account's (eve's) deployment.
// The recipient's PXE (a second PXE with its own keys) then syncs and lists the delivered note. Fresh recipient PXEs
// served tampered views of block 6 (ciphertext word, MAC, tag) and eve's PXE find nothing. Review fixes (G8 P4): an
// interactive handshake is refused (F2); eve replaying the recipient's handshake from her account pushes the same
// handshake nullifier, so the chain refuses it (F3); a transfer to eve, who has no registered key, falls back to a
// random secret without a handshake (F5); eve's PXE served a swapped registered key refuses to encapsulate (F6).
//
// Stand-ins (see the write-up): the sender's balance notes (60 + 70) are written into the note store (no mint: the stub
// has no public execution); the proof is gen.py's hand-written pq1-fr transfer (GEN_STMT=1 GEN_FR=1, config b) with
// P2's PxeHostHandler over gen.py's fixture, so the Tx's public data is gen.py's statement, and block 6 holds the
// PXE's simulated tail effects of the same transfer instead; Token's deployment is the stand-in block 5.
//
// Compiled-tx mode (PXE_ZKVM_MODE=compiled-tx, ZKVM_CTX_N2L set; W3d on the r6 world): instead of gen.py's
// statement, the PXE hands its own simulation of the transfer (EcdsaR entrypoint -> Token.transfer ->
// HandshakeRegistry.non_interactive_handshake, nothing stubbed) to noir2lean `compose`, refuses unless the composed
// program's v1a statement is byte-identical to the one it builds from the same simulation, and proves the composed
// program in its size class (PXE_ZKVM_SIZE_CLASS, e.g. 12 = s23). The Tx's public data is then this simulation's, so
// block 6 holds the proven Tx's own effects (tx.data), and the run writes programs.json (the composed program, its
// class, its expectedId) for the node.
//
// Env: AZTEC_PROTOCOL_HASH=pq1fr, ZKVM_PQ1_TX=<gen.py output base> (.stmt, .host.json; PXE_ZKVM_TX_PROGRAM=<base>.py),
// ZKVM_PQ1_TOKEN / ZKVM_PQ1_ACCOUNT=<pq1 artifacts>, ZKVM_E2E_PKG, ZKVM_E2E_HOST, ZKVM_E2E_OUT,
// ZKVM_E2E_WRONG_CLASS=<class> (also prove the same tx in that class, for the node's wrong-class case), PXE_ZKVM_*.
// Compiled-tx mode instead of ZKVM_PQ1_TX / ZKVM_E2E_HOST: ZKVM_CTX_N2L=<noir2lean>, ZKVM_CTX_GENPY=<aztec_tx dir>,
// ZKVM_CTX_ARTIFACTS=<compiler artifact dir (nargo output)>.
import { EcdsaRAccountContract } from '@aztec-labs/accounts/ecdsa';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { Contract, NO_WAIT } from '@aztec-labs/aztec.js/contracts';
import { DomainSeparator } from '@aztec-labs/constants';
import { getProtocolHashScheme, pq1frHashAsync } from '@aztec-labs/foundation/crypto/pq1fr';
import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { protocolContractsHash } from '@aztec-labs/protocol-contracts';
import {
  type MessagingSecretStrategy,
  type MessagingSecretStrategyRequest,
  defaultMessagingSecretStrategy,
} from '@aztec-labs/pxe/config';
import {
  type ComposedTx,
  Noir2LeanComposeCli,
  type PXEConfig,
  type ZkVmHostCallbacks,
  type ZkVmModule,
  type ZkVmTxHostFactory,
  createZkVmBackend,
  getPXEConfig,
  leanVmStatementOfCompiledTx,
  planCompiledTx,
  proveTxWithZkVm,
} from '@aztec-labs/pxe/server';
import { PrivateExecutionOracle, generateSimulatedProvingResult } from '@aztec-labs/pxe/simulator';
import { getStandardHandshakeRegistry } from '@aztec-labs/standard-contracts/handshake-registry';
import { STANDARD_HANDSHAKE_REGISTRY_ADDRESS } from '@aztec-labs/standard-contracts/handshake-registry/constants';
import { getStandardPostQuantumPublicKeyRegistry } from '@aztec-labs/standard-contracts/post-quantum-public-key-registry';
import { FunctionSelector, loadContractArtifact } from '@aztec-labs/stdlib/abi';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/stdlib/contract';
import {
  computeLogTag,
  computeNoteHashNonce,
  computeProtocolNullifier,
  computeSiloedPrivateInitializationNullifier,
  computeSiloedPrivateLogFirstField,
  computeSiloedPublicInitializationNullifier,
  siloNullifier,
} from '@aztec-labs/stdlib/hash';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import {
  MessagingSecret,
  OnchainDeliveryMode,
  PQ1FR_HANDSHAKE_LOG_DATA,
  PQ1FR_MESSAGE_CIPHERTEXT_LEN,
  PQ1FR_MLKEM_CIPHERTEXT_FIELDS,
  SiloedTag,
  pq1frCiphertextHash,
  pq1frDecapsulate,
  pq1frDecrypt,
  pq1frHandshakeAppSecret,
  pq1frHandshakeNullifier,
  pq1frHandshakeRawTag,
  pq1frKeyHalves,
  pq1frPairSecret,
  pq1frUnmaskHandshakeLog,
} from '@aztec-labs/stdlib/logs';
import type { NoirCompiledContract } from '@aztec-labs/stdlib/noir';
import { Note, NoteDao } from '@aztec-labs/stdlib/note';
import {
  ChonkProof,
  encodeLeanVmStatementV1a,
  leanVmPublicInput,
  leanVmStatementDigest,
  parseLeanVmStatementV1a,
  statementMatchesKernel,
} from '@aztec-labs/stdlib/proofs';
import { MerkleTreeId } from '@aztec-labs/stdlib/trees';
import {
  type BlockHeader,
  type PrivateCallExecutionResult,
  type TxExecutionRequest,
  TxHash,
  TxProvingResult,
  type TxSimulationResult,
} from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { TestWallet } from '../test-wallet/test_wallet.js';
import { type LogView, type MinedTx, StubChain } from './pq1fr_stub_chain.js';

const TX = process.env.ZKVM_PQ1_TX;
/** Compiled-tx mode: the noir2lean binary (the PXE composes the simulated calls instead of proving gen.py's tx). */
const N2L = process.env.ZKVM_CTX_N2L;
const COMPILED = process.env.PXE_ZKVM_MODE === 'compiled-tx';
const CHAIN_ID = 31337; // gen.py's statement chain id (0x7a69) and version 1
const ROLLUP_VERSION = 1;

const loadArtifact = (path: string) =>
  loadContractArtifact(JSON.parse(readFileSync(path, 'utf8')) as NoirCompiledContract);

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
    nullifierReadRequests: pi.nullifierReadRequests.claimedLength,
    keyValidationRequests: pi.keyValidationRequestsAndSeparators.claimedLength,
    privateCallRequests: pi.privateCallRequests.claimedLength,
    publicCallRequests: pi.publicCallRequests.claimedLength,
    noteHashes: pi.noteHashes.claimedLength,
    nullifiers: pi.nullifiers.claimedLength,
    privateLogs: pi.privateLogs.claimedLength,
    newNotes: call.newNotes.length,
    isFeePayer: pi.isFeePayer,
  });
  for (const nested of call.nestedExecutionResults) {
    summarizeCalls(nested, names, out);
  }
  return out;
}

/** Records the last `simulateTx` result of a wallet's PXE, so that the simulated tx can be mined. */
function captureSimulations(wallet: TestWallet) {
  const pxe = wallet['pxe'];
  const real = pxe.simulateTx.bind(pxe);
  const box: { last?: TxSimulationResult } = {};
  pxe.simulateTx = async (...args: Parameters<typeof real>) => {
    box.last = await real(...args);
    return box.last;
  };
  return box;
}

((COMPILED ? N2L : TX) ? describe : describe.skip)(
  'PXE.proveTx (zkVM backend) on pq1-fr hashes, strict, classed',
  () => {
    jest.setTimeout(1_800_000);
    const log = createLogger('e2e:zkvm:provetx-pq1fr');

    it('delivers a pq1-fr note through an ML-KEM handshake and proves the transfer with the zkVM backend', async () => {
      expect(getProtocolHashScheme()).toBe('pq1fr');
      const out = process.env.ZKVM_E2E_OUT!;
      mkdirSync(out, { recursive: true });
      const chain = await StubChain.create(CHAIN_ID, ROLLUP_VERSION);
      const node = chain.node();
      const tokenArtifact = loadArtifact(process.env.ZKVM_PQ1_TOKEN!);
      const accountArtifact = loadArtifact(process.env.ZKVM_PQ1_ACCOUNT!);

      const zkvm = (await import(pathToFileURL(process.env.ZKVM_E2E_PKG!).href)) as ZkVmModule & {
        initThreads?: (n: number) => number;
        configureVerifier?: (c: { classes: number[] }) => void;
      };
      zkvm.initThreads?.(Number(process.env.ZKVM_E2E_THREADS ?? 8));
      const config: PXEConfig = getPXEConfig();
      expect(config.proverBackend).toBe('zkvm');
      expect(config.zkvmStatementBinding).toBe('strict');
      expect(config.zkvmMode).toBe(COMPILED ? 'compiled-tx' : 'tx');
      // The local verify-after-prove checks a classed proof under the same class policy the node uses.
      if ((config.zkvmSizeClass ?? 1) > 0) {
        zkvm.configureVerifier?.({ classes: [config.zkvmSizeClass ?? 1] });
      }
      const p2 = COMPILED
        ? undefined
        : ((await import(pathToFileURL(process.env.ZKVM_E2E_HOST!).href)) as {
            PxeHostHandler: new (services: unknown) => ZkVmHostCallbacks & { calls: [string, number][] };
            fixtureServices: (f: unknown) => unknown;
            loadFixture: (src: string) => unknown;
          });
      // gen.py's statement (tx mode); in compiled-tx mode, the proven one, read back after proving.
      let statementBytes: Buffer = COMPILED ? Buffer.alloc(0) : readFileSync(`${TX}.stmt`);
      let statement = COMPILED ? undefined! : parseLeanVmStatementV1a(statementBytes);
      const fixture = COMPILED ? '' : readFileSync(`${TX}.host.json`, 'utf8');
      let handler: (ZkVmHostCallbacks & { calls: [string, number][] }) | undefined;
      let opened: { txRequest: TxExecutionRequest; anchorBlockHeader: BlockHeader } | undefined;
      // Compiled-tx mode: the compiler as the PXE drives it; the composed program carries its hints in its witness, so
      // no tx host session is ever opened.
      const composer = COMPILED
        ? new Noir2LeanComposeCli({
            noir2lean: N2L!,
            genpy: process.env.ZKVM_CTX_GENPY!,
            artifacts: [process.env.ZKVM_CTX_ARTIFACTS!],
            workDir: join(out, 'compose'),
          })
        : undefined;
      const composed: ComposedTx[] = [];
      if (composer) {
        const compose = composer.compose.bind(composer);
        composer.compose = async (...args: Parameters<typeof compose>) => {
          const c = await compose(...args);
          composed.push(c);
          return c;
        };
      }
      const hostFactory: ZkVmTxHostFactory = {
        open: args => {
          if (COMPILED) {
            return Promise.reject(new Error('compiled-tx mode opened a tx host session'));
          }
          const p2h = p2!;
          // The fixture host ignores what the PXE hands it (stand-in); keep it for the wrong-class proof.
          opened = { txRequest: args.txRequest, anchorBlockHeader: args.anchorBlockHeader };
          handler = new p2h.PxeHostHandler(p2h.fixtureServices(p2h.loadFixture(fixture)));
          const h = handler;
          return Promise.resolve({ call: (o, a, n) => h.call(o, a, n), statement: () => statement });
        },
      };

      // The sender wallet's strategy hook: the default, unless a negative overrides it.
      let strategyOverride: ((r: MessagingSecretStrategyRequest) => MessagingSecretStrategy) | undefined;
      const wallet = await TestWallet.create(
        node,
        { proverEnabled: true },
        {
          loggers: {},
          zkvm: { module: zkvm, hostFactory, compiledTx: composer },
          hooks: {
            resolveMessagingSecretStrategy: r =>
              Promise.resolve(strategyOverride?.(r) ?? defaultMessagingSecretStrategy(r)),
          },
        },
      );
      const pxe = wallet['pxe'];
      expect(pxe['zkvm']).toBeDefined();
      const senderSims = captureSimulations(wallet);
      // The recipient's own PXE: its own keys and stores, only simulating.
      const recipientWallet = await TestWallet.create(chain.node(), { proverEnabled: false, proverBackend: 'chonk' });
      const recipientSims = captureSimulations(recipientWallet);

      const diag: Record<string, any> = {
        scheme: getProtocolHashScheme(),
        protocolContractsHash: protocolContractsHash.toString(),
        handshakeRegistry: STANDARD_HANDSHAKE_REGISTRY_ADDRESS.toString(),
        mined: {},
      };
      const writeDiag = () =>
        writeFileSync(join(out, 'diag.json'), JSON.stringify({ ...diag, nodeCalls: chain.calls }, null, 1));
      const step = async <T>(name: string, fn: () => Promise<T>): Promise<T> => {
        try {
          return await fn();
        } catch (err) {
          diag.failedAt = name;
          diag.error = (err as Error).stack ?? String(err);
          writeDiag();
          throw err;
        }
      };
      const mine = async (label: string, mined: MinedTx) => {
        const block = await chain.mine([mined]);
        diag.mined[label] = {
          block,
          txHash: mined.txHash.toString(),
          noteHashes: mined.noteHashes.length,
          nullifiers: mined.nullifiers.length,
          privateLogs: mined.privateLogs.map(l => l.length),
        };
        log.info(`mined ${label} in block ${block}`, diag.mined[label]);
        return mined;
      };
      const mineSimulation = async (label: string, sim: TxSimulationResult | undefined) =>
        mine(label, await StubChain.minedTxOf(sim!.privateExecutionResult, sim!.publicInputs));

      // Accounts: EcdsaR (secp256r1), the compiled multi-call test account, through the REAL wallet path (pq1-fr keys
      // via pq1frAccountKeysFromSecret). Each is deployed: its constructor's signing-key note reaches the account's PXE
      // only through note discovery on the mined deployment.
      class Pq1EcdsaRAccountContract extends EcdsaRAccountContract {
        override getContractArtifact() {
          return Promise.resolve(accountArtifact);
        }
      }
      type AccountKeys = { secret: Fr; salt: Fr; signingKey: Buffer };
      const addAccount = async (w: TestWallet, keys: AccountKeys) => {
        const contract = new Pq1EcdsaRAccountContract(keys.signingKey);
        const manager = await w.createAccount({
          secret: keys.secret,
          salt: keys.salt,
          type: 'ecdsasecp256r1',
          contract,
        });
        expect(await w['pxe']['keyStore'].isPq1frAccount(manager.address)).toBe(true);
        return manager;
      };
      const signingKeySlot = accountArtifact.storageLayout['signing_public_key'].slot;
      const deployAccount = async (label: string, w: TestWallet, sims: { last?: TxSimulationResult }) => {
        const keys = { secret: Fr.random(), salt: Fr.random(), signingKey: randomBytes(32) };
        const manager = await addAccount(w, keys);
        const address = manager.address;
        const deploy = await manager.getDeployMethod();
        await deploy.simulate({ from: NO_FROM });
        await mineSimulation(`${label}Deploy`, sims.last);
        const keyNotes = await w['pxe'].debug.getNotes({
          contractAddress: address,
          storageSlot: signingKeySlot,
          scopes: [address],
        });
        diag[`${label}Account`] = {
          address: address.toString(),
          classId: manager.getInstance().currentContractClassId.toString(),
          isGrumpkinX: await address.isValid(),
          signingKeyNotesBySync: keyNotes.length,
          signingKeyNoteTx: keyNotes[0]?.txHash.toString(),
        };
        expect(keyNotes.length).toBe(1);
        expect(keyNotes[0].txHash.equals(chain.blocks[chain.tip].txs[0].txHash)).toBe(true);
        return { address, keys };
      };

      const sender = await step('sender account', () => deployAccount('sender', wallet, senderSims));
      const recipient = await step('recipient account', () =>
        deployAccount('recipient', recipientWallet, recipientSims),
      );
      const from = sender.address;
      const to = recipient.address;

      // The recipient registers its ML-KEM-768 key (its pq1-fr incoming viewing key) in the standard registry.
      const registry = await getStandardPostQuantumPublicKeyRegistry();
      const { publicKey: recipientEk, secretKey: recipientDk } =
        await recipientWallet['pxe']['keyStore'].getPq1frIncomingViewingKeyPair(to);
      await step('register post-quantum key', async () => {
        await Contract.at(registry.instance.address, registry.artifact, recipientWallet)
          .methods.register({ fields: recipientEk.toFields() })
          .simulate({ from: to });
        await mineSimulation('registerPostQuantumKey', recipientSims.last);
      });

      const tokenInstance = await getContractInstanceFromInstantiationParams(tokenArtifact, {
        constructorArtifact: 'constructor',
        constructorArgs: [from, 'TestToken', 'TT', 18],
        salt: Fr.random(),
        deployer: from,
      });
      await wallet.registerContract(tokenInstance, tokenArtifact);
      await recipientWallet.registerContract(tokenInstance, tokenArtifact);
      const token = Contract.at(tokenInstance.address, tokenArtifact, wallet);
      diag.token = {
        address: tokenInstance.address.toString(),
        classId: tokenInstance.currentContractClassId.toString(),
      };

      // Token's deployment (its constructor is public, which the stub cannot execute): a stand-in block holding only its
      // initialization nullifiers, so that its private and utility functions find it initialized.
      await mine('tokenDeployStandIn', {
        txHash: TxHash.random(),
        noteHashes: [],
        nullifiers: [
          await computeSiloedPrivateInitializationNullifier(tokenInstance.address, tokenInstance.initializationHash),
          await computeSiloedPublicInitializationNullifier(tokenInstance.address),
        ],
        privateLogs: [],
      });

      // Balance notes for `from` (60 + 70) written into the note store: a stand-in for a mint and note discovery.
      const balancesSlot = tokenArtifact.storageLayout['balances'].slot;
      const anchorHash = (await node.getBlockData(chain.tip))!.blockHash.toString();
      const balanceNotes = [60n, 70n].map(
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
            chain.tip,
            anchorHash,
            0,
            i,
          ),
      );
      await pxe['operationQueue'].runSynced((ctx: { changeSetId: string }) =>
        pxe['noteStore'].addNotes(balanceNotes, from, ctx.changeSetId),
      );

      let proven: TxProvingResult | undefined;
      const proveTx = pxe.proveTx.bind(pxe);
      pxe.proveTx = async (...args: Parameters<typeof proveTx>) => {
        proven = await proveTx(...args);
        return proven;
      };

      // F2: an interactive handshake is refused under pq1-fr (its recipient signature is not post-quantum).
      const reviewFixes: Record<string, unknown> = {};
      strategyOverride = () => ({ type: 'interactive-handshake' });
      const interactive = await token.methods
        .transfer(to, 1n)
        .simulate({ from })
        .then(
          () => 'accepted',
          (err: Error) => err.message,
        );
      strategyOverride = undefined;
      reviewFixes.f2InteractiveHandshake = interactive;
      expect(interactive).toContain('pq1-fr: interactive handshakes are unavailable');

      log.info(`sending Token.transfer(${to}, 100) from ${from}`);
      const { txHash } = await step('transfer send', () =>
        token.methods.transfer(to, 100n).send({ from, wait: NO_WAIT }),
      );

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
      expect(chain.sent.length).toBe(1);
      const tx = chain.sent[0];
      expect(tx.getTxHash().equals(txHash)).toBe(true);
      if (COMPILED) {
        statementBytes = proven!.leanVmProof!.statement;
        statement = parseLeanVmStatementV1a(statementBytes);
      }
      expect(proven!.leanVmProof!.statement.equals(statementBytes)).toBe(true);
      writeFileSync(join(out, 'tx.bin'), tx.toBuffer());

      // Block 6: the transfer's effects as the PXE simulated them (tail outputs). The stand-in balance notes are the only
      // settled reads the chain does not hold.
      const per = proven!.privateExecutionResult;
      if (COMPILED) {
        // Digest equality, recomputed here from the simulation (independently of the prover's own check): the PXE's S1
        // statement of the simulated calls == the composed program's statement == the proof's statement, and the
        // composed witness's public input is D.
        expect(composed.length).toBe(1);
        const c = composed[0];
        const plan = planCompiledTx(per, await composer!.artifacts(), config.zkvmCompiledTxStub ?? []);
        const pxeStatement = await leanVmStatementOfCompiledTx(plan, {
          protocolContractsHash,
          vkTreeRoot: getVKTreeRoot(),
        });
        const pxeBytes = encodeLeanVmStatementV1a(pxeStatement.statement);
        const dOf = (b: Buffer) => '0x' + leanVmStatementDigest(b).D.toString(16).padStart(64, '0');
        const witPub = /^pub (\d+) (\d+)$/m.exec(c.wit);
        const digests = {
          calls: plan.map(p => ({ idx: p.idx, label: p.label, parent: p.parent, stubbed: p.stubbed })),
          pxeStatement: dOf(pxeBytes),
          composedStatement: dOf(c.statementBytes),
          proofStatement: dOf(statementBytes),
          composedWitnessPublicInput: witPub && [witPub[1], witPub[2]],
          publicInputOfD: leanVmPublicInput(leanVmStatementDigest(pxeBytes).D).map(String),
          bytesEqual: {
            pxeVsComposed: pxeBytes.equals(c.statementBytes),
            pxeVsProof: pxeBytes.equals(statementBytes),
          },
          statementBytes: pxeBytes.length,
          statementMatchesKernelOfTx: statementMatchesKernel(statement, tx.data),
          firstNullifierIsProtocolNullifier: new Fr(statement.nullifiers[0]).equals(per.firstNullifier),
          composeSummary: c.summary,
          composeDir: c.dir,
        };
        diag.compiledTx = digests;
        writeFileSync(join(out, 'digests.json'), JSON.stringify(digests, null, 1));
        writeFileSync(join(out, 'pxe_statement.bin'), pxeBytes);
        expect(digests.bytesEqual).toEqual({ pxeVsComposed: true, pxeVsProof: true });
        expect(digests.composedWitnessPublicInput).toEqual(digests.publicInputOfD);
        expect(digests.statementMatchesKernelOfTx).toEqual([]);
        expect(digests.firstNullifierIsProtocolNullifier).toBe(true);
        expect(plan.some(p => p.stubbed)).toBe(false);
        // The node's programs file: the composed program in the proof's size class, pinned to its (classed) id.
        copyFileSync(join(c.dir!, 'out', 'tx.py'), join(out, 'tx.py'));
        writeFileSync(
          join(out, 'programs.json'),
          JSON.stringify(
            [
              {
                source: 'tx.py',
                minLog: config.zkvmMinLog ?? 0,
                classes: [proven!.leanVmProof!.sizeClass],
                expectedId: proven!.leanVmProof!.programId.toString('hex'),
              },
            ],
            null,
            1,
          ),
        );
      }
      const standInReads: string[] = [];
      const readsNode = {
        findLeavesIndexes: async (...args: Parameters<AztecNode['findLeavesIndexes']>) => {
          const found = await node.findLeavesIndexes(...args);
          return found.map((f, i) => {
            if (f) {
              return f;
            }
            standInReads.push(`${MerkleTreeId[args[1]]}:${args[2][i].toString()}`);
            return { data: 0n, l2BlockNumber: chain.tip, l2BlockHash: chain.blocks[chain.tip].hash };
          });
        },
      } as AztecNode;
      const { publicInputs: transferTail } = await step('transfer tail', () =>
        generateSimulatedProvingResult(
          per,
          (a, s) => Promise.resolve(`${a.toString()}:${s.toString()}`),
          readsNode,
          per.entrypoint.publicInputs.anchorBlockHeader.globalVariables.timestamp + 86_400n,
        ),
      );
      // The two stand-in balance notes.
      diag.standInReads = standInReads;
      expect(standInReads.map(r => r.split(':')[0])).toEqual(['NOTE_HASH_TREE', 'NOTE_HASH_TREE']);
      // Compiled-tx mode: the proven Tx's own effects (tx.data, from the proven statement) are what block 6 holds; they
      // must be the simulated tail's.
      const simulatedTransfer = await StubChain.minedTxOf(per, transferTail);
      const provenTransfer = await StubChain.minedTxOf(per, tx.data);
      if (COMPILED) {
        const eq = (a: Fr[], b: Fr[]) => a.length === b.length && a.every((f, i) => f.equals(b[i]));
        diag.compiledTxEffects = {
          txHashIsSentTx: provenTransfer.txHash.equals(tx.getTxHash()),
          noteHashesEqualSimulatedTail: eq(provenTransfer.noteHashes, simulatedTransfer.noteHashes),
          nullifiersEqualSimulatedTail: eq(provenTransfer.nullifiers, simulatedTransfer.nullifiers),
          privateLogsEqualSimulatedTail:
            provenTransfer.privateLogs.length === simulatedTransfer.privateLogs.length &&
            provenTransfer.privateLogs.every((l, i) => eq(l, simulatedTransfer.privateLogs[i])),
        };
        writeDiag();
        expect(diag.compiledTxEffects).toEqual({
          txHashIsSentTx: true,
          noteHashesEqualSimulatedTail: true,
          nullifiersEqualSimulatedTail: true,
          privateLogsEqualSimulatedTail: true,
        });
      }
      const transfer = await mine('transfer', COMPILED ? provenTransfer : simulatedTransfer);

      // The recipient's PXE: normal sync of Token for `to` discovers the handshake and the note.
      const recipientNotes = await step('recipient sync', () =>
        recipientWallet['pxe'].debug.getNotes({ contractAddress: tokenInstance.address, owner: to, scopes: [to] }),
      );
      const recipientBalance = await step('recipient balance', () =>
        Contract.at(tokenInstance.address, tokenArtifact, recipientWallet)
          .methods.balance_of_private(to)
          .simulate({ from: to }),
      );
      diag.recipientDiscovery = {
        notes: recipientNotes.map(n => ({ value: n.note.items[0].toString(), txHash: n.txHash.toString() })),
        balance: String(recipientBalance.result ?? recipientBalance),
      };
      expect(recipientNotes.map(n => n.note.items[0].toBigInt())).toEqual([100n]);
      expect(recipientNotes[0].txHash.equals(transfer.txHash)).toBe(true);

      // The sender's change note (30), found by the sender's PXE under its recipient-tsk tag.
      const senderNotes = await pxe.debug.getNotes({
        contractAddress: tokenInstance.address,
        owner: from,
        scopes: [from],
      });
      diag.senderChange = senderNotes
        .filter(n => n.txHash.equals(transfer.txHash))
        .map(n => n.note.items[0].toString());
      expect(diag.senderChange).toEqual([new Fr(30n).toString()]);

      // The delivery as the chain holds it: the 3 handshake logs to `to` (log j under its own tag), and the note log
      // under the handshake's secret.
      const hsTags = await Promise.all(
        [0, 1, 2].map(async j =>
          computeSiloedPrivateLogFirstField(
            STANDARD_HANDSHAKE_REGISTRY_ADDRESS,
            await computeLogTag(pq1frHandshakeRawTag(to, j), DomainSeparator.NON_INTERACTIVE_HANDSHAKE_LOG_TAG),
          ),
        ),
      );
      const hsLogs = hsTags.flatMap(t => chain.logsWithTag(t).filter(l => l.tx.txHash.equals(transfer.txHash)));
      expect(hsLogs.length).toBe(3);
      // N1: the 3 handshake logs of the tx carry 3 distinct first fields (siloed tags), one per log index, and no first
      // field repeats among the tx's logs.
      const firstFields = transfer.privateLogs.map(l => l[0].toString());
      const hsFirstFields = firstFields.filter(f => hsTags.some(t => t.toString() === f));
      reviewFixes.n1HandshakeTags = {
        handshakeLogs: hsFirstFields.length,
        distinctHandshakeFirstFields: new Set(hsFirstFields).size,
        txLogs: firstFields.length,
        distinctTxFirstFields: new Set(firstFields).size,
      };
      expect(reviewFixes.n1HandshakeTags).toEqual({
        handshakeLogs: 3,
        distinctHandshakeFirstFields: 3,
        txLogs: 7,
        distinctTxFirstFields: 7,
      });
      // F4: the logs are masked to the recipient; no word repeats across them, and only the recipient unmasks them.
      const hsWords = hsLogs.flatMap(l => l.logData.slice(1).map(w => w.toString()));
      const unmasked = hsLogs.map(l => pq1frUnmaskHandshakeLog(to, l.logData.slice(1))!);
      expect(unmasked.map(u => u?.j).sort()).toEqual([0, 1, 2]);
      const ordered = [0, 1, 2].map(j => unmasked.find(u => u.j === j)!.body);
      const hCt = ordered[0][1];
      expect(ordered.every(b => b[1].equals(hCt))).toBe(true);
      const ct = ordered.flatMap(b => b.slice(2, 2 + PQ1FR_HANDSHAKE_LOG_DATA)).slice(0, PQ1FR_MLKEM_CIPHERTEXT_FIELDS);
      expect(pq1frCiphertextHash(ct).equals(hCt)).toBe(true);
      reviewFixes.f4HandshakeLogs = {
        distinctWords: new Set(hsWords).size,
        words: hsWords.length,
        hCtInClear: hsWords.includes(hCt.toString()),
        senderUnmasks: hsLogs.filter(l => pq1frUnmaskHandshakeLog(from, l.logData.slice(1))).length,
      };
      expect(reviewFixes.f4HandshakeLogs).toEqual({
        distinctWords: 45,
        words: 45,
        hCtInClear: false,
        senderUnmasks: 0,
      });
      const sApp = pq1frHandshakeAppSecret(recipientDk, to, hCt, ct, tokenInstance.address)!;
      // F3: the registry pushed the handshake nullifier H_PQ_HS_NULLIFIER(S), siloed by its address.
      const kRecipient = pq1frDecapsulate(recipientDk, hCt, ct)!;
      const hsNullifier = await siloNullifier(
        STANDARD_HANDSHAKE_REGISTRY_ADDRESS,
        pq1frHandshakeNullifier(pq1frPairSecret(kRecipient, hCt, to)),
      );
      expect(transfer.nullifiers.some(n => n.equals(hsNullifier))).toBe(true);
      const noteLogOf = async (secret: Fr, index: number) => {
        for (const mode of [OnchainDeliveryMode.UNCONSTRAINED, OnchainDeliveryMode.CONSTRAINED]) {
          const tag = await SiloedTag.compute({
            extendedSecret: new MessagingSecret(secret, tokenInstance.address, mode),
            index,
          });
          const hit = chain.logsWithTag(tag.value).filter(l => l.tx.txHash.equals(transfer.txHash));
          if (hit.length) {
            return { mode, tag: tag.value, ...hit[0] };
          }
        }
        return undefined;
      };
      const tagScan: Record<string, unknown>[] = [];
      for (const mode of [OnchainDeliveryMode.UNCONSTRAINED, OnchainDeliveryMode.CONSTRAINED]) {
        for (let index = 0; index < 4; index++) {
          const tag = await SiloedTag.compute({
            extendedSecret: new MessagingSecret(sApp, tokenInstance.address, mode),
            index,
          });
          for (const hit of chain.logsWithTag(tag.value)) {
            const pt = pq1frDecrypt(sApp, hit.logData.slice(1, 1 + PQ1FR_MESSAGE_CIPHERTEXT_LEN));
            tagScan.push({ mode, index, logIndex: hit.logIndex, tx: hit.tx.txHash.toString(), pt: pt?.map(String) });
          }
        }
      }
      diag.tagScan = tagScan;
      const noteLog = (await noteLogOf(sApp, 0))!;
      expect(noteLog).toBeDefined();
      expect(noteLog.tx.txHash.equals(transfer.txHash)).toBe(true);
      const ciphertext = noteLog.logData.slice(1, 1 + PQ1FR_MESSAGE_CIPHERTEXT_LEN);
      const plaintext = pq1frDecrypt(sApp, ciphertext);
      expect(plaintext).toBeDefined();
      expect(plaintext!.some(f => f.equals(new Fr(100n)))).toBe(true);

      // Negatives at decryption (TS, on the mined ciphertext): a wrong recipient's handshake secret, and a tampered
      // ciphertext word, salt or MAC, fail the MAC; an unused tag index or a tampered tag finds no log.
      const eveWallet = await TestWallet.create(chain.node(), { proverEnabled: false, proverBackend: 'chonk' });
      const eveSims = captureSimulations(eveWallet);
      const eve = await step('eve account', () => deployAccount('eve', eveWallet, eveSims));
      const { secretKey: eveDk, publicKey: eveEk } = await eveWallet['pxe']['keyStore'].getPq1frIncomingViewingKeyPair(
        eve.address,
      );
      const eveSecret = pq1frHandshakeAppSecret(eveDk, eve.address, hCt, ct, tokenInstance.address);
      const tamper = (fields: Fr[], i: number) => fields.map((f, k) => (k === i ? f.add(Fr.ONE) : f));
      const negatives = {
        wrongRecipientSecretDiffers: !eveSecret?.equals(sApp),
        wrongRecipientDecrypt: pq1frDecrypt(eveSecret ?? Fr.ZERO, ciphertext) === undefined,
        tamperedCiphertextWord: pq1frDecrypt(sApp, tamper(ciphertext, 3)) === undefined,
        tamperedMac: pq1frDecrypt(sApp, tamper(ciphertext, PQ1FR_MESSAGE_CIPHERTEXT_LEN - 1)) === undefined,
        tamperedSalt: pq1frDecrypt(sApp, tamper(ciphertext, 0)) === undefined,
        // Index 0 is the note and index 1 Token's Transfer event to the recipient; index 2 was never used.
        unusedTagIndexNotFound: (await noteLogOf(sApp, 2)) === undefined,
        tamperedTagNotFound: chain.logsWithTag(noteLog.tag.add(Fr.ONE)).length === 0,
        tamperedHandshakeCtRefused:
          pq1frHandshakeAppSecret(recipientDk, to, hCt, tamper(ct, 7), tokenInstance.address) === undefined,
      };

      // Negatives through note discovery: fresh PXEs of the recipient (same keys) served a tampered block 6, and the
      // third account's PXE served the real one, list no note.
      const noteLogIndex = noteLog.logIndex;
      const views: Record<string, LogView> = {
        tamperedCiphertext: (l, t, i) => (t.txHash.equals(transfer.txHash) && i === noteLogIndex ? tamper(l, 4) : l),
        tamperedMac: (l, t, i) =>
          t.txHash.equals(transfer.txHash) && i === noteLogIndex ? tamper(l, PQ1FR_MESSAGE_CIPHERTEXT_LEN) : l,
        wrongTag: (l, t, i) => (t.txHash.equals(transfer.txHash) && i === noteLogIndex ? tamper(l, 0) : l),
      };
      const discovery: Record<string, number> = {};
      for (const [name, view] of Object.entries(views)) {
        const w = await TestWallet.create(chain.node(view), { proverEnabled: false, proverBackend: 'chonk' });
        const again = await addAccount(w, recipient.keys);
        expect(again.address.equals(to)).toBe(true);
        await w.registerContract(tokenInstance, tokenArtifact);
        discovery[name] = (
          await w['pxe'].debug.getNotes({ contractAddress: tokenInstance.address, owner: to, scopes: [to] })
        ).length;
      }
      await eveWallet.registerContract(tokenInstance, tokenArtifact);
      discovery.wrongRecipient = (
        await eveWallet['pxe'].debug.getNotes({
          contractAddress: tokenInstance.address,
          owner: eve.address,
          scopes: [eve.address],
        })
      ).length;
      diag.negatives = { decryption: negatives, discoveredNotes: discovery };
      writeDiag();
      expect(Object.values(negatives).every(Boolean)).toBe(true);
      expect(discovery).toEqual({ tamperedCiphertext: 0, tamperedMac: 0, wrongTag: 0, wrongRecipient: 0 });

      // F5: eve has registered no ML-KEM key, so unconstrained delivery to her uses a random secret: the transfer
      // simulates without a HandshakeRegistry call instead of aborting. It is sent by the recipient, whose 100 note is on
      // the chain (the sender's stand-in balance notes are not).
      const toEve = await step('F5 transfer to eve', () =>
        Contract.at(tokenInstance.address, tokenArtifact, recipientWallet)
          .methods.transfer(eve.address, 1n)
          .simulate({ from: to }),
      );
      const calledContracts = (c: PrivateCallExecutionResult): string[] => [
        c.publicInputs.callContext.contractAddress.toString(),
        ...c.nestedExecutionResults.flatMap(calledContracts),
      ];
      const toEveCalls = calledContracts(recipientSims.last!.privateExecutionResult.entrypoint);
      // R2: the fallback is surfaced on the simulation result as a typed warning the wallet can act on.
      const toEveWarnings = recipientSims.last!.warnings.map(w => ({
        kind: w.kind,
        contractAddress: w.contractAddress.toString(),
        recipient: w.recipient.toString(),
      }));
      // A PXE with requireRecipientRegistration refuses the fallback instead.
      const strict = await TestWallet.create(chain.node(), {
        proverEnabled: false,
        proverBackend: 'chonk',
        requireRecipientRegistration: true,
      });
      expect((await addAccount(strict, recipient.keys)).address.equals(to)).toBe(true);
      await strict.registerContract(tokenInstance, tokenArtifact);
      let strictRefusal = '';
      try {
        await Contract.at(tokenInstance.address, tokenArtifact, strict)
          .methods.transfer(eve.address, 1n)
          .simulate({ from: to });
      } catch (e: any) {
        strictRefusal = String(e?.message ?? e);
      }
      reviewFixes.f5NoKeyFallback = {
        simulated: toEve !== undefined,
        handshakeRegistryCalled: toEveCalls.includes(STANDARD_HANDSHAKE_REGISTRY_ADDRESS.toString()),
        warnings: toEveWarnings,
        requireRecipientRegistration: strictRefusal.split('\n')[0].slice(0, 300),
      };
      writeDiag();
      expect(reviewFixes.f5NoKeyFallback).toMatchObject({ simulated: true, handshakeRegistryCalled: false });
      expect(toEveWarnings).toEqual([
        {
          kind: 'Pq1frRecipientUnregistered',
          contractAddress: tokenInstance.address.toString(),
          recipient: eve.address.toString(),
        },
      ]);
      expect(strictRefusal).toContain('refusing the random-secret fallback (requireRecipientRegistration)');

      // F3: eve replays the recipient's handshake (the honest K and ct, which the recipient can always recompute) from
      // her own account. Same pair secret, same handshake nullifier: the chain refuses the tx.
      const registryArtifact = (await getStandardHandshakeRegistry()).artifact;
      const replayAnswer = [...pq1frKeyHalves(kRecipient), ...ct];
      const realEncapsulate = PrivateExecutionOracle.prototype.pq1frMlkemEncapsulate;
      PrivateExecutionOracle.prototype.pq1frMlkemEncapsulate = () => Promise.resolve(replayAnswer);
      try {
        await step('F3 replay simulate', () =>
          Contract.at(STANDARD_HANDSHAKE_REGISTRY_ADDRESS, registryArtifact, eveWallet)
            .methods.non_interactive_handshake(eve.address, to)
            .simulate({ from: eve.address }),
        );
      } finally {
        PrivateExecutionOracle.prototype.pq1frMlkemEncapsulate = realEncapsulate;
      }
      const replay = await StubChain.minedTxOf(eveSims.last!.privateExecutionResult, eveSims.last!.publicInputs);
      const replayMined = await chain.mine([replay]).then(
        () => 'mined',
        (err: Error) => err.message,
      );
      reviewFixes.f3Replay = {
        sameNullifier: replay.nullifiers.some(n => n.equals(hsNullifier)),
        chain: replayMined,
      };
      expect(reviewFixes.f3Replay).toEqual({
        sameNullifier: true,
        chain: `stub chain: duplicate nullifier ${hsNullifier} in tx ${replay.txHash}`,
      });

      // F6: eve's honest PXE encapsulates to the recipient (the registered key matches its address); a fresh PXE of eve
      // served a view of block 4 in which the recipient's registered key is eve's own refuses to.
      const honest = await step('F6 honest simulate', () =>
        Contract.at(STANDARD_HANDSHAKE_REGISTRY_ADDRESS, registryArtifact, eveWallet)
          .methods.non_interactive_handshake(eve.address, to)
          .simulate({ from: eve.address }),
      );
      const registration = diag.mined.registerPostQuantumKey.txHash as string;
      const eveEkFields: Fr[] = eveEk.toFields();
      const swap = new Map<string, Fr>(
        recipientEk.toFields().map((f: Fr, i: number) => [f.toString(), eveEkFields[i]]),
      );
      const swapped = await TestWallet.create(
        chain.node((l, t) =>
          t.txHash.toString() === registration ? l.map((f, i) => (i > 0 ? (swap.get(f.toString()) ?? f) : f)) : l,
        ),
        { proverEnabled: false, proverBackend: 'chonk' },
      );
      const eveAgain = await addAccount(swapped, eve.keys);
      const swappedResult = await Contract.at(STANDARD_HANDSHAKE_REGISTRY_ADDRESS, registryArtifact, swapped)
        .methods.non_interactive_handshake(eveAgain.address, to)
        .simulate({ from: eveAgain.address })
        .then(
          () => 'accepted',
          (err: Error) => err.message,
        );
      reviewFixes.f6KeyCheck = { honest: honest !== undefined, swappedKey: swappedResult };
      expect(swappedResult).toContain(`The post-quantum public key registered for ${to} does not match its address`);
      diag.reviewFixes = reviewFixes;
      writeDiag();

      await nameCalls(per.entrypoint);
      const simCalls = summarizeCalls(per.entrypoint, names);
      const total = (k: string) => simCalls.reduce((n, c) => n + Number(c[k] ?? 0), 0);
      const sim: Record<string, unknown> = {
        from: from.toString(),
        to: to.toString(),
        token: tokenInstance.address.toString(),
        calls: simCalls,
        firstNullifier: per.firstNullifier.toString(),
        vkTreeRoot: getVKTreeRoot().toString(),
        delivery: {
          handshakeLogs: hsLogs.length,
          handshakeNullifier: hsNullifier.toString(),
          hCt: hCt.toString(),
          noteLogMode: noteLog.mode,
          noteLogTag: noteLog.tag.toString(),
          plaintextFields: plaintext!.length,
        },
        effects: {
          simulation: {
            noteHashes: total('noteHashes'),
            nullifiers: total('nullifiers'),
            privateLogs: total('privateLogs'),
            protocolNullifier: 1,
          },
          mined: diag.mined.transfer,
          statement: {
            noteHashes: statement.noteHashes.length,
            nullifiers: statement.nullifiers.length,
            privateLogs: statement.privateLogs.length,
          },
          txCarries: {
            noteHashes: tx.data.forRollup?.end.noteHashes.filter(h => !h.isZero()).length,
            nullifiers: tx.data.forRollup?.end.nullifiers.filter(h => !h.isZero()).length,
            privateLogs: tx.data.forRollup?.end.privateLogs.filter(l => !l.isEmpty()).length,
          },
        },
        kernelTail: {
          feePayer: tx.data.feePayer.toString(),
          vkTreeRoot: tx.data.constants.vkTreeRoot.toString(),
          protocolContractsHash: tx.data.constants.protocolContractsHash.toString(),
          chainId: tx.data.constants.txContext.chainId.toString(),
        },
      };
      // NULL_NR[0] and the note hash nonces: the TS pq1-fr rules (stdlib, zkvm/pxe-t253x: the addendum's protocol
      // nullifier) on gen.py's tx request (origin, chain_id, version, salt) against the proved statement's first
      // nullifier; the nonces NOTE_HASH_NONCE(NULL_NR[0], k) are written for run.sh to check against pq1fr.py. The PXE's
      // own simulated tx (per.firstNullifier) has another origin and salt (the accounts and the request are the
      // wallet's), so it is recorded, not compared. ZKVM_PQ1_NULL0=strict asserts the agreement.
      if (!COMPILED) {
        // gen.py's tx request as the fixture host serves it (zkvm_input)
        const services = p2!.fixtureServices(p2!.loadFixture(fixture)) as {
          txRequest: { getTxRequest(): { origin: bigint; chainId: bigint; version: bigint; salt: bigint } };
        };
        const req = services.txRequest.getTxRequest();
        const tsNull0 = await computeProtocolNullifier(
          await pq1frHashAsync('PROTOCOL_NULLIFIER', [req.origin, req.chainId, req.version, req.salt]),
        );
        const provedNull0 = new Fr(statement.nullifiers[0]);
        const nonces = await Promise.all(statement.noteHashes.map((_, k) => computeNoteHashNonce(tsNull0, k)));
        Object.assign(sim, {
          null0: {
            ts: tsNull0.toString(),
            proved: provedNull0.toString(),
            equal: tsNull0.equals(provedNull0),
            noncesTs: nonces.map(n => n.toString()),
            pxeSimulatedTx: per.firstNullifier.toString(),
          },
        });
        if (process.env.ZKVM_PQ1_NULL0 === 'strict') {
          expect(tsNull0.toString()).toBe(provedNull0.toString());
        }
      }
      writeFileSync(join(out, 'sim.json'), JSON.stringify(sim, null, 1));
      const prove = {
        txHash: tx.getTxHash().toString(),
        txBytes: tx.toBuffer().length,
        programId: proven!.leanVmProof!.programId.toString('hex'),
        sizeClass: proven!.leanVmProof!.sizeClass,
        statementBytes: proven!.leanVmProof!.statement.length,
        proofBytes: proven!.leanVmProof!.proof.length,
        hostCalls: handler?.calls.reduce((n, [, k]) => n + k, 0),
        compiledTx: COMPILED ? diag.compiledTx : undefined,
      };

      // The same tx proved in another size class: the node (classes [1]) must refuse it.
      const wrongClass = Number(process.env.ZKVM_E2E_WRONG_CLASS ?? 0);
      if (wrongClass > 0 && !COMPILED) {
        const readProgram = (path: string) => Promise.resolve(readFileSync(path, 'utf8'));
        const wrongConfig = { ...config, zkvmSizeClass: wrongClass, zkvmVerifyAfterProve: false };
        const wrong = await createZkVmBackend(wrongConfig, { module: zkvm, hostFactory }, undefined, log, readProgram);
        const w = await proveTxWithZkVm(wrong!, {
          txRequest: opened!.txRequest,
          privateExecutionResult: per,
          anchorBlockHeader: opened!.anchorBlockHeader,
        });
        const wtx = await new TxProvingResult(per, w.publicInputs, ChonkProof.empty(), undefined, w.proof).toTx();
        expect(w.proof.programId.equals(proven!.leanVmProof!.programId)).toBe(true);
        writeFileSync(join(out, 'tx_wrongclass.bin'), wtx.toBuffer());
        Object.assign(prove, { wrongClass: { sizeClass: wrongClass, proofBytes: w.proof.proof.length } });
      }
      writeFileSync(join(out, 'prove.json'), JSON.stringify(prove, null, 1));
      diag.passed = true;
      writeDiag();
      log.info(`pq1fr-real tx sent`, { prove, effects: sim.effects, calls: simCalls.map(c => c.fn) });
    });
  },
);
