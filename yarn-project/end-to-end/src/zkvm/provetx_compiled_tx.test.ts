// PXE-bridge W3d: `PXE_ZKVM_MODE=compiled-tx`. The real `PXE.proveTx` simulates EcdsaR entrypoint -> Token.transfer
// (-> HandshakeRegistry.non_interactive_handshake) under `AZTEC_PROTOCOL_HASH=pq1fr` on the canonical pq1-fr rev 5
// artifacts, builds the Noir->leanVM compiler's interchange from its own PrivateExecutionResult, runs `noir2lean
// compose` (handshake stubbed until P4), checks that the composed program's v1a statement is byte-identical to the one
// the PXE builds from the same simulation (S1 map), and proves the composed program (ZK, unclassed). Skipped unless
// ZKVM_CTX_N2L is set.
//
// Stand-ins as in provetx_pq1fr.test.ts: in-process stub node at block 1, the sender's balance notes and the EcdsaR
// signing-key note written into the note store, ZKVM_PQ1_STANDIN_IVSK / ZKVM_PQ1_STANDIN_ONCURVE for the P4 key paths.
//
// Env: AZTEC_PROTOCOL_HASH=pq1fr, PXE_PROVER_BACKEND=zkvm, PXE_ZKVM_MODE=compiled-tx, PXE_ZKVM_COMPILED_TX_STUB,
// PXE_ZKVM_SIZE_CLASS=0, PXE_ZKVM_STATEMENT_BINDING=strict, ZKVM_CTX_N2L=<noir2lean>, ZKVM_CTX_GENPY=<aztec_tx dir>,
// ZKVM_CTX_ARTIFACTS=<compiler artifact dir>, ZKVM_PQ1_TOKEN / ZKVM_PQ1_ACCOUNT=<pq1 artifacts>, ZKVM_E2E_PKG,
// ZKVM_E2E_OUT.
import { EcdsaRAccountContract } from '@aztec-labs/accounts/ecdsa';
import { getAccountContractAddress } from '@aztec-labs/aztec.js/account';
import { Contract, NO_WAIT } from '@aztec-labs/aztec.js/contracts';
import { BlockNumber, CheckpointNumber, IndexWithinCheckpoint } from '@aztec-labs/foundation/branded-types';
import { Ecdsa } from '@aztec-labs/foundation/crypto/ecdsa';
import { getProtocolHashScheme, pq1frHash } from '@aztec-labs/foundation/crypto/pq1fr';
import { randomBytes } from '@aztec-labs/foundation/crypto/random';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar, Point } from '@aztec-labs/foundation/curves/grumpkin';
import { EthAddress } from '@aztec-labs/foundation/eth-address';
import { createLogger } from '@aztec-labs/foundation/log';
import { getVKTreeRoot } from '@aztec-labs/noir-protocol-circuits-types/vk-tree';
import { ProtocolContractAddress, protocolContractsHash } from '@aztec-labs/protocol-contracts';
import {
  type ComposedTx,
  Noir2LeanComposeCli,
  type PXEConfig,
  type ZkVmModule,
  type ZkVmTxHostFactory,
  getPXEConfig,
  leanVmStatementOfCompiledTx,
  planCompiledTx,
} from '@aztec-labs/pxe/server';
import { STANDARD_HANDSHAKE_REGISTRY_ADDRESS } from '@aztec-labs/standard-contracts/handshake-registry/constants';
import { STANDARD_MULTI_CALL_ENTRYPOINT_ADDRESS } from '@aztec-labs/standard-contracts/multi-call-entrypoint';
import {
  type ContractArtifact,
  FunctionSelector,
  decodeFunctionSignature,
  loadContractArtifact,
} from '@aztec-labs/stdlib/abi';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { BlockHash, GENESIS_CHECKPOINT_HEADER_HASH } from '@aztec-labs/stdlib/block';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/stdlib/contract';
import { GasFees } from '@aztec-labs/stdlib/gas';
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client';
import type { NoirCompiledContract } from '@aztec-labs/stdlib/noir';
import { Note, NoteDao } from '@aztec-labs/stdlib/note';
import {
  encodeLeanVmStatementV1a,
  leanVmPublicInput,
  leanVmStatementDigest,
  parseLeanVmStatementV1a,
  statementMatchesKernel,
} from '@aztec-labs/stdlib/proofs';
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
import { Buffer } from 'buffer';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { TestWallet } from '../test-wallet/test_wallet.js';

const N2L = process.env.ZKVM_CTX_N2L;
const CHAIN_ID = 31337;
const ROLLUP_VERSION = 1;
const ANCHOR = BlockNumber(1);

const loadArtifact = (path: string) =>
  loadContractArtifact(JSON.parse(readFileSync(path, 'utf8')) as NoirCompiledContract);

/** In-process node stub (as in provetx_real.test.ts): an empty block 1, records every call, throws on the rest. */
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
      nodeVersion: 'p3fr-real-stub',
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
          throw new Error(`stub node: ${prop} not implemented (p3fr-real)`);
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

/** The low 32 bits of a selector hash, as Noir's `FunctionSelector::from_field` truncates. */
const low32 = (f: Fr) => FunctionSelector.fromField(new Fr(f.toBigInt() & 0xffffffffn));

/**
 * Both selectors of every function of `artifact`: the TS one (Poseidon2 of the signature bytes, what the PXE looks up)
 * and the one aztec-nr pq1-fr rev 4 compiles (`poseidon2_hash_bytes` -> APP_HASH, SPEC rev 4 §9.1).
 */
async function selectorTable(artifact: ContractArtifact) {
  return await Promise.all(
    artifact.functions.map(async f => {
      const signature = decodeFunctionSignature(f.name, f.parameters);
      const bytes = Buffer.from(signature);
      const fields: Fr[] = [];
      for (let i = 0; i < bytes.length; i += 31) {
        const b = Buffer.alloc(32, 0);
        bytes.subarray(i, i + 31).copy(b);
        fields.push(Fr.fromBuffer(b.reverse()));
      }
      return {
        fn: `${artifact.name}.${f.name}`,
        signature,
        poseidon2: (await FunctionSelector.fromSignature(signature)).toString(),
        pq1AppHash: low32(pq1frHash('APP_HASH', fields)).toString(),
      };
    }),
  );
}

(N2L ? describe : describe.skip)('PXE.proveTx in compiled-tx mode (composed program of the simulated calls)', () => {
  jest.setTimeout(1_800_000);
  const log = createLogger('e2e:zkvm:provetx-compiled-tx');

  it('simulates Token.transfer, composes the calls and proves the composed program', async () => {
    expect(getProtocolHashScheme()).toBe('pq1fr');
    const out = process.env.ZKVM_E2E_OUT!;
    mkdirSync(out, { recursive: true });
    const calls: Record<string, number> = {};
    const sent: Tx[] = [];
    const node = makeStubNode(calls, sent);
    const tokenArtifact = loadArtifact(process.env.ZKVM_PQ1_TOKEN!);
    const accountArtifact = loadArtifact(process.env.ZKVM_PQ1_ACCOUNT!);

    const zkvm = (await import(pathToFileURL(process.env.ZKVM_E2E_PKG!).href)) as ZkVmModule & {
      initThreads?: (n: number) => number;
      configureVerifier?: (c: { classes: number[] }) => void;
    };
    zkvm.initThreads?.(Number(process.env.ZKVM_E2E_THREADS ?? 8));
    const config: PXEConfig = getPXEConfig();
    expect(config.proverBackend).toBe('zkvm');
    expect(config.zkvmMode).toBe('compiled-tx');
    expect(config.zkvmStatementBinding).toBe('strict');
    const sizeClass = config.zkvmSizeClass ?? 0;
    // The local verify-after-prove checks a classed proof under the class policy the node uses.
    if (sizeClass > 0) {
      zkvm.configureVerifier?.({ classes: [sizeClass] });
    }
    // compiled-tx mode never opens a tx host session: the composed program carries its hints in its witness.
    const hostFactory: ZkVmTxHostFactory = {
      open: () => Promise.reject(new Error('compiled-tx mode opened a tx host session')),
    };
    const composer = new Noir2LeanComposeCli({
      noir2lean: N2L!,
      genpy: process.env.ZKVM_CTX_GENPY!,
      artifacts: [process.env.ZKVM_CTX_ARTIFACTS!],
      workDir: join(out, 'compose'),
    });
    const composed: ComposedTx[] = [];
    const compose = composer.compose.bind(composer);
    composer.compose = async (...args: Parameters<typeof compose>) => {
      const c = await compose(...args);
      composed.push(c);
      return c;
    };

    const wallet = await TestWallet.create(
      node,
      { proverEnabled: true },
      { loggers: {}, zkvm: { module: zkvm, hostFactory, compiledTx: composer } },
    );
    const pxe = wallet['pxe'];
    expect(pxe['zkvm']).toBeDefined();

    const diag: Record<string, unknown> = {
      scheme: getProtocolHashScheme(),
      protocolContractsHash: protocolContractsHash.toString(),
      handshakeRegistry: STANDARD_HANDSHAKE_REGISTRY_ADDRESS.toString(),
    };
    const writeDiag = () => writeFileSync(join(out, 'diag.json'), JSON.stringify(diag, null, 1));

    // Accounts: EcdsaR (secp256r1), the compiled multi-call test account, through the REAL wallet path:
    // TestWallet.createAccount -> AccountManager.create (deriveAccountPublicKeys) -> BaseWallet.registerContract, which
    // under pq1fr registers the account with PXE.registerPq1frAccount(pq1frAccountKeysFromSecret(sk), partialAddress).
    // The account contract class only swaps in the pq1 artifact (ZKVM_PQ1_ACCOUNT) for the stock one.
    // TEST-LOCAL STAND-IN for the constructor tx: EcdsaR keeps its signing key in a SinglePrivateImmutable note that
    // its private initializer creates; with the stub node there is no deployment, so the note is written into the
    // note store (as the balance notes are below). The entrypoint is #[noinitcheck].
    // `onCurve`: TEST-LOCAL STAND-IN for the S4/P4 handshake. HandshakeRegistry (aztec-nr pq1 rev 4) still does ECDH
    // to `recipient.to_address_point()` (the transfer's recipient and the sender's own change note), which fails for
    // the ~half of pq1-fr addresses that are not a Grumpkin x; the salt is re-rolled until the address is one. Nobody
    // holds a scalar for that point (the address is a hash), so the recipient could not decrypt what is sent to it;
    // the simulation only needs the point to exist.
    class Pq1EcdsaRAccountContract extends EcdsaRAccountContract {
      override getContractArtifact() {
        return Promise.resolve(accountArtifact);
      }
    }
    const signingKeySlot = accountArtifact.storageLayout['signing_public_key'].slot;
    const createAccount = async (label: string, onCurve = false) => {
      const secret = Fr.random();
      const signingKey = randomBytes(32);
      const contract = new Pq1EcdsaRAccountContract(signingKey);
      let rolls = 0;
      let salt;
      let predicted;
      do {
        rolls++;
        salt = Fr.random();
        predicted = await getAccountContractAddress(contract, secret, salt);
      } while (onCurve && !(await predicted.isValid()));
      const manager = await wallet.createAccount({ secret, salt, type: 'ecdsasecp256r1', contract });
      const instance = manager.getInstance();
      expect(instance.address.equals(predicted)).toBe(true);
      expect(await pxe['keyStore'].isPq1frAccount(instance.address)).toBe(true);

      const pub = await new Ecdsa('secp256r1').computePublicKey(signingKey);
      const be = (b: Buffer) => new Fr(BigInt('0x' + b.toString('hex')));
      // EcdsaPublicKeyNote packing: [x[0..31] (BE), x[31], y[0..31] (BE), y[31]].
      const keyNote = new NoteDao(
        new Note([be(pub.subarray(0, 31)), new Fr(pub[31]), be(pub.subarray(32, 63)), new Fr(pub[63])]),
        instance.address,
        instance.address,
        signingKeySlot,
        Fr.random(),
        Fr.random(),
        Fr.random(),
        Fr.random(),
        TxHash.random(),
        ANCHOR,
        (await node.getBlockData(ANCHOR))!.blockHash.toString(),
        0,
        0,
      );
      await pxe['operationQueue'].runSynced((ctx: { changeSetId: string }) =>
        pxe['noteStore'].addNotes([keyNote], instance.address, ctx.changeSetId),
      );
      diag[`${label}Account`] = {
        kind: 'EcdsaRAccount',
        address: instance.address.toString(),
        classId: instance.currentContractClassId.toString(),
        saltRolls: rolls,
        isGrumpkinX: await instance.address.isValid(),
        toAddressPoint: (await instance.address.toAddressPoint().then(
          () => true,
          (e: Error) => e.message,
        )) as unknown,
      };
      return instance.address;
    };

    // TEST-LOCAL STAND-IN for the ML-KEM note scheme and pq1-fr tagging (node P4, not done): the PXE's messaging-secret
    // paths still read Grumpkin master secret keys (ivsk_m and tsk_m: LogService recipient keys for tagged-log sync, the
    // private execution oracle's address-derived secret, the handshake shared secret), and the pq1-fr key store
    // refuses both (its tsk_m is a Field). With ZKVM_PQ1_STANDIN_IVSK=1 the test answers those two calls for its own
    // pq1-fr accounts with a fixed random scalar per account and key. No protocol value depends on them: they only
    // feed tag/secret derivations that nothing on the stub node matches. Every call is counted in diag.standInKeyCalls.
    const standInKeys = new Map<string, GrumpkinScalar>();
    const standInKeyCalls: Record<string, number> = {};
    let restoreStandIns = () => {};
    if (process.env.ZKVM_PQ1_STANDIN_IVSK === '1') {
      const keyStore = pxe['keyStore'];
      for (const method of ['getMasterIncomingViewingSecretKey', 'getMasterTaggingSecretKey'] as const) {
        const real = keyStore[method].bind(keyStore);
        keyStore[method] = async (account: AztecAddress) => {
          if (!(await keyStore.isPq1frAccount(account))) {
            return real(account);
          }
          const key = `${method}:${account.toString()}`;
          standInKeyCalls[key] = (standInKeyCalls[key] ?? 0) + 1;
          diag.standInKeyCalls = standInKeyCalls;
          return standInKeys.get(key) ?? standInKeys.set(key, GrumpkinScalar.random()).get(key)!;
        };
      }
      // The address-derived messaging secret (stdlib MessagingSecret.computeAddressDerived) and the PXE's ECDH paths
      // take `address.toAddressPoint()`, which the pq1-fr series refuses (a pq1-fr address is a hash). In this test
      // only, a pq1-fr address that is a Grumpkin x is read as that point again, as before the series.
      const realToAddressPoint = AztecAddress.prototype.toAddressPoint;
      AztecAddress.prototype.toAddressPoint = function (this: AztecAddress) {
        standInKeyCalls['toAddressPoint'] = (standInKeyCalls['toAddressPoint'] ?? 0) + 1;
        diag.standInKeyCalls = standInKeyCalls;
        return Point.fromXAndSign(this.toField(), true);
      };
      restoreStandIns = () => {
        AztecAddress.prototype.toAddressPoint = realToAddressPoint;
      };
    }

    let from, to;
    try {
      const onCurve = process.env.ZKVM_PQ1_STANDIN_ONCURVE === '1';
      from = await createAccount('sender', onCurve);
      to = await createAccount('recipient', onCurve);
    } catch (err) {
      diag.failedAt = 'account setup';
      diag.error = (err as Error).stack ?? String(err);
      writeDiag();
      throw err;
    }

    const tokenInstance = await getContractInstanceFromInstantiationParams(tokenArtifact, {
      constructorArtifact: 'constructor',
      constructorArgs: [from, 'TestToken', 'TT', 18],
      salt: Fr.random(),
      deployer: from,
    });
    await wallet.registerContract(tokenInstance, tokenArtifact);
    const token = Contract.at(tokenInstance.address, tokenArtifact, wallet);
    diag.token = {
      address: tokenInstance.address.toString(),
      classId: tokenInstance.currentContractClassId.toString(),
    };

    // Balance notes for `from` (60 + 70) written into the note store: a stand-in for a mint and note discovery.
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
    await pxe['operationQueue'].runSynced((ctx: { changeSetId: string }) =>
      pxe['noteStore'].addNotes(notes, from, ctx.changeSetId),
    );

    let proven: TxProvingResult | undefined;
    const proveTx = pxe.proveTx.bind(pxe);
    pxe.proveTx = async (...args: Parameters<typeof proveTx>) => {
      proven = await proveTx(...args);
      return proven;
    };

    log.info(`sending Token.transfer(${to}, 100) from ${from}`);
    let txHash;
    try {
      ({ txHash } = await token.methods.transfer(to, 100n).send({ from, wait: NO_WAIT }));
    } catch (err) {
      const msg = (err as Error).stack ?? String(err);
      diag.failedAt = 'transfer send';
      diag.error = msg;
      diag.nodeCalls = calls;
      const m = /selector (0x[0-9a-f]+) not found/.exec(msg);
      if (m) {
        // Which function the missing selector is, under each selector rule.
        const handshake = await pxe.getContractArtifact(
          (await pxe.getContractInstance(STANDARD_HANDSHAKE_REGISTRY_ADDRESS))!.originalContractClassId,
        );
        const table = [...(await selectorTable(tokenArtifact)), ...(handshake ? await selectorTable(handshake) : [])];
        diag.missingSelector = m[1];
        diag.missingSelectorMatches = table.filter(r => r.pq1AppHash === m[1] || r.poseidon2 === m[1]);
        diag.handshakeSelectors = table.filter(r => r.fn.startsWith('HandshakeRegistry'));
      }
      writeDiag();
      throw err;
    }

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
    writeFileSync(join(out, 'tx.bin'), tx.toBuffer());

    const per = proven!.privateExecutionResult;
    const statementBytes = proven!.leanVmProof!.statement;
    const statement = parseLeanVmStatementV1a(statementBytes);

    // Digest equality, recomputed here from the simulation (independently of the prover's own check): the PXE's S1
    // statement of the simulated calls == the composed program's statement == the proof's statement, and the composed
    // witness's public input is D.
    expect(composed.length).toBe(1);
    const c = composed[0];
    const plan = planCompiledTx(per, await composer.artifacts(), config.zkvmCompiledTxStub ?? []);
    const pxeStatement = await leanVmStatementOfCompiledTx(plan, {
      protocolContractsHash,
      vkTreeRoot: getVKTreeRoot(),
    });
    const pxeBytes = encodeLeanVmStatementV1a(pxeStatement.statement);
    const dOf = (b: Buffer) => '0x' + leanVmStatementDigest(b).D.toString(16).padStart(64, '0');
    const witPub = /^pub (\d+) (\d+)$/m.exec(c.wit);
    const digests = {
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
    };
    writeFileSync(join(out, 'digests.json'), JSON.stringify(digests, null, 1));
    writeFileSync(join(out, 'pxe_statement.bin'), pxeBytes);
    expect(digests.bytesEqual).toEqual({ pxeVsComposed: true, pxeVsProof: true });
    expect(digests.composedWitnessPublicInput).toEqual(digests.publicInputOfD);
    expect(digests.statementMatchesKernelOfTx).toEqual([]);
    expect(digests.firstNullifierIsProtocolNullifier).toBe(true);
    expect(composed[0].dir).toBeDefined();
    // The node's programs file: the composed program in its size class (unclassed: AnyProof), pinned to its id.
    const programId = proven!.leanVmProof!.programId.toString('hex');
    copyFileSync(join(c.dir!, 'out', 'tx.py'), join(out, 'tx.py'));
    writeFileSync(
      join(out, 'programs.json'),
      JSON.stringify(
        [{ source: 'tx.py', minLog: config.zkvmMinLog ?? 0, classes: [], expectedId: programId }],
        null,
        1,
      ),
    );
    writeFileSync(
      join(out, 'calls.json'),
      JSON.stringify(
        plan.map(p => ({
          idx: p.idx,
          label: p.label,
          parent: p.parent,
          stubbed: p.stubbed,
          artifact: p.artifact.path,
        })),
        null,
        1,
      ),
    );
    await nameCalls(per.entrypoint);
    const simCalls = summarizeCalls(per.entrypoint, names);
    const total = (k: string) => simCalls.reduce((n, c) => n + Number(c[k] ?? 0), 0);
    const sim = {
      from: from.toString(),
      to: to.toString(),
      token: tokenInstance.address.toString(),
      calls: simCalls,
      firstNullifier: per.firstNullifier.toString(),
      vkTreeRoot: getVKTreeRoot().toString(),
      effects: {
        simulation: {
          noteHashes: total('noteHashes'),
          nullifiers: total('nullifiers'),
          privateLogs: total('privateLogs'),
          protocolNullifier: 1,
        },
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
    writeFileSync(join(out, 'sim.json'), JSON.stringify(sim, null, 1));
    const prove = {
      txHash: tx.getTxHash().toString(),
      txBytes: tx.toBuffer().length,
      programId: proven!.leanVmProof!.programId.toString('hex'),
      sizeClass: proven!.leanVmProof!.sizeClass,
      statementBytes: proven!.leanVmProof!.statement.length,
      proofBytes: proven!.leanVmProof!.proof.length,
      composeDir: c.dir,
      composeSummary: c.summary,
    };

    writeFileSync(join(out, 'prove.json'), JSON.stringify(prove, null, 1));
    writeFileSync(join(out, 'node_calls.json'), JSON.stringify(calls, null, 1));
    diag.passed = true;
    restoreStandIns();
    writeDiag();
    log.info(`compiled-tx tx sent`, { prove, effects: sim.effects, calls: simCalls.map(c => c.fn) });
  });
});
