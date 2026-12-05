// End to end of the zkVM proving backend on a real proof (PXE-bridge P3, harness). Skipped unless ZKVM_E2E_TX is set.
//
// PXE.proveTx itself cannot run here: it simulates the tx through the ACVM with contract and protocol circuit
// artifacts this checkout does not build. This harness runs the part of proveTx that the zkVM backend swaps in:
// createZkVmBackend (PXE_PROVER_BACKEND=zkvm config) -> proveTxWithZkVm (host session, one execute+prove through the
// @aztec/zkvm native build, S1 map to kernel tail public inputs) -> TxProvingResult -> Tx, and writes the Tx bytes for
// the node-side check (p2p leanvm_e2e.test.ts). The host session is P2's PxeHostHandler over gen.py's fixture, and its
// statement is gen.py's v1a statement (GEN_STMT=1), so the program's public input is D of that statement.
//
// Env: ZKVM_E2E_TX=<gen.py output base> (.py, .stmt, .host.json), ZKVM_E2E_PKG=<@aztec/zkvm dist/native.js>,
// ZKVM_E2E_HOST=<@aztec/zkvm-pxe-host dist/index.js>, ZKVM_E2E_OUT=<dir for tx.bin and prove.json>, plus the PXE's
// PXE_PROVER_BACKEND / PXE_ZKVM_* variables. With PXE_ZKVM_SIZE_CLASS > 0 (P3-fr) the proof is a ZK proof in that
// size class and the package's local verify admits that class only; PXE_ZKVM_SIZE_CLASS=0 (an unclassed plain proof)
// needs LEANVM_ALLOW_ANY_PROOF=1 for it. ZKVM_E2E_WRONG_CLASS=<id>: also prove the same tx in that class (no local
// verify) and write tx_wrongclass.bin, for the node's wrong-class refusal.
import { getConfigFromMappings } from '@aztec-labs/foundation/config';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { PrivateCircuitPublicInputs } from '@aztec-labs/stdlib/kernel';
import { ChonkProof, parseLeanVmStatementV1a } from '@aztec-labs/stdlib/proofs';
import {
  BlockHeader,
  PrivateCallExecutionResult,
  PrivateExecutionResult,
  TxExecutionRequest,
  TxProvingResult,
} from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { type PXEConfig, pxeConfigMappings } from '../config/index.js';
import type { ZkVmHostCallbacks, ZkVmModule, ZkVmTxHostFactory } from './zkvm_tx_prover.js';

const TX = process.env.ZKVM_E2E_TX;
const STAND_IN_VK_TREE_ROOT = new Fr(0x7e57n);

(TX ? describe : describe.skip)('zkVM backend end to end (real proof)', () => {
  jest.setTimeout(600_000);
  const log = createLogger('pxe:zkvm:e2e');

  it('proves the transfer and writes the Tx', async () => {
    // The protocol circuits' vk tree is generated with the noir artifacts this checkout lacks. The v1a statement
    // carries no vk tree root (S1 stubs it), so a stand-in root changes nothing the node checks.
    jest.unstable_mockModule('@aztec-labs/noir-protocol-circuits-types/vk-tree', () => ({
      getVKTreeRoot: () => STAND_IN_VK_TREE_ROOT,
    }));
    const { proveTxWithZkVm } = await import('./prove_tx_zkvm.js');
    const { createZkVmBackend } = await import('./create_zkvm_backend.js');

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
    const hostFactory: ZkVmTxHostFactory = {
      open: () => {
        handler = new p2.PxeHostHandler(p2.fixtureServices(p2.loadFixture(fixture)));
        const h = handler;
        return Promise.resolve({ call: (o, a, n) => h.call(o, a, n), statement: () => statement });
      },
    };

    const config = getConfigFromMappings<PXEConfig>(pxeConfigMappings);
    expect(config.proverBackend).toBe('zkvm');
    // gen.py's programs commit to a v1a statement, which is what this host session gives.
    expect(config.zkvmStatementVersion).toBe('v1a');
    log.info(`PXE config`, {
      proverBackend: config.proverBackend,
      zkvmTxProgram: config.zkvmTxProgram,
      zkvmSizeClass: config.zkvmSizeClass,
      zkvmLogInvRate: config.zkvmLogInvRate,
      zkvmVerifyAfterProve: config.zkvmVerifyAfterProve,
      zkvmStatementBinding: config.zkvmStatementBinding,
    });
    if ((config.zkvmSizeClass ?? 1) > 0) {
      (zkvm as { configureVerifier?: (c: { classes: number[] }) => void }).configureVerifier?.({
        classes: [config.zkvmSizeClass ?? 1],
      });
    }
    const readProgram = (path: string) => Promise.resolve(readFileSync(path, 'utf8'));
    const backend = await createZkVmBackend(config, { module: zkvm, hostFactory }, undefined, log, readProgram);

    // Inputs the fixture-backed host does not read; the kernel-path simulation that would produce them needs artifacts.
    const txRequest = await TxExecutionRequest.random();
    const entrypoint = new PrivateCallExecutionResult(
      Buffer.alloc(0),
      Buffer.alloc(0),
      new Map(),
      PrivateCircuitPublicInputs.empty(),
      [],
      new Map(),
      [],
      [],
      [],
      [],
      [],
    );
    const privateExecutionResult = new PrivateExecutionResult(entrypoint, Fr.ZERO, []);
    const anchorBlockHeader = BlockHeader.empty();

    const out = await proveTxWithZkVm(backend!, { txRequest, privateExecutionResult, anchorBlockHeader });
    const tx = await new TxProvingResult(
      privateExecutionResult,
      out.publicInputs,
      ChonkProof.empty(),
      undefined,
      out.proof,
    ).toTx();

    expect(out.proof.statement.equals(statementBytes)).toBe(true);
    const dir = process.env.ZKVM_E2E_OUT!;
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'tx.bin'), tx.toBuffer());
    const summary = {
      txHash: tx.getTxHash().toString(),
      txBytes: tx.toBuffer().length,
      programId: out.proof.programId.toString('hex'),
      sizeClass: out.proof.sizeClass,
      statementBytes: out.proof.statement.length,
      proofBytes: out.proof.proof.length,
      cycles: out.cycles,
      timingsMs: out.timings,
      hostCalls: handler!.calls.reduce((n, [, k]) => n + k, 0),
      stubbed: out.stubbed,
      reduced: out.reduced.map(r => ({ field: r.field, statement: `0x${r.statement.toString(16)}` })),
    };
    const wrongClass = Number(process.env.ZKVM_E2E_WRONG_CLASS ?? 0);
    if (wrongClass > 0) {
      const wrongConfig = { ...config, zkvmSizeClass: wrongClass, zkvmVerifyAfterProve: false };
      const wrong = await createZkVmBackend(wrongConfig, { module: zkvm, hostFactory }, undefined, log, readProgram);
      const w = await proveTxWithZkVm(wrong!, { txRequest, privateExecutionResult, anchorBlockHeader });
      const wtx = await new TxProvingResult(
        privateExecutionResult,
        w.publicInputs,
        ChonkProof.empty(),
        undefined,
        w.proof,
      ).toTx();
      expect(w.proof.programId.equals(out.proof.programId)).toBe(true);
      writeFileSync(join(dir, 'tx_wrongclass.bin'), wtx.toBuffer());
      Object.assign(summary, { wrongClass: { sizeClass: wrongClass, proofBytes: w.proof.proof.length } });
    }
    writeFileSync(join(dir, 'prove.json'), JSON.stringify(summary, null, 1));
    log.info(`zkVM e2e tx written`, summary);
  });
});
