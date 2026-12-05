// Node side of the zkVM end to end (PXE-bridge P3): the Tx the PXE's zkVM backend wrote (pxe zkvm_e2e.test.ts) through
// the gossip proof validator with the real LeanVmVerifier, configured from the environment as the node factory does.
// Skipped unless ZKVM_E2E_TX_BIN is set. Env: LEANVM_VERIFIER_ADDON, LEANVM_PROGRAMS_FILE, LEANVM_STATEMENT_BINDING
// (digest-only also needs LEANVM_ALLOW_DIGEST_ONLY=1, or the node config refuses it), LEANVM_KEYS, LEANVM_ALLOW_ANY_PROOF=1 only for a programs file with an empty class list (unclassed proofs),
// ZKVM_E2E_EXPECT=accept|refuse (the untampered Tx), ZKVM_E2E_TX_BIN_WRONG_CLASS=<the same tx proved in a size class
// the programs file does not list> (refused).
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { LeanVmTxProof, parseLeanVmStatementV1a, statementMatchesKernel } from '@aztec-labs/stdlib/proofs';
import { TX_ERROR_INVALID_PROOF, Tx } from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';
import { readFileSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath, pathToFileURL } from 'url';

import { TxProofValidator } from './tx_proof_validator.js';

const TX_BIN = process.env.ZKVM_E2E_TX_BIN;

/**
 * bb-prover's leanVM verifier module itself: `@aztec-labs/bb-prover/verifier` also exports the Chonk verifiers, which
 * load the protocol circuits' noir artifacts.
 */
async function loadLeanVmVerifierModule() {
  const here = dirname(fileURLToPath(import.meta.url));
  const file = join(here, '../../../../bb-prover/dest/verifier/leanvm_verifier.js');
  return (await import(pathToFileURL(file).href)) as Pick<
    typeof import('@aztec-labs/bb-prover/verifier'),
    'LeanVmVerifier' | 'leanVmVerifierConfigFromEnv'
  >;
}

/** Field-level comparison of a v1a statement with the tx's kernel public inputs, for the log. */
function fieldDiff(tx: Tx): { field: string; statement: string; kernel: string; outOfRange: boolean }[] {
  const s = parseLeanVmStatementV1a(tx.leanVmProof.statement);
  const d = tx.data;
  const pairs: [string, bigint, bigint][] = [
    ['chainId', s.chainId, d.constants.txContext.chainId.toBigInt()],
    ['version', s.version, d.constants.txContext.version.toBigInt()],
    ['protocolContractsHash', s.protocolContractsHash, d.constants.protocolContractsHash.toBigInt()],
    ['feePayer', s.feePayer, d.feePayer.toBigInt()],
    ['gasUsed.l2', s.gasUsed.l2, BigInt(d.gasUsed.l2Gas)],
    ['gasLimits.l2', s.gasLimits.l2, BigInt(d.constants.txContext.gasSettings.gasLimits.l2Gas)],
    ['maxFeesPerGas.l2', s.maxFeesPerGas.l2, d.constants.txContext.gasSettings.maxFeesPerGas.feePerL2Gas],
    ['expirationTimestamp', s.expirationTimestamp, d.expirationTimestamp],
  ];
  const nh = d.getNonEmptyNoteHashes().map(x => x.toBigInt());
  s.noteHashes.forEach((v, i) => pairs.push([`noteHashes[${i}]`, v, nh[i] ?? -1n]));
  const nu = d.getNonEmptyNullifiers().map(x => x.toBigInt());
  s.nullifiers.forEach((v, i) => pairs.push([`nullifiers[${i}]`, v, nu[i] ?? -1n]));
  const logs = d.getNonEmptyPrivateLogs();
  s.privateLogs.forEach((fields, i) =>
    fields.forEach((v, j) => pairs.push([`privateLogs[${i}].fields[${j}]`, v, logs[i]?.fields[j]?.toBigInt() ?? -1n])),
  );
  return pairs
    .filter(([, a, b]) => a !== b)
    .map(([field, a, b]) => ({
      field,
      statement: `0x${a.toString(16)}`,
      kernel: b < 0n ? 'absent' : `0x${b.toString(16)}`,
      outOfRange: a >= Fr.MODULUS && b === a % Fr.MODULUS,
    }));
}

(TX_BIN ? describe : describe.skip)('leanVM end to end: PXE zkVM Tx through the node proof validator', () => {
  jest.setTimeout(300_000);
  const log = createLogger('p2p:leanvm:e2e');
  const results: Record<string, unknown> = {};

  async function validate(name: string, tx: Tx) {
    const { LeanVmVerifier, leanVmVerifierConfigFromEnv } = await loadLeanVmVerifierModule();
    const config = leanVmVerifierConfigFromEnv();
    expect(config).toBeDefined();
    const verifier = LeanVmVerifier.new(config!);
    // The gossip second stage's proofValidator (factory.ts), built directly: factory.ts also pulls in the protocol
    // circuits' vk tree, which needs noir artifacts.
    const validator = new TxProofValidator(verifier);
    // Through the wire encoding, as a gossiped tx arrives.
    const received = Tx.fromBuffer(tx.toBuffer());
    const result = await validator.validateTx(received);
    results[name] = { binding: config!.leanVmStatementBinding, result };
    log.info(`leanVM e2e ${name}: ${result.result}`, { binding: config!.leanVmStatementBinding, result });
    return result;
  }

  function withProof(tx: Tx, edit: (p: LeanVmTxProof) => LeanVmTxProof): Tx {
    return new Tx(
      tx.txHash,
      tx.data,
      tx.chonkProof,
      tx.contractClassLogFields,
      tx.publicFunctionCalldata,
      edit(tx.leanVmProof),
    );
  }

  const load = () => Tx.fromBuffer(readFileSync(TX_BIN!));

  afterAll(() => {
    if (process.env.ZKVM_E2E_RESULT) {
      writeFileSync(process.env.ZKVM_E2E_RESULT, JSON.stringify(results, null, 1));
    }
  });

  it('logs how the statement and the kernel public inputs compare', () => {
    const tx = load();
    const mismatches = statementMatchesKernel(parseLeanVmStatementV1a(tx.leanVmProof.statement), tx.data);
    const diff = fieldDiff(tx);
    results.statementMatchesKernel = mismatches;
    results.fieldDiff = diff;
    log.info(`statementMatchesKernel: [${mismatches.join(', ')}]`, { diff });
  });

  it('the untampered Tx', async () => {
    const result = await validate('untampered', load());
    expect(result.result).toBe(process.env.ZKVM_E2E_EXPECT === 'refuse' ? 'invalid' : 'valid');
  });

  it('refuses one tampered proof byte', async () => {
    const tx = withProof(load(), p => {
      const proof = Buffer.from(p.proof);
      proof[proof.length >> 1] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, p.statement, proof);
    });
    expect(await validate('tamperedProofByte', tx)).toEqual({ result: 'invalid', reason: [TX_ERROR_INVALID_PROOF] });
  });

  (process.env.ZKVM_E2E_TX_BIN_WRONG_CLASS ? it : it.skip)('refuses a proof in another size class', async () => {
    const tx = Tx.fromBuffer(readFileSync(process.env.ZKVM_E2E_TX_BIN_WRONG_CLASS!));
    expect(await validate('wrongSizeClass', tx)).toEqual({ result: 'invalid', reason: [TX_ERROR_INVALID_PROOF] });
  });

  it('refuses one tampered statement byte', async () => {
    // Byte 0 of the gas-used l2 cell (head cell 20): a value both bindings read, so strict binding would refuse it on
    // the kernel comparison and digest-only binding on the proof.
    const tx = withProof(load(), p => {
      const statement = Buffer.from(p.statement);
      statement[20 * 16] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, statement, p.proof);
    });
    expect(await validate('tamperedStatementByte', tx)).toEqual({
      result: 'invalid',
      reason: [TX_ERROR_INVALID_PROOF],
    });
  });
});
