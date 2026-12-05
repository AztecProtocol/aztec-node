// Node side of the zkVM end to end (PXE-bridge P3): the Tx the PXE's zkVM backend wrote (pxe zkvm_e2e.test.ts) through
// the gossip proof validator with the real LeanVmVerifier, configured from the environment as the node factory does.
// Skipped unless ZKVM_E2E_TX_BIN is set. Env: LEANVM_VERIFIER_ADDON, LEANVM_PROGRAMS_FILE, LEANVM_STATEMENT_BINDING
// (digest-only also needs LEANVM_ALLOW_DIGEST_ONLY=1, or the node config refuses it), LEANVM_KEYS, LEANVM_ALLOW_ANY_PROOF=1 only for a programs file with an empty class list (unclassed proofs),
// ZKVM_E2E_EXPECT=accept|refuse (the untampered Tx), ZKVM_E2E_TX_BIN_WRONG_CLASS=<the same tx proved in a size class
// the programs file does not list> (refused). Every refusal is checked for its specific reason: the p2p validator maps
// all of them to TX_ERROR_INVALID_PROOF on purpose, so the reason is read from the verifier's warn log
// (bb-prover:leanvm_verifier "Refusing leanVM proof of tx ...: <reason>", which carries native.verify's result.error).
// ZKVM_E2E_TX_BIN_OTHER_PROGRAM=<a Tx with a valid proof of a program the programs file does not list> (refused).
// The tx's LeanVmTxProof.sizeClass field relabelled away from the class its proof announces is refused.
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
    'LeanVmVerifier' | 'leanVmVerifierConfigFromEnv' | 'leanVmProofSizeClass'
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
    // The refusal reason, as the verifier logs it.
    const reasons: string[] = [];
    const logger = (verifier as unknown as { logger: { warn: (msg: string, ...rest: unknown[]) => void } }).logger;
    const warn = logger.warn.bind(logger);
    logger.warn = (msg: string, ...rest: unknown[]) => {
      const m = /^Refusing leanVM proof of tx \S+: (.*)$/s.exec(msg);
      if (m) {
        reasons.push(m[1]);
      }
      warn(msg, ...rest);
    };
    // The gossip second stage's proofValidator (factory.ts), built directly: factory.ts also pulls in the protocol
    // circuits' vk tree, which needs noir artifacts.
    const validator = new TxProofValidator(verifier);
    // Through the wire encoding, as a gossiped tx arrives.
    const received = Tx.fromBuffer(tx.toBuffer());
    const result = await validator.validateTx(received);
    const reason = reasons.at(-1);
    results[name] = { binding: config!.leanVmStatementBinding, result, refusal: reason };
    log.info(`leanVM e2e ${name}: ${result.result}`, {
      binding: config!.leanVmStatementBinding,
      result,
      refusal: reason,
    });
    return { result, reason, binding: config!.leanVmStatementBinding };
  }

  async function expectRefused(name: string, tx: Tx, reason: RegExp) {
    const r = await validate(name, tx);
    expect(r.result).toEqual({ result: 'invalid', reason: [TX_ERROR_INVALID_PROOF] });
    expect(r.reason).toMatch(reason);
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
    const { result, reason } = await validate('untampered', load());
    expect(result.result).toBe(process.env.ZKVM_E2E_EXPECT === 'refuse' ? 'invalid' : 'valid');
    if (result.result === 'valid') {
      expect(reason).toBeUndefined();
    }
  });

  it('refuses one tampered proof byte', async () => {
    const tx = withProof(load(), p => {
      const proof = Buffer.from(p.proof);
      proof[proof.length >> 1] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, p.statement, proof);
    });
    await expectRefused('tamperedProofByte', tx, /^proof refused: /);
  });

  it('refuses the proof without its leanVM protocol version header', async () => {
    // leanVM PROTOCOL_VERSION 5: the proof starts with "LVMp" and the version (u32 LE); stripped, the native verifier
    // refuses it at decode, before reading the body.
    const tx0 = load();
    expect(tx0.leanVmProof.proof.subarray(0, 4).toString('latin1')).toBe('LVMp');
    expect(tx0.leanVmProof.proof.readUInt32LE(4)).toBe(5);
    const tx = withProof(
      tx0,
      p => new LeanVmTxProof(p.version, p.sizeClass, p.programId, p.statement, p.proof.subarray(8)),
    );
    await expectRefused('headerlessProof', tx, /^proof does not decode: no protocol version header/);
  });

  it('refuses the proof behind a header naming protocol version 3', async () => {
    const tx = withProof(load(), p => {
      const proof = Buffer.from(p.proof);
      proof.writeUInt32LE(3, 4);
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, p.statement, proof);
    });
    await expectRefused(
      'version3Header',
      tx,
      /^proof does not decode: a protocol version 3 proof; this build reads 5$/,
    );
  });

  (process.env.ZKVM_E2E_TX_BIN_WRONG_CLASS ? it : it.skip)('refuses a proof in another size class', async () => {
    const tx = Tx.fromBuffer(readFileSync(process.env.ZKVM_E2E_TX_BIN_WRONG_CLASS!));
    await expectRefused('wrongSizeClass', tx, /^proof refused: the proof's size class is not allowed/);
  });

  it("refuses the tx's sizeClass field when it is not the proof's size class", async () => {
    // The wrapper field is metadata: the native verifier checks the class the proof announces. A wrapper naming another
    // class (W3d strict finding: a class-12 proof labelled 13 was accepted by a [12] node) is refused before verifying.
    const { leanVmProofSizeClass } = await loadLeanVmVerifierModule();
    const tx0 = load();
    const announced = leanVmProofSizeClass(tx0.leanVmProof.proof);
    results.announcedSizeClass = { wrapper: tx0.leanVmProof.sizeClass, proof: announced };
    expect(announced).toBe(tx0.leanVmProof.sizeClass);
    for (const [name, sizeClass] of [
      ['wrapperSizeClassPlusOne', announced! + 1],
      ['wrapperSizeClassZero', announced === 0 ? 1 : 0],
    ] as const) {
      const tx = withProof(tx0, p => new LeanVmTxProof(p.version, sizeClass, p.programId, p.statement, p.proof));
      await expectRefused(
        name,
        tx,
        new RegExp(`^the tx's sizeClass field \\(${sizeClass}\\) is not the proof's size class \\(${announced}\\)$`),
      );
    }
  });

  it('refuses the proof under a program id the node does not accept', async () => {
    const tx = withProof(load(), p => {
      const programId = Buffer.from(p.programId);
      programId[0] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, programId, p.statement, p.proof);
    });
    await expectRefused('wrongProgramId', tx, /unknown program id/);
  });

  (process.env.ZKVM_E2E_TX_BIN_OTHER_PROGRAM ? it : it.skip)(
    'refuses a valid proof of a program the node does not accept',
    async () => {
      const tx = Tx.fromBuffer(readFileSync(process.env.ZKVM_E2E_TX_BIN_OTHER_PROGRAM!));
      // The other tx's own statement must still pass the strict kernel comparison, so the refusal is the program's.
      expect(statementMatchesKernel(parseLeanVmStatementV1a(tx.leanVmProof.statement), tx.data)).toEqual([]);
      await expectRefused('otherProgram', tx, /unknown program id/);
    },
  );

  it('refuses one tampered statement byte in a field the kernel comparison does not read', async () => {
    // Byte 0 of the anchor block header hash (head cell 1): not in the tx's kernel public inputs, so strict binding
    // passes it and the proof (whose public input is the digest of the statement) refuses it.
    const tx = withProof(load(), p => {
      const statement = Buffer.from(p.statement);
      statement[1 * 16] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, statement, p.proof);
    });
    await expectRefused('tamperedAnchorByte', tx, /^proof refused: /);
  });

  it('refuses one tampered statement byte', async () => {
    // Byte 0 of the gas-used l2 cell (head cell 20): a value both bindings read, so strict binding would refuse it on
    // the kernel comparison and digest-only binding on the proof.
    const tx = withProof(load(), p => {
      const statement = Buffer.from(p.statement);
      statement[20 * 16] ^= 0x01;
      return new LeanVmTxProof(p.version, p.sizeClass, p.programId, statement, p.proof);
    });
    const strict = (process.env.LEANVM_STATEMENT_BINDING ?? 'strict') === 'strict';
    await expectRefused(
      'tamperedStatementByte',
      tx,
      strict ? /^statement disagrees with the tx on gasUsed\.l2/ : /^proof refused: /,
    );
  });
});
