import { DomainSeparator } from '@aztec-labs/constants';
import { poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import {
  PQ1FR_GENERIC_DOMAINS,
  type Pq1frDomain,
  pq1frHashBigInt,
  pq1frKey,
  setProtocolHashScheme,
} from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { Buffer } from 'buffer';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';

import { FunctionSelector } from '../abi/function_selector.js';
import { AztecAddress } from '../aztec-address/index.js';
import { GasSettings } from '../gas/gas_settings.js';
import { FunctionData } from '../tx/function_data.js';
import { TxContext } from '../tx/tx_context.js';
import { TxExecutionRequest } from '../tx/tx_execution_request.js';
import { TxRequest } from '../tx/tx_request.js';
import {
  computeCalldataHash,
  computeLogTag,
  computePrivateContentHash,
  computePrivateEventCommitment,
  computeSiloedPrivateInitializationNullifier,
  computeSiloedPublicInitializationNullifier,
} from './hash.js';
import { pq1frComputeAddress } from './pq1fr.js';

type Vectors = {
  noir_generic_keys: Record<string, string>;
  generic: { domain: string; inputs: string[]; out: string }[];
  siloed_initialization_nullifiers: { kind: 'private' | 'public'; contract: string; init_hash?: string; out: string }[];
  public_calldata: { inputs: string[]; out: string }[];
  empty_lists: { domain: string; out: string }[];
  protocol_nullifier: {
    null_msg_sender: string;
    vectors: {
      origin: string;
      chain_id: string;
      version: string;
      salt: string;
      inner: string;
      protocol_nullifier: string;
    }[];
  };
};

/**
 * pq1fr.rs (aztec-core) vectors for the calldata hash and empty lists, pq1fr.py's generic rule for the separator
 * domains aztec-nr's pq1-fr build hashes, and the protocol nullifier vectors (origin, chain_id, version, salt).
 */
const V: Vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/pq1fr_t253x_vectors.json', import.meta.url)), 'utf8'),
);
// The pq1-fr notes v1 domains (aztec-nr `pq1_notes.nr`) are generic domains too; their keys are in the notes vectors.
const NOTES_KEYS: Record<string, string> = JSON.parse(
  readFileSync(fileURLToPath(new URL('../logs/fixtures/pq1fr_notes_vectors.json', import.meta.url)), 'utf8'),
).keys;

const fr = (h: string) => new Fr(BigInt(h));
const addr = (h: string) => new AztecAddress(fr(h));
const hex = (v: Fr) => `0x${v.toBigInt().toString(16)}`;
const big = (h: string) => `0x${BigInt(h).toString(16)}`;

function txRequest(origin: string, chainId: string, version: string, salt: string) {
  return new TxRequest(
    addr(origin),
    Fr.ZERO,
    new TxContext(fr(chainId), fr(version), GasSettings.empty()),
    FunctionData.empty(),
    fr(salt),
  );
}

describe('pq1-fr separator domains, calldata, empty lists and the protocol nullifier', () => {
  afterEach(() => setProtocolHashScheme(undefined));

  it("generic domain keys are aztec-nr's", () => {
    for (const [domain, key] of Object.entries(V.noir_generic_keys)) {
      expect(domain in PQ1FR_GENERIC_DOMAINS).toBe(true);
      expect([domain, Buffer.from(pq1frKey(domain as Pq1frDomain)).toString('hex')]).toEqual([domain, key]);
    }
    for (const domain of Object.keys(PQ1FR_GENERIC_DOMAINS)) {
      const key = (V.noir_generic_keys as Record<string, string>)[domain] ?? NOTES_KEYS[domain];
      expect([domain, key && Buffer.from(pq1frKey(domain as Pq1frDomain)).toString('hex')]).toEqual([domain, key]);
    }
  });

  it('generic domain vectors', () => {
    for (const { domain, inputs, out } of V.generic) {
      const v = pq1frHashBigInt(
        domain as Pq1frDomain,
        inputs.map(x => BigInt(x)),
      );
      expect([domain, `0x${v.toString(16)}`]).toEqual([domain, big(out)]);
    }
  });

  it('empty variable-length lists hash as pq1fr.rs does', () => {
    for (const { domain, out } of V.empty_lists) {
      expect([domain, `0x${pq1frHashBigInt(domain as Pq1frDomain, []).toString(16)}`]).toEqual([domain, big(out)]);
    }
    expect(() => pq1frHashBigInt('SILOED_NULLIFIER', [])).toThrow(/takes 2/);
  });

  it('the stdlib functions route to pq1-fr', async () => {
    setProtocolHashScheme('pq1fr');
    for (const { inputs, out } of V.public_calldata) {
      expect(hex(await computeCalldataHash(inputs.map(fr)))).toBe(big(out));
    }
    const g = (d: string) => V.generic.filter(c => c.domain === d);
    for (const { inputs, out } of g('PRIVATE_CONTENT_HASH')) {
      expect(hex(await computePrivateContentHash(inputs.map(fr)))).toBe(big(out));
    }
    for (const { inputs, out } of g('EVENT_COMMITMENT')) {
      const [randomness, selector, ...content] = inputs.map(fr);
      expect(hex(await computePrivateEventCommitment(randomness, selector, content))).toBe(big(out));
    }
    for (const domain of ['EVENT_LOG_TAG', 'UNCONSTRAINED_MSG_LOG_TAG', 'CONSTRAINED_MSG_LOG_TAG'] as const) {
      for (const { inputs, out } of g(domain)) {
        expect(hex(await computeLogTag(fr(inputs[0]), DomainSeparator[domain]))).toBe(big(out));
      }
    }
    await expect(computeLogTag(1n, DomainSeparator.SILOED_NULLIFIER)).rejects.toThrow(/no pq1-fr log tag domain/);
    for (const { kind, contract, init_hash: initHash, out } of V.siloed_initialization_nullifiers) {
      const v =
        kind === 'private'
          ? await computeSiloedPrivateInitializationNullifier(addr(contract), fr(initHash!))
          : await computeSiloedPublicInitializationNullifier(addr(contract));
      expect([kind, hex(v)]).toEqual([kind, big(out)]);
    }
  });

  it('the default (Poseidon2) paths are unchanged', async () => {
    const a = new Fr(0x2a);
    const b = new Fr(7);
    expect(await computeCalldataHash([a, b])).toEqual(
      await poseidon2HashWithSeparator([a, b], DomainSeparator.PUBLIC_CALLDATA),
    );
    expect(await computePrivateContentHash([a])).toEqual(
      await poseidon2HashWithSeparator([a], DomainSeparator.PRIVATE_CONTENT_HASH),
    );
    expect(await computePrivateEventCommitment(a, b, [a])).toEqual(
      await poseidon2HashWithSeparator([a, b, a], DomainSeparator.EVENT_COMMITMENT),
    );
    expect(await computeLogTag(a, DomainSeparator.EVENT_LOG_TAG)).toEqual(
      await poseidon2HashWithSeparator([a], DomainSeparator.EVENT_LOG_TAG),
    );
    const r = txRequest('0x2a', '0x7a69', '0x1', '0x1');
    expect(await r.computeProtocolNullifierValue()).toEqual(
      await poseidon2HashWithSeparator(
        [new Fr(0x2a), new Fr(0x7a69), new Fr(1), new Fr(1)],
        DomainSeparator.PROTOCOL_NULLIFIER,
      ),
    );
  });

  it('protocol nullifier vectors', async () => {
    setProtocolHashScheme('pq1fr');
    for (const v of V.protocol_nullifier.vectors) {
      const r = txRequest(v.origin, v.chain_id, v.version, v.salt);
      expect(hex(await r.computeProtocolNullifierValue())).toBe(big(v.inner));
      expect(hex(await r.computeProtocolNullifier())).toBe(big(v.protocol_nullifier));
    }
  });

  it('two requests built the same way get different salts and protocol nullifiers', async () => {
    setProtocolHashScheme('pq1fr');
    const make = () =>
      new TxExecutionRequest(
        AztecAddress.fromBigIntUnsafe(0x2an),
        FunctionSelector.fromField(new Fr(1)),
        Fr.ZERO,
        new TxContext(31337, 1, GasSettings.empty()),
        [],
        [],
        [],
      );
    const [x, y] = [make(), make()];
    expect(x.salt.equals(y.salt)).toBe(false);
    const [nx, ny] = [
      await x.toTxRequest().computeProtocolNullifier(),
      await y.toTxRequest().computeProtocolNullifier(),
    ];
    expect(nx.equals(ny)).toBe(false);
  });

  it('NULL_MSG_SENDER (r - 1) is no pq1-fr address: every derived address is below 2^253', () => {
    setProtocolHashScheme('pq1fr');
    expect(AztecAddress.NULL_MSG_SENDER.toBigInt()).toBe(BigInt(V.protocol_nullifier.null_msg_sender));
    expect(AztecAddress.NULL_MSG_SENDER.toBigInt()).toBe(Fr.MODULUS - 1n);
    expect(AztecAddress.NULL_MSG_SENDER.toBigInt() >= 1n << 253n).toBe(true);
    for (let i = 0; i < 32; i++) {
      expect(pq1frComputeAddress(Fr.random(), Fr.random()).toBigInt() < 1n << 253n).toBe(true);
    }
  });
});
