/* eslint-disable camelcase -- Noir artifact JSON keys */
import { Buffer } from 'buffer';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import {
  type CanonicalArtifact,
  R5_CANONICAL_ARTIFACTS,
  R6_CANONICAL_ARTIFACTS,
  canonicalJson,
  compiledTxDecDecision,
  strippedArtifactHash,
} from './compiled_tx_guard.js';

const sha256hex = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const bytesOf = (json: unknown) => new Uint8Array(Buffer.from(JSON.stringify(json)));

function artifact(bytecode: number[], debugCallStack = 'main.nr:1') {
  return {
    name: 'Token',
    functions: [
      {
        name: '__aztec_nr_internals__transfer',
        abi: { parameters: [{ name: 'amount', type: { kind: 'field' } }], return_type: null },
        bytecode: gzipSync(Buffer.from(bytecode)).toString('base64'),
        debug_symbols: debugCallStack,
      },
    ],
    file_map: {},
  };
}

function canonicalOf(bytes: Uint8Array): CanonicalArtifact {
  const stripped = strippedArtifactHash(JSON.parse(Buffer.from(bytes).toString('utf8')));
  return { name: 'token_contract-Token', form: 'raw', sha256: sha256hex(bytes), stripped };
}

describe('compiled-tx decomposition guard', () => {
  const canonical = bytesOf(artifact([1, 2, 3]));
  const list = [canonicalOf(canonical)];

  it('turns decomposition on for a canonical artifact', () => {
    const d = compiledTxDecDecision([{ path: 'token.json', bytes: canonical }], list);
    expect(d.dec).toBe(true);
    expect(d.artifacts[0].canonical).toBe('token_contract-Token (raw)');
  });

  it('turns decomposition off for an artifact with modified bytecode', () => {
    const modified = bytesOf(artifact([1, 2, 4]));
    const d = compiledTxDecDecision(
      [
        { path: 'token.json', bytes: canonical },
        { path: 'other.json', bytes: modified },
      ],
      list,
    );
    expect(d.dec).toBe(false);
    expect(d.reason).toContain('other.json');
  });

  it('turns decomposition off when only the debug data differs (same stripped hash)', () => {
    const debugOnly = bytesOf(artifact([1, 2, 3], 'main.nr:2'));
    const json = JSON.parse(Buffer.from(debugOnly).toString('utf8'));
    expect(strippedArtifactHash(json)).toBe(list[0].stripped);
    expect(compiledTxDecDecision([{ path: 'token.json', bytes: debugOnly }], list).dec).toBe(false);
  });

  it('turns decomposition off with no artifacts', () => {
    expect(compiledTxDecDecision([], list).dec).toBe(false);
  });

  it('serializes JSON like Python json.dumps(sort_keys, compact separators, ensure_ascii)', () => {
    expect(canonicalJson({ b: [1, null, true], a: 'é"x' })).toBe('{"a":"\\u00e9\\"x","b":[1,null,true]}');
  });

  // The r5 artifacts are not in this repo; set R5_ARTIFACTS to the r5-artifacts directory to check the list against them.
  const r5 = process.env.R5_ARTIFACTS;
  (r5 && existsSync(r5) ? it : it.skip)('matches every canonical r5 artifact on disk (both forms)', () => {
    const dirs = [join(r5!, 'target'), join(r5!, 'target', 'raw')];
    const files = dirs.flatMap(d =>
      readdirSync(d)
        .filter(f => f.endsWith('.json'))
        .map(f => ({ path: join(d, f), bytes: new Uint8Array(readFileSync(join(d, f))) })),
    );
    const d = compiledTxDecDecision(files);
    expect(d.reason).toMatch(/^every artifact/);
    expect(new Set(d.artifacts.map(a => a.canonical)).size).toBe(R5_CANONICAL_ARTIFACTS.length);
  });

  // Likewise R6_ARTIFACTS: the p4-artifacts directory (r6 final v2); the compiler reads its nargo output.
  const r6 = process.env.R6_ARTIFACTS;
  (r6 && existsSync(r6) ? it : it.skip)('matches every canonical r6 artifact on disk (nargo output)', () => {
    const d = join(r6!, 'target', 'raw');
    const files = readdirSync(d)
      .filter(f => f.endsWith('.json'))
      .map(f => ({ path: join(d, f), bytes: new Uint8Array(readFileSync(join(d, f))) }));
    const decision = compiledTxDecDecision(files);
    expect(decision.reason).toMatch(/^every artifact/);
    expect(files.length).toBe(R6_CANONICAL_ARTIFACTS.length);
    expect(decision.artifacts.map(a => a.stripped).sort()).toEqual(R6_CANONICAL_ARTIFACTS.map(a => a.stripped).sort());
  });

  it('keeps rev 5 artifacts off the rev 6 list and the reverse', () => {
    const r5Hashes = new Set(R5_CANONICAL_ARTIFACTS.map(a => a.sha256));
    expect(R6_CANONICAL_ARTIFACTS.some(a => r5Hashes.has(a.sha256))).toBe(false);
  });
});
