import { Buffer } from 'buffer';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';

/*
 * W3d decomposition guard (server only). noir2lean's decomposition lowering (`N2L_DEC`, on by default) reads the
 * artifact's debug call stacks to decide which canonicality checks a decomposition makes redundant; it trusts them (an
 * open LOW of the compiler review). So the PXE turns it on only for artifacts it knows: every artifact the composed
 * program is built from must be one of the canonical pq1-fr rev 5 build's (r5-artifacts, leanVM-bake
 * `docs/integration/sel/r5-artifacts.SHA256SUMS`) or rev 6 build's (p4-artifacts, `docs/integration/p4/STRIPPED_SHA256`),
 * by
 *  - its stripped hash (`integration/aztec-nr-patches/sel/strip_hash.py`: per function the bytecode and the ABI), and
 *  - its whole-file sha256, because the stripped hash leaves out `debug_symbols` and `file_map`, which are exactly what
 *    the decomposition lowering reads.
 * Otherwise the PXE forces `N2L_DEC=0` (the plain lowering, which reads no debug data).
 */

/** One artifact of the canonical r5 build (nargo output = `raw`, bb aztec_process output = `processed`). */
export type CanonicalArtifact = { name: string; form: 'raw' | 'processed'; sha256: string; stripped: string };

/**
 * The canonical pq1-fr rev 5 artifacts (c246c9fc43 + sel 0001..0006, compiled by scripts/r5_build.sh), hashed with
 * strip_hash.py. Source: /mnt/user-data/zac/aztec-bakeoff/r5-artifacts (`SHA256SUMS` there = the sha256 column).
 */
export const R5_CANONICAL_ARTIFACTS: readonly CanonicalArtifact[] = [
  {
    name: 'auth_registry_contract-AuthRegistry',
    form: 'processed',
    sha256: '0c18daa7ecbe88618aefbe6a9bba314af2d95edc338023b789fe5094c1d4be2b',
    stripped: 'c5394a24104d30b9cb8980a1901e0dbb862d96ed4feeb1ebfe715685a8448aec',
  },
  {
    name: 'ecdsa_r_account_contract-EcdsaRAccount',
    form: 'processed',
    sha256: 'bda150c7ba904e759b72e78c92d03d9f0287169c8b297fc3e8200e9ecb270d05',
    stripped: '4dc71b517ef7609fa8cb0886b8968a739f0c142ed52a5fafed20719557cfbac9',
  },
  {
    name: 'handshake_registry_contract-HandshakeRegistry',
    form: 'processed',
    sha256: '1bf4224a9bea673dafe068e97f541791326ebb65f778ec2c6ea179d2f4b988b9',
    stripped: 'c67a6c492efa229d4e21455ecab611768a0c0effe74b154cd9a9ef36bf2abf1b',
  },
  {
    name: 'multi_call_entrypoint_contract-MultiCallEntrypoint',
    form: 'processed',
    sha256: '9647ad4a61a12891e4f88583018ab8e0fd2fba077896ca3c9709c205ac841c9c',
    stripped: 'a9cf0f25ba953df7134de8f80552fbd560ab672efd3a5298b37058182e225e34',
  },
  {
    name: 'post_quantum_public_key_registry_contract-PostQuantumPublicKeyRegistry',
    form: 'processed',
    sha256: '03875fc671f749c66fc75319009dcaf133df78d29075180add73973157bbba3c',
    stripped: '697112d9d9361d40b02521fb301d4021184dd6af562045af7d0201bb6b00f305',
  },
  {
    name: 'public_checks_contract-PublicChecks',
    form: 'processed',
    sha256: '92e72353facb254fc875cfac4fa5de6e3b933149326f820399a46185a5550198',
    stripped: 'f9e23e4d1c174928034bb0bb370f7dd0a6fef2f8b2b5b2fdda2c5cba2964956a',
  },
  {
    name: 'schnorr_initializerless_account_contract-SchnorrInitializerlessAccount',
    form: 'processed',
    sha256: '36bcb4a808537c7821580bd89ebe67ba14e69c35c2a545993f05714ac4b3438d',
    stripped: '5fec5bf14ffcf808cc65956fa1de690a7eb63ccfbe0ea831a1c454ffea98802e',
  },
  {
    name: 'token_contract-Token',
    form: 'processed',
    sha256: 'cac9cefb154c30c14c6d826644af412f03adb879d727b85daaa1e737d83dcc78',
    stripped: '825b55d3e3b1fb9302186cf975c24a24f98e407483a2ad1476d6efe9e3101895',
  },
  {
    name: 'auth_registry_contract-AuthRegistry',
    form: 'raw',
    sha256: 'bc4bfa426660599568d426e7cc6f99414628381951454989b86d765fed33d24b',
    stripped: '192797edce00e9482c63ce80ba070c42298d4094a15c5c710a3c1b6feb44a7cd',
  },
  {
    name: 'ecdsa_r_account_contract-EcdsaRAccount',
    form: 'raw',
    sha256: '7aad5eb308f9900be70caf946945528a65d1cbb70fdf28d8ddcce2f07a9c45e3',
    stripped: '3b956b13f6d56ebf54bf3abc613941a3a0178785399c68a36931c571cf767413',
  },
  {
    name: 'handshake_registry_contract-HandshakeRegistry',
    form: 'raw',
    sha256: '7f48b0cdc66d819de6f8f615c149682359419ee11dea9d7336c0e4fec99aad52',
    stripped: '1f2fe686a586e474fa347d7550cef12f18e32ee2b5e0524385cf38251a32859f',
  },
  {
    name: 'multi_call_entrypoint_contract-MultiCallEntrypoint',
    form: 'raw',
    sha256: '216e23e98a55d82b6c8eedcbb862eb1fddf0e0fd15503441a94f58b52635da60',
    stripped: '633858e29becc0286c61dd51c4cb807312312eba6b3d1005b4ee1f2751cda662',
  },
  {
    name: 'post_quantum_public_key_registry_contract-PostQuantumPublicKeyRegistry',
    form: 'raw',
    sha256: 'da03c5a86eff94b56a95f47566b5195399d2210e7f961bd707f57f15218e4f17',
    stripped: '0f1a6d91bd46335f0728f849326151b7555062ba36a274238ba93a8d3d0b3975',
  },
  {
    name: 'public_checks_contract-PublicChecks',
    form: 'raw',
    sha256: '3de5d20885c13c89e2377ebcb48dbf10a42a5784acf7835c44de15278f9fb3d2',
    stripped: 'de9415f9dc1db7f16e7b7bd71f7a08a59e32b0e85beebcc034b92da4d7c354ac',
  },
  {
    name: 'schnorr_initializerless_account_contract-SchnorrInitializerlessAccount',
    form: 'raw',
    sha256: '770d143e48b49d2dd76fd16d29634942cfe7f80758108f2e3cde2a8f5d00d190',
    stripped: '494b19bcb5f509973dd811be5ebbe94195960317ab3887c3d08f77624352f47a',
  },
  {
    name: 'token_contract-Token',
    form: 'raw',
    sha256: '39ac677102eef8a2185b994f6bf9107cd4b7a796d39f36e4ebaddbca4f185387',
    stripped: '2cf5b18136b91dc57bf8449c2659a72602ab9f50549acaa9ecb8cf88f24c0674',
  },
];

/**
 * The canonical pq1-fr rev 6 artifacts (r6 final v2: aztec-nr `pxe/p4-nr-s9` 9da261f850 = sel 0001..0009 + the P4
 * series, nargo output, leanVM-bake `docs/integration/p4/STRIPPED_SHA256`). The compiler reads the nargo output
 * (`target/raw`), so only that form is listed.
 */
export const R6_CANONICAL_ARTIFACTS: readonly CanonicalArtifact[] = [
  {
    name: 'auth_registry_contract-AuthRegistry',
    form: 'raw',
    sha256: '6a4ff7596a3ad1cf937c2f8e1250e9f722b5be0fe2bf483bb5831e1709274275',
    stripped: '34e88c283cf4f7db9e159aa6dc046f551b6976bd03278efed95e7a59f288e492',
  },
  {
    name: 'ecdsa_r_account_contract-EcdsaRAccount',
    form: 'raw',
    sha256: '76e1ccf99d2fd8c50d6b50bd3c8d9469369c3f357788409e628fb35e69ffc5aa',
    stripped: '93a0ae48de638b2e8e17fee67cbf27a2ec264a84fbd78a0584fabc1ec1790035',
  },
  {
    name: 'handshake_registry_contract-HandshakeRegistry',
    form: 'raw',
    sha256: '26929e9fa939ee30744028c4e39f5d1b17fa91bebc37f5a0ee0bdf9c465f848e',
    stripped: 'd059e9329eaf8af9619902d234c8a2a8e3a40ec975857ae97d76b096842e3dac',
  },
  {
    name: 'multi_call_entrypoint_contract-MultiCallEntrypoint',
    form: 'raw',
    sha256: 'dc3d5febea5cb6c956c3c71b8a7eeb0b19f9ed276b381800b7190018f53cff66',
    stripped: '620b53710c694518399e89ab7cea9cd269d4d9e59996193149d2e88bca7f61dc',
  },
  {
    name: 'post_quantum_public_key_registry_contract-PostQuantumPublicKeyRegistry',
    form: 'raw',
    sha256: '4ab777018fcf0a41c7f730b7302ff4ffd7b5b811f3f5bf0ac2b355ae0878ddd0',
    stripped: '65b17052372e659899eab1210a160493ea94859d2c9efe6b6a4d4d66a0aba96e',
  },
  {
    name: 'public_checks_contract-PublicChecks',
    form: 'raw',
    sha256: '7f62b5bfa5e24adbe0d142f7b944a1ffbb72f32dcffc6b05e168cb44abd7f53a',
    stripped: '8973fb787f2567a657f2de65e2fe74289da40e4dd2ed5fff663b2d9bcc1d0a32',
  },
  {
    name: 'schnorr_initializerless_account_contract-SchnorrInitializerlessAccount',
    form: 'raw',
    sha256: '27fcb71a7a88914c5334008bc00160a12b6087f9cab6d1eff011d229da63a9c2',
    stripped: 'ea121088275915c25c868a371d649c3d1f02468454d2d155c1e0b5ad218a1bf8',
  },
  {
    name: 'token_contract-Token',
    form: 'raw',
    sha256: '029e412a658b27ea90a7043747aa5c7251c2c500fb2a3265973275a13d77524f',
    stripped: '92087f18a49c3af4163d8fb592bf897992d134524aa296e6ee79154281c0fc6c',
  },
];

/** Every canonical build the guard accepts: rev 5 and rev 6. */
export const CANONICAL_ARTIFACTS: readonly CanonicalArtifact[] = [...R5_CANONICAL_ARTIFACTS, ...R6_CANONICAL_ARTIFACTS];

const PREFIX = '__aztec_nr_internals__';

const sha256hex = (b: Uint8Array | string) => createHash('sha256').update(b).digest('hex');

/** Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"))` (ensure_ascii): strip_hash.py's `canon`. */
export function canonicalJson(v: unknown): string {
  if (v === null) {
    return 'null';
  }
  if (Array.isArray(v)) {
    return `[${v.map(canonicalJson).join(',')}]`;
  }
  switch (typeof v) {
    case 'string':
      return JSON.stringify(v).replace(/[\u007f-￿]/g, c =>
        c === '\u007f' ? c : `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
      );
    case 'number':
      if (!Number.isInteger(v)) {
        throw new Error(`canonicalJson: non-integer number ${v} (strip_hash.py would print a Python float)`);
      }
      return String(v);
    case 'boolean':
      return v ? 'true' : 'false';
    case 'object': {
      const o = v as Record<string, unknown>;
      const keys = Object.keys(o).sort();
      return `{${keys.map(k => `${canonicalJson(k)}:${canonicalJson(o[k])}`).join(',')}}`;
    }
    default:
      throw new Error(`canonicalJson: ${typeof v}`);
  }
}

function bytecodeBytes(b64: string): Buffer {
  const raw = Buffer.from(b64, 'base64');
  return raw[0] === 0x1f && raw[1] === 0x8b ? gunzipSync(raw) : raw;
}

/** strip_hash.py `stripped`: sha256 of the canonical {function name: {abi, bytecode} sha256s}. */
export function strippedArtifactHash(json: { functions: { name: string; abi: unknown; bytecode: string }[] }): string {
  const fns: Record<string, { abi: string; bytecode: string }> = {};
  for (const f of json.functions) {
    const name = f.name.startsWith(PREFIX) ? f.name.slice(PREFIX.length) : f.name;
    fns[name] = { abi: sha256hex(canonicalJson(f.abi)), bytecode: sha256hex(bytecodeBytes(f.bytecode)) };
  }
  return sha256hex(canonicalJson(fns));
}

/** The guard's verdict for one artifact. */
export type CompiledTxArtifactCheck = {
  path: string;
  sha256: string;
  stripped: string;
  /** The canonical entry both hashes match, if any. */
  canonical?: string;
};

/** The guard's verdict: decomposition lowering on only when every artifact is canonical. */
export type CompiledTxDecDecision = { dec: boolean; artifacts: CompiledTxArtifactCheck[]; reason: string };

/**
 * The decomposition guard: `dec` is true only when every artifact's stripped hash AND whole-file sha256 are those of
 * one canonical r5 or r6 artifact. `bytes` is each artifact file as read.
 */
export function compiledTxDecDecision(
  files: { path: string; bytes: Uint8Array }[],
  canonical: readonly CanonicalArtifact[] = CANONICAL_ARTIFACTS,
): CompiledTxDecDecision {
  const artifacts = files.map(({ path, bytes }) => {
    const sha256 = sha256hex(bytes);
    const stripped = strippedArtifactHash(JSON.parse(Buffer.from(bytes).toString('utf8')));
    const hit = canonical.find(c => c.sha256 === sha256 && c.stripped === stripped);
    return { path, sha256, stripped, canonical: hit && `${hit.name} (${hit.form})` };
  });
  const off = artifacts.filter(a => !a.canonical);
  if (files.length === 0) {
    return { dec: false, artifacts, reason: 'no artifacts' };
  }
  return off.length === 0
    ? { dec: true, artifacts, reason: 'every artifact is a canonical r5/r6 artifact (stripped hash and sha256)' }
    : {
        dec: false,
        artifacts,
        reason: `not canonical r5/r6 (N2L_DEC=0 forced): ${off.map(a => `${a.path} stripped ${a.stripped}`).join('; ')}`,
      };
}
