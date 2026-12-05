//! pq1-fr protocol hash (bake `aztec_state/pq1fr/SPEC.md`):
//!   H_D(x_1..x_n) = T253(BLAKE3.keyed_hash(K_D, LE32(x_1) || .. || LE32(x_n))),
//!   H_D() = 0 for D = FUNCTION_ARGS, FUNCTION_RETURNS; an empty list in any other domain is REFUSED (assert), as
//!   bake `aztec_state/pq1fr/pq1fr.py` `H` (`EMPTY_IS_ZERO`) does (T253X N1),
//! K_D = BLAKE3("aztec-pq/fr1/" || D), T253 = the digest's low 253 bits.
//!
//! !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
//! SOUND ONLY UNDER THE noir2lean BACKEND (Noir ACIR -> leanVM zkDSL). `pq1_fr_hash` adds NO constraints: its output
//! is the unconstrained result of `__pq1_fr_hash_hint`. noir2lean recognises the Brillig call to that function by its
//! name and constrains it with the VM's BLAKE3 opcode (inputs checked < r, constant key, T253 by one MULMOD row).
//! Under any other ACIR backend (barretenberg etc.) the output is a FREE witness and every hash is forgeable.
//! !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
//!
//! Swapping the hash spec is a change to `__pq1_fr_hash_hint` (and the backend's lowering) only.
//! The key must be a compile-time constant (noir2lean refuses a non-constant key).

/// The pq1-fr hash of `inputs` under the domain key `key = [lo, hi]` (the 32-byte key's little-endian 128-bit halves).
/// NO CONSTRAINTS HERE: see the module comment. Only sound when compiled with noir2lean.
/// An empty `inputs` is 0 under FUNCTION_ARGS / FUNCTION_RETURNS and aborts under any other key.
pub fn pq1_fr_hash<let N: u32>(key: [Field; 2], inputs: [Field; N]) -> Field {
    if N == 0 {
        assert(pq1_empty_is_zero(key), "pq1-fr: empty list outside FUNCTION_ARGS/FUNCTION_RETURNS");
        0
    } else {
        // Safety: constrained by the noir2lean backend (the VM BLAKE3 intrinsic), not by this circuit.
        unsafe {
            __pq1_fr_hash_hint(key[0], key[1], inputs)
        }
    }
}

/// Whether the hash of no inputs is defined (as 0) under `key`: pq1fr.py `EMPTY_IS_ZERO`, the argument and return
/// value lists. Every other domain refuses an empty list. The key is a compile-time constant at every constrained call.
/// The two keys are written as literals, not as globals: naming a key global here reorders the Brillig constant table
/// of unrelated functions (bytecode churn, same semantics). FUNCTION_ARGS = pq1_domains.nr PQ1_KEY_FUNCTION_ARGS;
/// FUNCTION_RETURNS has no pq1_domains.nr entry (aztec-nr hashes return values under DOM_SEP__FUNCTION_ARGS).
/// Test `empty_is_zero_keys_match_pq1_domains` pins both.
pub fn pq1_empty_is_zero(key: [Field; 2]) -> bool {
    // FUNCTION_ARGS
    ((key[0] == 0x46af80139c36b4ec75fbfa344ba53344) & (key[1] == 0x10e19db7103d5b03909cbfde940ef688))
        // FUNCTION_RETURNS
        | ((key[0] == 0x45d1e728b79b5c3a83aa378279f5389d) & (key[1] == 0xcbb35522a0d406427cb7f0cbbbf313aa))
}

/// The intrinsic. noir2lean matches this exact Brillig function name; do not rename or inline it.
pub unconstrained fn __pq1_fr_hash_hint<let N: u32>(key_lo: Field, key_hi: Field, inputs: [Field; N]) -> Field {
    pq1_fr_hash_len(key_lo, key_hi, inputs, N)
}

/// Unconstrained variable-length form (the first `len` inputs), for unconstrained callers (e.g. BoundedVec args).
pub unconstrained fn pq1_fr_hash_len<let N: u32>(
    key_lo: Field,
    key_hi: Field,
    inputs: [Field; N],
    len: u32,
) -> Field {
    if len == 0 {
        assert(pq1_empty_is_zero([key_lo, key_hi]), "pq1-fr: empty list outside FUNCTION_ARGS/FUNCTION_RETURNS");
        0
    } else {
        let key = key_words(key_lo, key_hi);
        let d = b3_keyed_fields(key, inputs, len);
        t253(d)
    }
}

global IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
global MSG_PERM: [u32; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
global CHUNK_START: u32 = 1;
global CHUNK_END: u32 = 2;
global PARENT: u32 = 4;
global ROOT: u32 = 8;
global KEYED_HASH: u32 = 16;

use std::ops::WrappingAdd;

unconstrained fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

unconstrained fn g(v: &mut [u32; 16], a: u32, b: u32, c: u32, d: u32, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr(v[d] ^ v[a], 8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr(v[b] ^ v[c], 7);
}

/// BLAKE3 compression; returns the first 8 output words (the chaining value / digest).
unconstrained fn compress(cv: [u32; 8], block: [u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 8] {
    let mut v: [u32; 16] = [0; 16];
    for i in 0..8 {
        v[i] = cv[i];
    }
    v[8] = IV[0];
    v[9] = IV[1];
    v[10] = IV[2];
    v[11] = IV[3];
    v[12] = counter as u32;
    v[13] = (counter >> 32) as u32;
    v[14] = block_len;
    v[15] = flags;
    let mut m = block;
    for r in 0..7 {
        g(&mut v, 0, 4, 8, 12, m[0], m[1]);
        g(&mut v, 1, 5, 9, 13, m[2], m[3]);
        g(&mut v, 2, 6, 10, 14, m[4], m[5]);
        g(&mut v, 3, 7, 11, 15, m[6], m[7]);
        g(&mut v, 0, 5, 10, 15, m[8], m[9]);
        g(&mut v, 1, 6, 11, 12, m[10], m[11]);
        g(&mut v, 2, 7, 8, 13, m[12], m[13]);
        g(&mut v, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let mut p: [u32; 16] = [0; 16];
            for i in 0..16 {
                p[i] = m[MSG_PERM[i]];
            }
            m = p;
        }
    }
    let mut out: [u32; 8] = [0; 8];
    for i in 0..8 {
        out[i] = v[i] ^ v[i + 8];
    }
    out
}

/// A Field as 8 little-endian u32 words of its 32-byte LE encoding.
unconstrained fn field_words(x: Field) -> [u32; 8] {
    let b: [u8; 32] = x.to_le_bytes();
    let mut w: [u32; 8] = [0; 8];
    for i in 0..8 {
        w[i] = (b[4 * i] as u32)
            | ((b[4 * i + 1] as u32) << 8)
            | ((b[4 * i + 2] as u32) << 16)
            | ((b[4 * i + 3] as u32) << 24);
    }
    w
}

unconstrained fn key_words(lo: Field, hi: Field) -> [u32; 8] {
    let l = field_words(lo);
    let h = field_words(hi);
    [l[0], l[1], l[2], l[3], h[0], h[1], h[2], h[3]]
}

/// Chaining value of chunk `c` (fields 32c .. min(32c + 32, len)); `root` when it is the only chunk.
unconstrained fn chunk_cv<let N: u32>(key: [u32; 8], inputs: [Field; N], len: u32, c: u32, root: bool) -> [u32; 8] {
    let start = 32 * c;
    let mut end = start + 32;
    if end > len {
        end = len;
    }
    let nf = end - start;
    let nb = (nf + 1) / 2;
    let mut cv = key;
    for i in 0..nb {
        let mut block: [u32; 16] = [0; 16];
        let a = field_words(inputs[start + 2 * i]);
        let mut blen = 32;
        for k in 0..8 {
            block[k] = a[k];
        }
        if 2 * i + 1 < nf {
            let b = field_words(inputs[start + 2 * i + 1]);
            for k in 0..8 {
                block[8 + k] = b[k];
            }
            blen = 64;
        }
        let mut flags = KEYED_HASH;
        if i == 0 {
            flags |= CHUNK_START;
        }
        if i + 1 == nb {
            flags |= CHUNK_END;
            if root {
                flags |= ROOT;
            }
        }
        cv = compress(cv, block, c as u64, blen, flags);
    }
    cv
}

unconstrained fn parent_cv(key: [u32; 8], l: [u32; 8], r: [u32; 8], root: bool) -> [u32; 8] {
    let mut block: [u32; 16] = [0; 16];
    for k in 0..8 {
        block[k] = l[k];
        block[8 + k] = r[k];
    }
    let mut flags = KEYED_HASH | PARENT;
    if root {
        flags |= ROOT;
    }
    compress(key, block, 0, 64, flags)
}

/// Standard BLAKE3 keyed hash of LE32(inputs[0..len]), exact length, tree mode past one 1024-byte chunk (32 Fields).
unconstrained fn b3_keyed_fields<let N: u32>(key: [u32; 8], inputs: [Field; N], len: u32) -> [u32; 8] {
    let nchunks = (len + 31) / 32;
    if nchunks == 1 {
        chunk_cv(key, inputs, len, 0, true)
    } else {
        // The reference incremental algorithm: a CV stack merged by the trailing zeros of the chunk count.
        let mut stack: [[u32; 8]; 54] = [[0; 8]; 54];
        let mut sp: u32 = 0;
        for c in 0..nchunks - 1 {
            let mut cv = chunk_cv(key, inputs, len, c, false);
            let mut total = (c + 1) as u64;
            while (total & 1) == 0 {
                sp -= 1;
                cv = parent_cv(key, stack[sp], cv, false);
                total >>= 1;
            }
            stack[sp] = cv;
            sp += 1;
        }
        let mut out = chunk_cv(key, inputs, len, nchunks - 1, false);
        while sp > 0 {
            sp -= 1;
            out = parent_cv(key, stack[sp], out, sp == 0);
        }
        out
    }
}

/// The digest's low 253 bits as a Field (< 2^253 < r).
unconstrained fn t253(d: [u32; 8]) -> Field {
    let mut acc: Field = 0;
    for j in 0..8 {
        let i = 7 - j;
        let mut w = d[i];
        if i == 7 {
            w &= 0x1fffffff;
        }
        acc = acc * 4294967296 + (w as Field);
    }
    acc
}

mod tests {
    use super::{__pq1_fr_hash_hint, pq1_empty_is_zero, pq1_fr_hash, pq1_fr_hash_len};
    use super::super::pq1_domains::{PQ1_KEY_FUNCTION_ARGS, PQ1_KEY_NOTE_HASH, PQ1_KEY_PUBLIC_CALLDATA};

    // aztec_state/pq1fr/vectors.json `keys.FUNCTION_RETURNS` (9d38f579...2255b3cb) as [lo, hi].
    global PQ1_KEY_FUNCTION_RETURNS: [Field; 2] = [0x45d1e728b79b5c3a83aa378279f5389d, 0xcbb35522a0d406427cb7f0cbbbf313aa];

    #[test]
    fn empty_is_zero_keys_match_pq1_domains() {
        assert(pq1_empty_is_zero(PQ1_KEY_FUNCTION_ARGS));
        assert(pq1_empty_is_zero(PQ1_KEY_FUNCTION_RETURNS));
        assert(!pq1_empty_is_zero(PQ1_KEY_NOTE_HASH));
        assert(!pq1_empty_is_zero(PQ1_KEY_PUBLIC_CALLDATA));
        // Half-matching keys are not enough.
        assert(!pq1_empty_is_zero([PQ1_KEY_FUNCTION_ARGS[0], PQ1_KEY_FUNCTION_RETURNS[1]]));
    }

    // aztec_state/pq1fr/vectors.json (bake hash/s2-pq1fr)
    #[test]
    unconstrained fn vectors_match() {
        // NOTE_HASH_NODE (0x12345c9, 0x2468b30)
        let k = [0x8f0ae3b8c1d40ff0e2132d76a051a4c6, 0x0835d63afbababbe83c1e475da919a1e];
        assert_eq(
            __pq1_fr_hash_hint(k[0], k[1], [0x12345c9, 0x2468b30]),
            0x1ce8de670fcbed8568f4ba1bef2baf4a9680aebbd26245d23bf59097fc30d262,
        );
    }

    // T253X N1, pq1fr.py `H(dom, [])`: 0 for FUNCTION_ARGS / FUNCTION_RETURNS (constrained and unconstrained forms).
    #[test]
    fn empty_args_and_returns_are_zero() {
        let none: [Field; 0] = [];
        assert_eq(pq1_fr_hash(PQ1_KEY_FUNCTION_ARGS, none), 0);
        assert_eq(pq1_fr_hash(PQ1_KEY_FUNCTION_RETURNS, none), 0);
        // Safety: test.
        unsafe {
            assert_eq(__pq1_fr_hash_hint(PQ1_KEY_FUNCTION_ARGS[0], PQ1_KEY_FUNCTION_ARGS[1], none), 0);
            assert_eq(pq1_fr_hash_len(PQ1_KEY_FUNCTION_ARGS[0], PQ1_KEY_FUNCTION_ARGS[1], [7, 8], 0), 0);
            assert_eq(pq1_fr_hash_len(PQ1_KEY_FUNCTION_RETURNS[0], PQ1_KEY_FUNCTION_RETURNS[1], [7, 8], 0), 0);
        }
    }

    // T253X N1: an empty list in any other domain aborts (pq1fr.py asserts `dom in EMPTY_IS_ZERO`).
    #[test(should_fail_with = "pq1-fr: empty list outside FUNCTION_ARGS/FUNCTION_RETURNS")]
    fn empty_note_hash_aborts() {
        let none: [Field; 0] = [];
        let _ = pq1_fr_hash(PQ1_KEY_NOTE_HASH, none);
    }

    #[test(should_fail_with = "pq1-fr: empty list outside FUNCTION_ARGS/FUNCTION_RETURNS")]
    unconstrained fn empty_public_calldata_hint_aborts() {
        let none: [Field; 0] = [];
        let _ = __pq1_fr_hash_hint(PQ1_KEY_PUBLIC_CALLDATA[0], PQ1_KEY_PUBLIC_CALLDATA[1], none);
    }

    // The variable-length form (BoundedVec callers): length 0 under NOTE_HASH_NODE aborts, whatever the storage holds.
    #[test(should_fail_with = "pq1-fr: empty list outside FUNCTION_ARGS/FUNCTION_RETURNS")]
    unconstrained fn empty_len_note_hash_node_aborts() {
        let k = [0x8f0ae3b8c1d40ff0e2132d76a051a4c6, 0x0835d63afbababbe83c1e475da919a1e];
        let _ = pq1_fr_hash_len(k[0], k[1], [1, 2, 3], 0);
    }
}
