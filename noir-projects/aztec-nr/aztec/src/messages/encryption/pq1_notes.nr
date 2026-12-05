//! pq1-fr notes v1 (leanVM-bake docs/integration/pq1fr-notes.md; reference aztec_tx/pqnotes_fr.py).
//!
//! The post-quantum note scheme of the pq1-fr build: messages are encrypted with a pq1 hash keystream and
//! authenticated with a pq1 hash MAC (encrypt-then-MAC), and handshakes establish their shared secret with
//! ML-KEM-768 instead of ECDH on Grumpkin. Every hash is `pq1_fr_hash` (keyed BLAKE3 over 32-byte LE Fields, T253),
//! under the constant keys below (`BLAKE3("aztec-pq/fr1/" || NAME)`, as 128-bit LE halves).
//!
//! Message (15 Fields, `MESSAGE_CIPHERTEXT_LEN`; the log is `[tag, ciphertext]`):
//!   ciphertext = [salt, c_0, .., c_12, mac]
//!   k    = H_PQ_KEY(messaging_secret, salt)
//!   ks_j = H_PQ_KS(k, 2j) + 2^128 * H_PQ_KS(k, 2j + 1)  (mod r)
//!   w    = [len, plaintext.., 0..]  (13 words, len <= MESSAGE_PLAINTEXT_LEN = 12)
//!   c_j  = w_j + ks_j  (mod r)
//!   mac  = H_PQ_MAC(k, c_0, .., c_12) + ks_13  (mod r; ks_13 continues the c_j keystream: H_PQ_KS indices 26, 27)
//!
//! Handshake (HandshakeRegistry):
//!   (K, ct) = ML-KEM-768.Encaps(ek_recipient)   (PXE oracle; ek read by the PXE from the registry and checked
//!                                                against the recipient's address)
//!   H_ct    = H_PQ_CT(ct as 36 Fields, Aztec's 31-byte chunk encoding, constrained canonical)
//!   S       = H_PQ_PAIR(K_lo, K_hi, H_ct, recipient)
//!   S_app   = H_PQ_APP(S, app)
//!   nullifier H_PQ_HS_NULLIFIER(S); three logs [j, H_ct, ct chunk j] + hks(H_PQ_HS_MASK(recipient), 15j + i),
//!   log j under its own tag H_NON_INTERACTIVE_HANDSHAKE_LOG_TAG(H_PQ_HS_TAG(recipient, j)); hks is the keystream
//!   construction under PQ_HS_KS
//!
//! The encapsulation is not proven, so a handshake secret only backs unconstrained delivery.

use crate::oracle::random::random;
use crate::protocol::{address::AztecAddress, hash::pq1_fr_hash, traits::ToField};

pub global PQ1_KEY_PQ_CT: [Field; 2] = [0x2de0ec86a3e1812093768a53342a8a44, 0x67cff70778b6d01e7ccc7dcfae0a64ef]; // BLAKE3("aztec-pq/fr1/PQ_CT")
pub global PQ1_KEY_PQ_PAIR: [Field; 2] = [0xae4c3f282d47da5a93f263c8df29b200, 0x93a88773ae5711b5ceba93a6b84af933]; // BLAKE3("aztec-pq/fr1/PQ_PAIR")
pub global PQ1_KEY_PQ_APP: [Field; 2] = [0x803945e2d59a0a362d07f298c8a8018b, 0x5808530c5f9294652ddd37988dfa69e1]; // BLAKE3("aztec-pq/fr1/PQ_APP")
pub global PQ1_KEY_PQ_KEY: [Field; 2] = [0x1582308a565297f2cbab639933bae00e, 0x244037af1734d888ee8840e49e29cc66]; // BLAKE3("aztec-pq/fr1/PQ_KEY")
pub global PQ1_KEY_PQ_KS: [Field; 2] = [0x12a5179b1afe3d467cc1e8bfc4ea943e, 0xf9786b87cff1d3cbffc35fda4fd5b8e5]; // BLAKE3("aztec-pq/fr1/PQ_KS")
pub global PQ1_KEY_PQ_MAC: [Field; 2] = [0x146bc64e31ee543f2971511ccc0b1a54, 0x8657deb131a099b64c28e09081d68bfe]; // BLAKE3("aztec-pq/fr1/PQ_MAC")
pub global PQ1_KEY_PQ_HS_NULLIFIER: [Field; 2] = [0x9ccfc2f29b8dd2d815568af87dc0b388, 0xee81d2b6221899504ef64f2656343348]; // BLAKE3("aztec-pq/fr1/PQ_HS_NULLIFIER")
pub global PQ1_KEY_PQ_HS_MASK: [Field; 2] = [0xeb3ba1f3397fd626b16b295c88441053, 0xdab24e3ce18104d83520bed21af7b9ed]; // BLAKE3("aztec-pq/fr1/PQ_HS_MASK")
pub global PQ1_KEY_PQ_HS_KS: [Field; 2] = [0x2ea20b3711a2a2ea634c3281311357a4, 0xc806e5d21443b430ae1601e18605d3b0]; // BLAKE3("aztec-pq/fr1/PQ_HS_KS")
pub global PQ1_KEY_PQ_HS_TAG: [Field; 2] = [0x0a481d7105b44c8a69bc82c4c96639ae, 0xd11b3d5343dc7208467e5d3c4891e724]; // BLAKE3("aztec-pq/fr1/PQ_HS_TAG")

/// ML-KEM-768 ciphertext size in bytes and in Fields (one per 31-byte chunk).
pub global MLKEM768_CIPHERTEXT_SIZE_IN_BYTES: u32 = 1088;
pub global MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS: u32 = 36;

/// Message words (length word + plaintext + zero padding): MESSAGE_CIPHERTEXT_LEN - salt - mac.
pub global PQ1_MESSAGE_WORDS: u32 = 13;
/// Plaintext Fields a message holds (= MESSAGE_PLAINTEXT_LEN, so message encodings are unchanged).
pub global PQ1_MESSAGE_PLAINTEXT_LEN: u32 = 12;
/// Ciphertext Fields (= MESSAGE_CIPHERTEXT_LEN).
pub global PQ1_MESSAGE_CIPHERTEXT_LEN: u32 = 15;

/// Handshake logs: each carries `[j, H_ct, 13 ciphertext Fields]` (16 Fields with the tag), 3 per handshake.
pub global PQ1_HANDSHAKE_LOG_DATA: u32 = 13;
pub global PQ1_HANDSHAKE_LOGS: u32 = 3;
pub global PQ1_HANDSHAKE_LOG_LEN: u32 = 15;

global TWO_POW_128: Field = 0x100000000000000000000000000000000;

/// The per-message key.
pub fn pq1_message_key(messaging_secret: Field, salt: Field) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_KEY, [messaging_secret, salt])
}

/// Keystream word j: two T253 outputs combined so the word is within ~2^-127 of uniform mod r.
pub fn pq1_keystream(k: Field, j: u32) -> Field {
    let lo = pq1_fr_hash(PQ1_KEY_PQ_KS, [k, (2 * j) as Field]);
    let hi = pq1_fr_hash(PQ1_KEY_PQ_KS, [k, (2 * j + 1) as Field]);
    lo + hi * TWO_POW_128
}

/// The mac word's mask: keystream word 13, the one after c_12, so the published mac is near-uniform mod r.
pub fn pq1_mac_mask(k: Field) -> Field {
    pq1_keystream(k, PQ1_MESSAGE_WORDS)
}

pub fn pq1_mac(k: Field, c: [Field; PQ1_MESSAGE_WORDS]) -> Field {
    let mut inputs: [Field; PQ1_MESSAGE_WORDS + 1] = [0; PQ1_MESSAGE_WORDS + 1];
    inputs[0] = k;
    for j in 0..PQ1_MESSAGE_WORDS {
        inputs[1 + j] = c[j];
    }
    pq1_fr_hash(PQ1_KEY_PQ_MAC, inputs)
}

/// Encrypts `plaintext` under `messaging_secret` with a fresh random salt.
pub fn pq1_encrypt<let PlaintextLen: u32>(
    plaintext: [Field; PlaintextLen],
    messaging_secret: Field,
) -> [Field; PQ1_MESSAGE_CIPHERTEXT_LEN] {
    // Safety: the salt is not constrained. A reused or non-random salt reuses a keystream, which only weakens the
    // privacy of messages the sender could reveal anyway; the recipient derives the key from whichever salt the
    // message carries, so a bad salt cannot make it undecryptable.
    let salt = unsafe { random() };
    pq1_encrypt_with_salt(plaintext, messaging_secret, salt)
}

pub fn pq1_encrypt_with_salt<let PlaintextLen: u32>(
    plaintext: [Field; PlaintextLen],
    messaging_secret: Field,
    salt: Field,
) -> [Field; PQ1_MESSAGE_CIPHERTEXT_LEN] {
    std::static_assert(PlaintextLen <= PQ1_MESSAGE_PLAINTEXT_LEN, "Plaintext length exceeds MESSAGE_PLAINTEXT_LEN");
    let k = pq1_message_key(messaging_secret, salt);
    let mut c: [Field; PQ1_MESSAGE_WORDS] = [0; PQ1_MESSAGE_WORDS];
    c[0] = (PlaintextLen as Field) + pq1_keystream(k, 0);
    for j in 1..PQ1_MESSAGE_WORDS {
        let w = if j <= PlaintextLen { plaintext[j - 1] } else { 0 };
        c[j] = w + pq1_keystream(k, j);
    }
    let mut out: [Field; PQ1_MESSAGE_CIPHERTEXT_LEN] = [0; PQ1_MESSAGE_CIPHERTEXT_LEN];
    out[0] = salt;
    for j in 0..PQ1_MESSAGE_WORDS {
        out[1 + j] = c[j];
    }
    out[PQ1_MESSAGE_CIPHERTEXT_LEN - 1] = pq1_mac(k, c) + pq1_mac_mask(k);
    out
}

/// Decrypts a ciphertext from [`pq1_encrypt`]. Returns none unless the ciphertext has the full length, its MAC
/// verifies under `messaging_secret`, and its length word is at most MESSAGE_PLAINTEXT_LEN (fails closed).
pub unconstrained fn pq1_decrypt<let N: u32>(
    ciphertext: BoundedVec<Field, N>,
    messaging_secret: Field,
) -> Option<BoundedVec<Field, PQ1_MESSAGE_PLAINTEXT_LEN>> {
    if ciphertext.len() != PQ1_MESSAGE_CIPHERTEXT_LEN {
        Option::none()
    } else {
        let salt = ciphertext.get(0);
        let k = pq1_message_key(messaging_secret, salt);
        let mut c: [Field; PQ1_MESSAGE_WORDS] = [0; PQ1_MESSAGE_WORDS];
        for j in 0..PQ1_MESSAGE_WORDS {
            c[j] = ciphertext.get(1 + j);
        }
        if pq1_mac(k, c) + pq1_mac_mask(k) != ciphertext.get(PQ1_MESSAGE_CIPHERTEXT_LEN - 1) {
            Option::none()
        } else {
            let len = c[0] - pq1_keystream(k, 0);
            if len.lt((PQ1_MESSAGE_PLAINTEXT_LEN + 1) as Field) {
                let n = len as u32;
                let mut out: BoundedVec<Field, PQ1_MESSAGE_PLAINTEXT_LEN> = BoundedVec::new();
                for j in 0..PQ1_MESSAGE_PLAINTEXT_LEN {
                    if j < n {
                        out.push(c[1 + j] - pq1_keystream(k, 1 + j));
                    }
                }
                Option::some(out)
            } else {
                Option::none()
            }
        }
    }
}

/// H_PQ_CT of an ML-KEM-768 ciphertext in its 36-Field encoding.
pub fn pq1_ciphertext_hash(ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS]) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_CT, ct)
}

/// The handshake's pair secret S.
pub fn pq1_pair_secret(k_lo: Field, k_hi: Field, h_ct: Field, recipient: AztecAddress) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_PAIR, [k_lo, k_hi, h_ct, recipient.to_field()])
}

/// The handshake's messaging secret for `app`.
pub fn pq1_app_secret(s: Field, app: AztecAddress) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_APP, [s, app.to_field()])
}

/// The nullifier the registry pushes when it creates a handshake with pair secret `s`: `H_PQ_HS_NULLIFIER(s)`.
///
/// The recipient knows `K`, so it could replay an honest `(K, ct)` from another sender account and land on the same
/// `s`. The nullifier makes every pair secret usable for one handshake only, so such a replay fails as a duplicate.
pub fn pq1_handshake_nullifier(s: Field) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_HS_NULLIFIER, [s])
}

/// The key of the handshake log masks to `recipient`: `k_m = H_PQ_HS_MASK(recipient)`.
/// Handshake keystream word `i`: the message keystream's construction in its own domain PQ_HS_KS, so handshake masks
/// and message keystreams are separate structurally, not only by key.
pub fn pq1_handshake_keystream(k: Field, i: u32) -> Field {
    let lo = pq1_fr_hash(PQ1_KEY_PQ_HS_KS, [k, (2 * i) as Field]);
    let hi = pq1_fr_hash(PQ1_KEY_PQ_HS_KS, [k, (2 * i + 1) as Field]);
    lo + hi * TWO_POW_128
}

/// The raw tag of handshake log `j` to `recipient`. The registry emits log `j` under
/// `compute_log_tag(raw, DOM_SEP__NON_INTERACTIVE_HANDSHAKE_LOG_TAG)`, so the logs of one handshake have unrelated
/// tags.
pub fn pq1_handshake_raw_tag(recipient: AztecAddress, j: u32) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_HS_TAG, [recipient.to_field(), j as Field])
}

pub fn pq1_handshake_mask_key(recipient: AztecAddress) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_HS_MASK, [recipient.to_field()])
}

/// Mask word `index` of the handshake logs to `recipient`: keystream word `index` under `k_m` (the message
/// keystream's construction in the PQ_HS_KS domain, so masked words are within ~2^-127 of uniform mod r, like message
/// ciphertext words).
pub fn pq1_handshake_mask(recipient: AztecAddress, index: u32) -> Field {
    pq1_handshake_keystream(pq1_handshake_mask_key(recipient), index)
}

/// The masked payloads of the handshake logs: log `j` carries `[j, H_ct, ct_{13j}..ct_{13j+12}]` (zero-padded),
/// every word `i` plus [`pq1_handshake_mask`]`(recipient, 15j + i)`. Only a party that knows the recipient's address
/// can tell them from other logs, as with a log encrypted to the address.
pub fn pq1_handshake_log_payloads(
    recipient: AztecAddress,
    h_ct: Field,
    ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
) -> [[Field; PQ1_HANDSHAKE_LOG_LEN]; PQ1_HANDSHAKE_LOGS] {
    let mask_key = pq1_handshake_mask_key(recipient);
    let mut out = [[0; PQ1_HANDSHAKE_LOG_LEN]; PQ1_HANDSHAKE_LOGS];
    for j in 0..PQ1_HANDSHAKE_LOGS {
        let mut payload: [Field; PQ1_HANDSHAKE_LOG_LEN] = [0; PQ1_HANDSHAKE_LOG_LEN];
        payload[0] = j as Field;
        payload[1] = h_ct;
        for i in 0..PQ1_HANDSHAKE_LOG_DATA {
            let k = PQ1_HANDSHAKE_LOG_DATA * j + i;
            if k < MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS {
                payload[2 + i] = ct[k];
            }
        }
        for i in 0..PQ1_HANDSHAKE_LOG_LEN {
            out[j][i] = payload[i] + pq1_handshake_keystream(mask_key, PQ1_HANDSHAKE_LOG_LEN * j + i);
        }
    }
    out
}

/// Unmasks a handshake log payload for `recipient`. Returns `(j, [j, H_ct, chunk..])` for the `j` whose mask turns
/// word 0 into `j`, or none if no `j` does (not a handshake log to `recipient`).
pub unconstrained fn pq1_unmask_handshake_log<let N: u32>(
    recipient: AztecAddress,
    masked: BoundedVec<Field, N>,
) -> Option<(u32, [Field; PQ1_HANDSHAKE_LOG_LEN])> {
    let mut result = Option::none();
    let mask_key = pq1_handshake_mask_key(recipient);
    if masked.len() == PQ1_HANDSHAKE_LOG_LEN {
        for j in 0..PQ1_HANDSHAKE_LOGS {
            if result.is_none() {
                let base = PQ1_HANDSHAKE_LOG_LEN * j;
                if masked.get(0) - pq1_handshake_keystream(mask_key, base) == j as Field {
                    let mut payload = [0; PQ1_HANDSHAKE_LOG_LEN];
                    for i in 0..PQ1_HANDSHAKE_LOG_LEN {
                        payload[i] = masked.get(i) - pq1_handshake_keystream(mask_key, base + i);
                    }
                    result = Option::some((j, payload));
                }
            }
        }
    }
    result
}

/// 2^248: every ciphertext Field but the last holds a full 31-byte chunk.
global TWO_POW_248: Field = 0x100000000000000000000000000000000000000000000000000000000000000;

/// 2^224: the last ciphertext Field holds the ciphertext's 3 trailing bytes at the top of its 31-byte chunk.
global TWO_POW_224: Field = 0x100000000000000000000000000000000000000000000000000000000;

/// Constrains `ct` to be the canonical 31-byte chunk encoding of a 1088-byte ML-KEM-768 ciphertext: the first 35
/// Fields below 2^248 and the last one `x * 2^224` with `x < 2^24`.
pub fn pq1_assert_canonical_ciphertext(ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS]) {
    for i in 0..MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1 {
        ct[i].assert_max_bit_size::<248>();
    }
    let last = ct[MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1];
    // Safety: `tail` is constrained below to be the 24-bit value whose shift by 224 bits is `last`.
    let tail = unsafe { ciphertext_tail(last) };
    tail.assert_max_bit_size::<24>();
    assert(last == tail * TWO_POW_224, "non-canonical ML-KEM-768 ciphertext encoding");
}

/// Whether `ct` is the canonical chunk encoding [`pq1_assert_canonical_ciphertext`] constrains.
pub unconstrained fn pq1_is_canonical_ciphertext(ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS]) -> bool {
    let mut ok = true;
    for i in 0..MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1 {
        ok &= ct[i].lt(TWO_POW_248);
    }
    let last = ct[MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1];
    let tail = ciphertext_tail(last);
    ok & tail.lt(0x1000000) & (last == tail * TWO_POW_224)
}

unconstrained fn ciphertext_tail(last: Field) -> Field {
    let bytes: [u8; 32] = last.to_be_bytes();
    (bytes[1] as Field) * 0x10000 + (bytes[2] as Field) * 0x100 + (bytes[3] as Field)
}

/// The result of the PXE's ML-KEM-768 encapsulation: the shared key's two 16-byte LE halves and the ciphertext.
pub struct Pq1Encapsulation {
    pub k_lo: Field,
    pub k_hi: Field,
    pub ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
}

#[oracle(aztec_prv_pq1frMlkemEncapsulate)]
unconstrained fn mlkem_encapsulate_oracle(recipient: AztecAddress) -> [Field; 2 + MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS] {}

/// ML-KEM-768.Encaps to `recipient`'s post-quantum public key with fresh PXE randomness.
///
/// The PXE reads the key from the
/// [`PostQuantumPublicKeyRegistry`](crate::keys::post_quantum::registry::get_post_quantum_public_key), checks it
/// against the recipient's address (`ivpk_m_hash = T253(SHA3-256(ek))`), and fails if `recipient` has not registered
/// a key or the key does not match. Unconstrained: nothing proves the result is an encapsulation to that key, so a
/// dishonest sender can make its own messages undiscoverable; see `DeliveryMessagingSecret::constrain`.
pub unconstrained fn pq1_mlkem_encapsulate(recipient: AztecAddress) -> Pq1Encapsulation {
    let r = mlkem_encapsulate_oracle(recipient);
    let mut ct = [0; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS];
    for i in 0..MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS {
        ct[i] = r[2 + i];
    }
    Pq1Encapsulation { k_lo: r[0], k_hi: r[1], ct }
}

#[oracle(aztec_utl_pq1frHandshakeSecret)]
unconstrained fn handshake_secret_oracle(
    recipient: AztecAddress,
    h_ct: Field,
    ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
    contract_address: AztecAddress,
) -> Option<Field> {}

/// The recipient side of a handshake: the PXE decapsulates `ct` with the recipient's ML-KEM key and returns
/// `H_PQ_APP(H_PQ_PAIR(K, H_ct, recipient), contract_address)`, or none when it does not hold the recipient's keys.
pub unconstrained fn pq1_handshake_app_secret(
    recipient: AztecAddress,
    h_ct: Field,
    ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
    contract_address: AztecAddress,
) -> Option<Field> {
    handshake_secret_oracle(recipient, h_ct, ct, contract_address)
}

mod test {
    use super::{
        MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS, pq1_app_secret, pq1_assert_canonical_ciphertext, pq1_ciphertext_hash,
        pq1_decrypt, pq1_encrypt_with_salt, pq1_handshake_log_payloads, pq1_handshake_mask, pq1_handshake_mask_key,
        pq1_handshake_raw_tag,
        pq1_handshake_nullifier, pq1_is_canonical_ciphertext, pq1_keystream, pq1_mac_mask, pq1_message_key,
        pq1_pair_secret, pq1_unmask_handshake_log,
        PQ1_HANDSHAKE_LOGS, PQ1_MESSAGE_CIPHERTEXT_LEN, TWO_POW_248,
    };
    use crate::protocol::{address::AztecAddress, traits::FromField};

    // Vectors from leanVM-bake aztec_tx/pqnotes_fr.py (docs/integration/pq1fr-notes.vectors.json).
    // VECTORS-BEGIN
    #[test]
    fn handshake_matches_reference() {
        let ct = [0x00695a60d9c79f08343ed9ff5802582063c2ca3a648e543d924affbb39ef4de6, 0x0056591f0d7689e6626be7ea7fedaf134e2c27c6797c73a5edaf16808f141c8a, 0x00fcf31614e8ab665379573e4d0a2037cbf776048167ba53576001a2596402cf, 0x0024b5d45362bc893ceaef3599f76b10812e626002e66db5c5b0f2b9a7080e32, 0x00db68dcc8d04c24f8461a58bb7e47efe670d740ad8af9820033845ef5f880f2, 0x006f0e00adb2abef876f5270477ebbb02de6787ce72ca8785fb181f46c3ff7ae, 0x003787c25c68ccceefb3551875b9d77c4d439b6050eb382aacf9e744227e8c46, 0x00e0a9a55838ea7034f5b4bcb61f1023a80186e795f4b3d8ae93988994224fa2, 0x00d83e21711670da01e2b3e272f81616c0bc88cc46f641d16e0d0c0924cf4a4a, 0x005c1a9128c226d4918aa39bef94199dfffa33876ef0bfa0d9560d25f5ba0806, 0x008d5271f32d2f9d88bcf53c7dcf811a8d5efe617f5e05700d3478d3cb793252, 0x008d1bceb240198a4cf8752caea3d387f00759a1356b7a5bf1838d26c3573e92, 0x00e69f0f57c06e8c25459eb83e12cdd75f541a81ce710eafce2984783f30e37b, 0x00327ff93b72297c6cd8c78c185ad53864952069d7d6c3bc633ae5e1a5925855, 0x00df0b7e714bbde245f68822e0950c23c96d6111753a6ed0c46cce437f53b6bb, 0x00708c1a3e25979733198d9879e3237e769471f922e579f37cfd641d29bdcfdb, 0x00aa81edae09aeb046366e0376d04282d17778a8d54774e8c9be3c822b1e90cd, 0x008895abc1db8951b7687f63fee50ec43faf23730b15189e7c982b22d896a972, 0x00da3c2ee529bb5fe63630c9c2ddfb9d1e4263a3d49af2832053d97efa2bd178, 0x002f25d7b864d6fb3708bfb9d4bc6c2cc6458d4f1459995db387e8b503825a44, 0x0096c735252aa630a1bcaa7a2674727396dcaf67030b53473951651dc26c2247, 0x006bfd11d33206af0ff035ed035e34716c905e8ddf043a4cdae145238d8f612d, 0x00bcb75e879653bb9e2657dab58b944ff34f977fe15ce907f6814a5f92338774, 0x00e6f2ab5257d24917decdd158c6d4594189f42a9b7fa9159a8af6aa825ba904, 0x00654e08c894901298ffb27239ddea8283dd45b876036c0aecf03583ba444529, 0x00757444c857fff6e4f8ed48f8a180adea54979a678f16dc6ac8edcc8e72ed08, 0x00e96082f0ff4520dc635d4a846a3026fd86a48b1297e0cdfc06008793e783bd, 0x00e1c3fc6a71871e66b1feb560495817aabbdc59f0149f3e76add9b5bd6ce347, 0x0034de7593ed607efb84c6e732960c744c908a9cb8947375a55b55fa2f0cd674, 0x002b75c10f65522d3844bed9b05bd441bbbea17cfbabdaef9847a0edd9c8329a, 0x00762e34e5396014d88b4d344f250aaddefd917bb2120d1169c79cb09f59bad2, 0x001850752c1099fff98b71bcdaab76f7063323e78faa521cd243f74ddc7f7775, 0x00aa79960622e13580a6831e69bb7f2321d141d35da88317719078d4db319f30, 0x008594c26836503f62362c40005022937c1298a928c040879661349a7b5362d0, 0x00a75f2893b97a2600d5337239a70a6b64a457e6dfd5c74d462e7e790bb9ef3c, 0x00ee146100000000000000000000000000000000000000000000000000000000];
        let h_ct = pq1_ciphertext_hash(ct);
        assert_eq(h_ct, 0x19b0fade3d0bd6d3f98fc725cb1457e679b9c5c0dda6069d5cc5761bae67e987);
        let recipient = AztecAddress::from_field(0x0f1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201);
        let s = pq1_pair_secret(0x000000000000000000000000000000006d74068d7c6fe796390ee7ff89d0dd9c, 0x00000000000000000000000000000000a1ae84301c0ebbf2fcc07b65e8074df3, h_ct, recipient);
        assert_eq(s, 0x1f19ff29cc218be41bc4d3141d120d1cd5c1f9486bc58ff48c1b26914537b63d);
        assert_eq(pq1_app_secret(s, AztecAddress::from_field(0x0a5c3b1e0d2c4f6a8b9e0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f)), 0x15c9288d05f8b63bdc46ff7d50edc231d8d9615a90d607911d71fafb1f8a91a5);
    }

    #[test]
    unconstrained fn message_matches_reference() {
        let secret = 0x15c9288d05f8b63bdc46ff7d50edc231d8d9615a90d607911d71fafb1f8a91a5;
        let salt = 0x1b6f9c0e2d4a8f7e6d5c4b3a29180716f5e4d3c2b1a09f8e7d6c5b4a39281706;
        let pt = [0x0000000000000000000000000000000000000000000000000000000000070001, 0x0f1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201, 0x0000000000000000000000000000000000000000000000000000000000000005, 0x2f0e9a4c8d7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a19, 0x0000000000000000000000000000000000000000000000000000000000000064];
        let k = pq1_message_key(secret, salt);
        assert_eq(k, 0x197276f989add104ad313f5438d321523049d38e090a6dd9d8f7e97e442bb143);
        assert_eq(pq1_keystream(k, 0), 0x2dc369bb1b66850d903b6aa2d1c6a669cd23273773ba0d00b4ae1ef539d37fab);
        assert_eq(pq1_keystream(k, 1), 0x2bab2b59374f08e0eb4c6d7d1b38f70b7617608653a8fd9d432ae7f66d01b46c);
        assert_eq(pq1_mac_mask(k), 0x25d7fa7286124403c75083520db4a9a19dbad8c28f354dc56540d250c0c7012b);
        assert_eq(pq1_keystream(k, 2), 0x2b5bf8be77d91d2930e3cb7be7a515fe886505803c8670a9013c4454b44c6c9b);
        let ct = pq1_encrypt_with_salt(pt, secret, salt);
        let expected = [0x1b6f9c0e2d4a8f7e6d5c4b3a29180716f5e4d3c2b1a09f8e7d6c5b4a39281706, 0x2dc369bb1b66850d903b6aa2d1c6a669cd23273773ba0d00b4ae1ef539d37fb0, 0x2bab2b59374f08e0eb4c6d7d1b38f70b7617608653a8fd9d432ae7f66d08b46d, 0x0a16c868b2c2971890aa9bda7a36cfb270402b44ced80a20c56154c5c84f6e9b, 0x261777b836894fd0946cf99b57248762b33d86663d9644e1d633d3192659ed2e, 0x16b8119eb79a7aacbf04b4c5566790b6363c31d356dea6954caa2362da4ad11f, 0x202ba574e7ada0914cf5527362b1bf5da90dcea32ca52fe99cf7fff6e5e4603a, 0x304913e12359c6c50e270892d32cba0d60b2f369c3ee34f5c53037b2393ea1cb, 0x2c7141cef1a7e6bff1cc63da10fed7b3abd0e8b2d49dd536cfee85077b0975f1, 0x1265c1d905d0457a6965e42a0da03071fab7b02e4112e4d211c42279f0d1a4d9, 0x1a4d2bf2abf0ba4fdee612dc2b92efcc2ee5003021ce1d2f85fa5eccacc9aca1, 0x0c401e0a48e995bed34717cd74c972f440fb822204e6cabf786b9624cfa3c469, 0x14f66379c81d544e9eb1704f92d8bd24d02ae0b9e9a6378a1177ab18cc4a6915, 0x00dcde21703f599fc18f2826f3eabda11e7c42183eb7658d8d9f1fad1e1003f5, 0x0c75f57a387297593f9d291910fb46bfa159f5cf51e33e17c54095bacadf8b4c];
        assert_eq(ct, expected);
        let dec = pq1_decrypt(BoundedVec::<Field, PQ1_MESSAGE_CIPHERTEXT_LEN>::from_array(ct), secret).unwrap();
        assert_eq(dec.len(), 5);
        for i in 0..5 {
            assert_eq(dec.get(i), pt[i]);
        }
        let full = [0x0000000000000000000000000000000000000000000000000000000000000001, 0x0000000000000000000000000000000000000000000000000000000000000002, 0x0000000000000000000000000000000000000000000000000000000000000003, 0x0000000000000000000000000000000000000000000000000000000000000004, 0x0000000000000000000000000000000000000000000000000000000000000005, 0x0000000000000000000000000000000000000000000000000000000000000006, 0x0000000000000000000000000000000000000000000000000000000000000007, 0x0000000000000000000000000000000000000000000000000000000000000008, 0x0000000000000000000000000000000000000000000000000000000000000009, 0x000000000000000000000000000000000000000000000000000000000000000a, 0x000000000000000000000000000000000000000000000000000000000000000b, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000];
        let expected_full = [0x0000000000000000000000000000000000000000000000000000000000000009, 0x2a4581a5657410bbe61dce659d3bf1dcb17143f77ef74f031dc87b5b6a91fbb4, 0x28ed5021ed3e0020287ab86cd20c8f29ab85e11ea33b83037f5f6d70a8d0e277, 0x06e416dfdfb7f6a09c58b81b58e6d5c3039d494ba862d1d6abdc72501ea979a6, 0x0504a1c3632c55364a5533cdfaceade2236785708c9fa225b09f959298c69e59, 0x25dc39a73ee93e738e4f0b6ffaff4ea338c6a2b9e8cfac80cef450a48f2614e8, 0x2390b6fd12ba7f3e1d0ff913c7cad0b9aa7e4ec00b637640b8091bf9a7ea9d9d, 0x14ae99dc6a56cb8f176c9ac66ede2492349fbb545ea3ae6c94daff5ae9ec9059, 0x137f2df48f65148b20ef8c80aa89158abefb41f46c8fcabea3550f62ebaa19a8, 0x1f7a35388e8d0b4b368889361a580008774d45918133272fa43e854254794e0a, 0x0d8b2327782b2bced61f53577200fb06ea046cf50d9c28048778efef6548b042, 0x0734ba96e153b1cdd67a2a7e736f3bd32f0ac6821d065f657f325963be8a1af3, 0x2d5614437af934da71323f5304307b0f76eda664c07f2c03c2270c9a697910d7, 0x0c86d3f0924cda0a539ba7fd9a95014ca842c995fb4a79194f714aa19ef1b647, 0x0ab1c8409462f55c9261fcaf1d71963f6b02a89c6e1005351f33d0867807c976];
        assert_eq(pq1_encrypt_with_salt(full, 7, 9), expected_full);
        let empty: [Field; 0] = [];
        let expected_empty = [0x0000000000000000000000000000000000000000000000000000000000000009, 0x2a4581a5657410bbe61dce659d3bf1dcb17143f77ef74f031dc87b5b6a91fba8, 0x28ed5021ed3e0020287ab86cd20c8f29ab85e11ea33b83037f5f6d70a8d0e276, 0x06e416dfdfb7f6a09c58b81b58e6d5c3039d494ba862d1d6abdc72501ea979a4, 0x0504a1c3632c55364a5533cdfaceade2236785708c9fa225b09f959298c69e56, 0x25dc39a73ee93e738e4f0b6ffaff4ea338c6a2b9e8cfac80cef450a48f2614e4, 0x2390b6fd12ba7f3e1d0ff913c7cad0b9aa7e4ec00b637640b8091bf9a7ea9d98, 0x14ae99dc6a56cb8f176c9ac66ede2492349fbb545ea3ae6c94daff5ae9ec9053, 0x137f2df48f65148b20ef8c80aa89158abefb41f46c8fcabea3550f62ebaa19a1, 0x1f7a35388e8d0b4b368889361a580008774d45918133272fa43e854254794e02, 0x0d8b2327782b2bced61f53577200fb06ea046cf50d9c28048778efef6548b039, 0x0734ba96e153b1cdd67a2a7e736f3bd32f0ac6821d065f657f325963be8a1ae9, 0x2d5614437af934da71323f5304307b0f76eda664c07f2c03c2270c9a697910cc, 0x0c86d3f0924cda0a539ba7fd9a95014ca842c995fb4a79194f714aa19ef1b648, 0x10e1e0950feab5274398ccb824afe0c5c95996421ef3be689785e33c1f29754b];
        assert_eq(pq1_encrypt_with_salt(empty, 7, 9), expected_empty);
    }

    #[test]
    unconstrained fn decryption_fails_closed() {
        let secret = 0x15c9288d05f8b63bdc46ff7d50edc231d8d9615a90d607911d71fafb1f8a91a5;
        let ct = [0x1b6f9c0e2d4a8f7e6d5c4b3a29180716f5e4d3c2b1a09f8e7d6c5b4a39281706, 0x2dc369bb1b66850d903b6aa2d1c6a669cd23273773ba0d00b4ae1ef539d37fb0, 0x2bab2b59374f08e0eb4c6d7d1b38f70b7617608653a8fd9d432ae7f66d08b46d, 0x0a16c868b2c2971890aa9bda7a36cfb270402b44ced80a20c56154c5c84f6e9b, 0x261777b836894fd0946cf99b57248762b33d86663d9644e1d633d3192659ed2e, 0x16b8119eb79a7aacbf04b4c5566790b6363c31d356dea6954caa2362da4ad11f, 0x202ba574e7ada0914cf5527362b1bf5da90dcea32ca52fe99cf7fff6e5e4603a, 0x304913e12359c6c50e270892d32cba0d60b2f369c3ee34f5c53037b2393ea1cb, 0x2c7141cef1a7e6bff1cc63da10fed7b3abd0e8b2d49dd536cfee85077b0975f1, 0x1265c1d905d0457a6965e42a0da03071fab7b02e4112e4d211c42279f0d1a4d9, 0x1a4d2bf2abf0ba4fdee612dc2b92efcc2ee5003021ce1d2f85fa5eccacc9aca1, 0x0c401e0a48e995bed34717cd74c972f440fb822204e6cabf786b9624cfa3c469, 0x14f66379c81d544e9eb1704f92d8bd24d02ae0b9e9a6378a1177ab18cc4a6915, 0x00dcde21703f599fc18f2826f3eabda11e7c42183eb7658d8d9f1fad1e1003f5, 0x0c75f57a387297593f9d291910fb46bfa159f5cf51e33e17c54095bacadf8b4c];
        let bv = |c: [Field; PQ1_MESSAGE_CIPHERTEXT_LEN]| BoundedVec::<Field, PQ1_MESSAGE_CIPHERTEXT_LEN>::from_array(c);
        assert(pq1_decrypt(bv(ct), secret).is_some());
        assert(pq1_decrypt(bv(ct), secret + 1).is_none());
        let mut bad = ct;
        bad[3] += 1;
        assert(pq1_decrypt(bv(bad), secret).is_none());
        let mut bad_mac = ct;
        bad_mac[14] += 1;
        assert(pq1_decrypt(bv(bad_mac), secret).is_none());
        let mut unmasked_mac = ct;
        unmasked_mac[14] = 0x1702497a9391f37f309ceb7d84c7f57b2bd305553c6760e3a3e1b8fdfa188a22;
        assert(pq1_decrypt(bv(unmasked_mac), secret).is_none());
        let mut bad_salt = ct;
        bad_salt[0] += 1;
        assert(pq1_decrypt(bv(bad_salt), secret).is_none());
        let mut short: BoundedVec<Field, 16> = BoundedVec::new();
        short.push(ct[0]);
        assert(pq1_decrypt(short, secret).is_none());
    }

    global HS_CT: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS] = [0x00695a60d9c79f08343ed9ff5802582063c2ca3a648e543d924affbb39ef4de6, 0x0056591f0d7689e6626be7ea7fedaf134e2c27c6797c73a5edaf16808f141c8a, 0x00fcf31614e8ab665379573e4d0a2037cbf776048167ba53576001a2596402cf, 0x0024b5d45362bc893ceaef3599f76b10812e626002e66db5c5b0f2b9a7080e32, 0x00db68dcc8d04c24f8461a58bb7e47efe670d740ad8af9820033845ef5f880f2, 0x006f0e00adb2abef876f5270477ebbb02de6787ce72ca8785fb181f46c3ff7ae, 0x003787c25c68ccceefb3551875b9d77c4d439b6050eb382aacf9e744227e8c46, 0x00e0a9a55838ea7034f5b4bcb61f1023a80186e795f4b3d8ae93988994224fa2, 0x00d83e21711670da01e2b3e272f81616c0bc88cc46f641d16e0d0c0924cf4a4a, 0x005c1a9128c226d4918aa39bef94199dfffa33876ef0bfa0d9560d25f5ba0806, 0x008d5271f32d2f9d88bcf53c7dcf811a8d5efe617f5e05700d3478d3cb793252, 0x008d1bceb240198a4cf8752caea3d387f00759a1356b7a5bf1838d26c3573e92, 0x00e69f0f57c06e8c25459eb83e12cdd75f541a81ce710eafce2984783f30e37b, 0x00327ff93b72297c6cd8c78c185ad53864952069d7d6c3bc633ae5e1a5925855, 0x00df0b7e714bbde245f68822e0950c23c96d6111753a6ed0c46cce437f53b6bb, 0x00708c1a3e25979733198d9879e3237e769471f922e579f37cfd641d29bdcfdb, 0x00aa81edae09aeb046366e0376d04282d17778a8d54774e8c9be3c822b1e90cd, 0x008895abc1db8951b7687f63fee50ec43faf23730b15189e7c982b22d896a972, 0x00da3c2ee529bb5fe63630c9c2ddfb9d1e4263a3d49af2832053d97efa2bd178, 0x002f25d7b864d6fb3708bfb9d4bc6c2cc6458d4f1459995db387e8b503825a44, 0x0096c735252aa630a1bcaa7a2674727396dcaf67030b53473951651dc26c2247, 0x006bfd11d33206af0ff035ed035e34716c905e8ddf043a4cdae145238d8f612d, 0x00bcb75e879653bb9e2657dab58b944ff34f977fe15ce907f6814a5f92338774, 0x00e6f2ab5257d24917decdd158c6d4594189f42a9b7fa9159a8af6aa825ba904, 0x00654e08c894901298ffb27239ddea8283dd45b876036c0aecf03583ba444529, 0x00757444c857fff6e4f8ed48f8a180adea54979a678f16dc6ac8edcc8e72ed08, 0x00e96082f0ff4520dc635d4a846a3026fd86a48b1297e0cdfc06008793e783bd, 0x00e1c3fc6a71871e66b1feb560495817aabbdc59f0149f3e76add9b5bd6ce347, 0x0034de7593ed607efb84c6e732960c744c908a9cb8947375a55b55fa2f0cd674, 0x002b75c10f65522d3844bed9b05bd441bbbea17cfbabdaef9847a0edd9c8329a, 0x00762e34e5396014d88b4d344f250aaddefd917bb2120d1169c79cb09f59bad2, 0x001850752c1099fff98b71bcdaab76f7063323e78faa521cd243f74ddc7f7775, 0x00aa79960622e13580a6831e69bb7f2321d141d35da88317719078d4db319f30, 0x008594c26836503f62362c40005022937c1298a928c040879661349a7b5362d0, 0x00a75f2893b97a2600d5337239a70a6b64a457e6dfd5c74d462e7e790bb9ef3c, 0x00ee146100000000000000000000000000000000000000000000000000000000];
    global HS_RECIPIENT: Field = 0x0f1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201;

    #[test]
    unconstrained fn handshake_logs_match_reference() {
        let recipient = AztecAddress::from_field(HS_RECIPIENT);
        assert_eq(pq1_handshake_nullifier(0x1f19ff29cc218be41bc4d3141d120d1cd5c1f9486bc58ff48c1b26914537b63d), 0x0223ea1c8e7dd3bfbfc60740847eb0c8ebb66381adfaafd597f3d8427bc26e20);
        assert_eq(pq1_handshake_mask_key(recipient), 0x1c8c5e7a4aefcce548dccf16cc712d4bc9b79e0110111d28023dc1d4aec1ae13);
        assert_eq(pq1_handshake_mask(recipient, 0), 0x2effd36d1d8c002741c3c489081546b89dca107f37fe7b4202551562580decbc);
        assert_eq(pq1_handshake_mask(recipient, 44), 0x08d17d781f56041909964fc15057c476be4d48f50c8b2df3412757e7f637ee65);
        assert_eq(pq1_handshake_raw_tag(recipient, 0), 0x041874b40cceaf1e5b18a8e6967cf80192cb60b50b97fe293d1cc43723af814a);
        assert_eq(pq1_handshake_raw_tag(recipient, 1), 0x0194f25d886f9d5b7aa2077d25656e2a187e58541a8a7cc1524b4c43dab51771);
        assert_eq(pq1_handshake_raw_tag(recipient, 2), 0x0a3797660dc1b2e489c6df167c305842b8b5eaf26fb00b0dbed7c800096d618b);
        let h_ct = pq1_ciphertext_hash(HS_CT);
        let logs = pq1_handshake_log_payloads(recipient, h_ct, HS_CT);
        assert_eq(logs, [[0x2effd36d1d8c002741c3c489081546b89dca107f37fe7b4202551562580decbc, 0x20eabd5a339a8f411955d5047f955cfbcb156df1a48f9a9a0332b5b0155c468f, 0x0770b80f50828c4cc89d23ec5b078980969e44330c49af87105108566b43c4e1, 0x026985020e06e2502c15c1f41df3cfb7267b17d143e6938d2e872b694208cbe0, 0x2c30e5f7dcf1c429c3816fe8f9840be0d655e55d9d2ee43cebbc695207453198, 0x2bc517c95497376dcd4decbe7f7e5f5121bf743b0b3b75573efbbc8cf0a8ad95, 0x1bcf8dd4307967e804d6ed8c04959e28a54c8428222656389658d6d90b92e393, 0x085dc5c6814dc31a40aca06acf74635f95e932e0d51433d00a1b85aa3a5be0d8, 0x08df884ac0cf31e05364a944f803c354daaac707f3589c0b87b752ad2c1e888f, 0x12418c124bd0ca009a759776f8df7f28acdb1bd5654744f7fc92034f0f26cea6, 0x003dff30b79a3b5c0d57d47584d01f604e2689be5ac56853d0ffff0e5a98ce5e, 0x0919115450e90faf4c2aa20d7c11dbb6d9f3a5a651261947d4d4c0552fa1e5c5, 0x1698576b449bf54b5ee850aea1048d27ae57728c8052b3a3a316c971eb77c2f0, 0x1237e88d2357d8f86c52290e5c40c73ecd3d2d621c171405806216a16f07ab18, 0x0d553a07c37e2a76936c3cc69231c06368728197b47b9781cc90e0f5ec38040c], [0x0e09a15da10affda95a1bd1536ab2427949cbd417199f9be928ea55eff71e495, 0x2ee513a64f42cbd70db065c1e95128f5dbd280b2509a42a3253f373332e36b44, 0x104a1aa9d241d37e37425cad015b8a2f6b46d61207ce7f67501b148d16a7c263, 0x090fd0568ef4d1ed777c4acf9eea4440e8f10d1f53ec2c61b75732e3c47e9b20, 0x2b542ae989eb202e137e3e25c3de291ae00924652c07304f994d5227e09bc51b, 0x1afe679aea0b8feb1f1d41889183b707291ed0a44ad91d57504eb1396bf2387f, 0x119954e485978071328f4eb4b9608f4376bb07f90cbd6b98270c588f3d66cc3f, 0x2602d7efadb1fb7f219533b02c6ab5ba636046cd18821d408889cb97a5812e07, 0x0f8b9fb8d547bc65d3040556e3ce119379b7dcdb04f2ebed77f8c00b037a5f47, 0x2960bbd3cadb273d36f7ab7b6ba29e2fbba294395244a554b3a0889cd4cb598b, 0x2b1f303510cdca4eb0ce06f876a9562e08f11892a26477e118a2bba8b874a0b0, 0x2220687f31bf6d4b1f577e90c6ad14e34ee1c906bdcb25112421d3d48838388c, 0x13808a7f1711bc939addd57e6394a6e2d29c0c255698cab3e63f84f9ec5e308d, 0x29683cac796a25dd38200855817959a0e3c58afe7d5118bf2a184741790246cc, 0x00d78c3cc9255a158ac761d10bf3cfcd0ee745aa8e521168a5d2a328cd798b03], [0x23a172ff25b24ffdc3b3f6f1455b05bb28c82f37a6069145a72dd2b2a7cd2fa8, 0x19674e1a37e962b80e11f2af142f7e434c36f9f41e28835fcd19a58481880000, 0x2c2d72d1a8db50b4ad8ac2b9d5b6963b3e92d3de213cb9dd6cb27b2173943f72, 0x1173d68eef31f54a0451cd27c139a2f14e20a8e3451d6620db12c779f1159c1e, 0x28ac933b8fda8d80dc1ee06047edaca187fd44008413db16d67baf10a119bf42, 0x13ddd5354f062d90a0f79c70c45da1c6bf8c86391e7e6e994922bba1ae608a1e, 0x048150f3099358cfb92b7f6235560588ff127e13fec49f89a616953039c31d2c, 0x013b2bae20189fac44b9b9fd85c13d8a2190c4c347935cefcf6b95ebc3ceaa08, 0x0d6401fad34f1ebcfd00b330f22f8311b4719b99db23846ed7b455c4f0615e04, 0x1989b02f7b5472c1469a7f384e6942018c8bfa604e54ec8601472eacc22d6267, 0x21717464a0b8c3c49e4e2413f2b7746de67247043dfe96e2eab8effde134f457, 0x18809ed5486003a5729417ab44ed1b5128a5e7793342bc0d262f62ff90faf410, 0x0def88d6024ec5dffde0a057b5428e77ff48bd6be7b3eb1d065c4639fe61c0f7, 0x172f354ef7c0e03ef7e9a8624c5110023096278ac7d15e8ccde404e27aaa2755, 0x08d17d781f56041909964fc15057c476be4d48f50c8b2df3412757e7f637ee65]]);
        let bodies = [[0x0000000000000000000000000000000000000000000000000000000000000000, 0x19b0fade3d0bd6d3f98fc725cb1457e679b9c5c0dda6069d5cc5761bae67e987, 0x00695a60d9c79f08343ed9ff5802582063c2ca3a648e543d924affbb39ef4de6, 0x0056591f0d7689e6626be7ea7fedaf134e2c27c6797c73a5edaf16808f141c8a, 0x00fcf31614e8ab665379573e4d0a2037cbf776048167ba53576001a2596402cf, 0x0024b5d45362bc893ceaef3599f76b10812e626002e66db5c5b0f2b9a7080e32, 0x00db68dcc8d04c24f8461a58bb7e47efe670d740ad8af9820033845ef5f880f2, 0x006f0e00adb2abef876f5270477ebbb02de6787ce72ca8785fb181f46c3ff7ae, 0x003787c25c68ccceefb3551875b9d77c4d439b6050eb382aacf9e744227e8c46, 0x00e0a9a55838ea7034f5b4bcb61f1023a80186e795f4b3d8ae93988994224fa2, 0x00d83e21711670da01e2b3e272f81616c0bc88cc46f641d16e0d0c0924cf4a4a, 0x005c1a9128c226d4918aa39bef94199dfffa33876ef0bfa0d9560d25f5ba0806, 0x008d5271f32d2f9d88bcf53c7dcf811a8d5efe617f5e05700d3478d3cb793252, 0x008d1bceb240198a4cf8752caea3d387f00759a1356b7a5bf1838d26c3573e92, 0x00e69f0f57c06e8c25459eb83e12cdd75f541a81ce710eafce2984783f30e37b], [0x0000000000000000000000000000000000000000000000000000000000000001, 0x19b0fade3d0bd6d3f98fc725cb1457e679b9c5c0dda6069d5cc5761bae67e987, 0x00327ff93b72297c6cd8c78c185ad53864952069d7d6c3bc633ae5e1a5925855, 0x00df0b7e714bbde245f68822e0950c23c96d6111753a6ed0c46cce437f53b6bb, 0x00708c1a3e25979733198d9879e3237e769471f922e579f37cfd641d29bdcfdb, 0x00aa81edae09aeb046366e0376d04282d17778a8d54774e8c9be3c822b1e90cd, 0x008895abc1db8951b7687f63fee50ec43faf23730b15189e7c982b22d896a972, 0x00da3c2ee529bb5fe63630c9c2ddfb9d1e4263a3d49af2832053d97efa2bd178, 0x002f25d7b864d6fb3708bfb9d4bc6c2cc6458d4f1459995db387e8b503825a44, 0x0096c735252aa630a1bcaa7a2674727396dcaf67030b53473951651dc26c2247, 0x006bfd11d33206af0ff035ed035e34716c905e8ddf043a4cdae145238d8f612d, 0x00bcb75e879653bb9e2657dab58b944ff34f977fe15ce907f6814a5f92338774, 0x00e6f2ab5257d24917decdd158c6d4594189f42a9b7fa9159a8af6aa825ba904, 0x00654e08c894901298ffb27239ddea8283dd45b876036c0aecf03583ba444529, 0x00757444c857fff6e4f8ed48f8a180adea54979a678f16dc6ac8edcc8e72ed08], [0x0000000000000000000000000000000000000000000000000000000000000002, 0x19b0fade3d0bd6d3f98fc725cb1457e679b9c5c0dda6069d5cc5761bae67e987, 0x00e96082f0ff4520dc635d4a846a3026fd86a48b1297e0cdfc06008793e783bd, 0x00e1c3fc6a71871e66b1feb560495817aabbdc59f0149f3e76add9b5bd6ce347, 0x0034de7593ed607efb84c6e732960c744c908a9cb8947375a55b55fa2f0cd674, 0x002b75c10f65522d3844bed9b05bd441bbbea17cfbabdaef9847a0edd9c8329a, 0x00762e34e5396014d88b4d344f250aaddefd917bb2120d1169c79cb09f59bad2, 0x001850752c1099fff98b71bcdaab76f7063323e78faa521cd243f74ddc7f7775, 0x00aa79960622e13580a6831e69bb7f2321d141d35da88317719078d4db319f30, 0x008594c26836503f62362c40005022937c1298a928c040879661349a7b5362d0, 0x00a75f2893b97a2600d5337239a70a6b64a457e6dfd5c74d462e7e790bb9ef3c, 0x00ee146100000000000000000000000000000000000000000000000000000000, 0x0000000000000000000000000000000000000000000000000000000000000000, 0x0000000000000000000000000000000000000000000000000000000000000000, 0x0000000000000000000000000000000000000000000000000000000000000000]];
        let other = AztecAddress::from_field(HS_RECIPIENT + 1);
        for j in 0..PQ1_HANDSHAKE_LOGS {
            let (jj, body) = pq1_unmask_handshake_log(recipient, BoundedVec::<Field, 16>::from_array(logs[j])).unwrap();
            assert_eq(jj, j);
            assert_eq(body, bodies[j]);
            assert(pq1_unmask_handshake_log(other, BoundedVec::<Field, 16>::from_array(logs[j])).is_none());
        }
        let mut short: BoundedVec<Field, 16> = BoundedVec::new();
        short.push(logs[0][0]);
        assert(pq1_unmask_handshake_log(recipient, short).is_none());
    }

    #[test]
    unconstrained fn canonical_ciphertext_checks() {
        pq1_assert_canonical_ciphertext(HS_CT);
        assert(pq1_is_canonical_ciphertext(HS_CT));
        let mut tail = HS_CT;
        tail[MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1] += 1;
        assert(!pq1_is_canonical_ciphertext(tail));
        let mut wide = HS_CT;
        wide[0] += TWO_POW_248;
        assert(!pq1_is_canonical_ciphertext(wide));
        let mut top = HS_CT;
        top[MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1] += TWO_POW_248;
        assert(!pq1_is_canonical_ciphertext(top));
    }

    #[test(should_fail_with = "non-canonical ML-KEM-768 ciphertext encoding")]
    fn non_canonical_tail_is_refused() {
        let mut ct = HS_CT;
        ct[MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS - 1] += 1;
        pq1_assert_canonical_ciphertext(ct);
    }

    #[test(should_fail)]
    fn wide_ciphertext_field_is_refused() {
        let mut ct = HS_CT;
        ct[0] += TWO_POW_248;
        pq1_assert_canonical_ciphertext(ct);
    }

    // VECTORS-END
}
