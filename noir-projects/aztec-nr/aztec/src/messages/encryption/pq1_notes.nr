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
//!   mac  = H_PQ_MAC(k, c_0, .., c_12)
//!
//! Handshake (HandshakeRegistry):
//!   (K, ct) = ML-KEM-768.Encaps(ek_recipient)   (PXE oracle; ek read by the PXE from the registry and checked
//!                                                against the recipient's address)
//!   H_ct    = H_PQ_CT(ct as 36 Fields, Aztec's 31-byte chunk encoding, constrained canonical)
//!   S       = H_PQ_PAIR(K_lo, K_hi, H_ct, recipient)
//!   S_app   = H_PQ_APP(S, app)
//!   nullifier H_PQ_HS_NULLIFIER(S); three logs [j, H_ct, ct chunk j] + H_PQ_HS_MASK(recipient, 15j + i)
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
    out[PQ1_MESSAGE_CIPHERTEXT_LEN - 1] = pq1_mac(k, c);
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
        if pq1_mac(k, c) != ciphertext.get(PQ1_MESSAGE_CIPHERTEXT_LEN - 1) {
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

/// Mask word `index` of the handshake logs to `recipient`: `H_PQ_HS_MASK(recipient, index)`.
pub fn pq1_handshake_mask(recipient: AztecAddress, index: u32) -> Field {
    pq1_fr_hash(PQ1_KEY_PQ_HS_MASK, [recipient.to_field(), index as Field])
}

/// The masked payloads of the handshake logs: log `j` carries `[j, H_ct, ct_{13j}..ct_{13j+12}]` (zero-padded),
/// every word `i` plus `H_PQ_HS_MASK(recipient, 15j + i)`. Only a party that knows the recipient's address can tell
/// them from other logs, as with a log encrypted to the address.
pub fn pq1_handshake_log_payloads(
    recipient: AztecAddress,
    h_ct: Field,
    ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
) -> [[Field; PQ1_HANDSHAKE_LOG_LEN]; PQ1_HANDSHAKE_LOGS] {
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
            out[j][i] = payload[i] + pq1_handshake_mask(recipient, PQ1_HANDSHAKE_LOG_LEN * j + i);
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
    if masked.len() == PQ1_HANDSHAKE_LOG_LEN {
        for j in 0..PQ1_HANDSHAKE_LOGS {
            if result.is_none() {
                let base = PQ1_HANDSHAKE_LOG_LEN * j;
                if masked.get(0) - pq1_handshake_mask(recipient, base) == j as Field {
                    let mut payload = [0; PQ1_HANDSHAKE_LOG_LEN];
                    for i in 0..PQ1_HANDSHAKE_LOG_LEN {
                        payload[i] = masked.get(i) - pq1_handshake_mask(recipient, base + i);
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
        pq1_decrypt, pq1_encrypt_with_salt, pq1_handshake_log_payloads, pq1_handshake_mask, pq1_handshake_nullifier,
        pq1_is_canonical_ciphertext, pq1_keystream, pq1_message_key, pq1_pair_secret, pq1_unmask_handshake_log,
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
        assert_eq(pq1_keystream(k, 2), 0x2b5bf8be77d91d2930e3cb7be7a515fe886505803c8670a9013c4454b44c6c9b);
        let ct = pq1_encrypt_with_salt(pt, secret, salt);
        let expected = [0x1b6f9c0e2d4a8f7e6d5c4b3a29180716f5e4d3c2b1a09f8e7d6c5b4a39281706, 0x2dc369bb1b66850d903b6aa2d1c6a669cd23273773ba0d00b4ae1ef539d37fb0, 0x2bab2b59374f08e0eb4c6d7d1b38f70b7617608653a8fd9d432ae7f66d08b46d, 0x0a16c868b2c2971890aa9bda7a36cfb270402b44ced80a20c56154c5c84f6e9b, 0x261777b836894fd0946cf99b57248762b33d86663d9644e1d633d3192659ed2e, 0x16b8119eb79a7aacbf04b4c5566790b6363c31d356dea6954caa2362da4ad11f, 0x202ba574e7ada0914cf5527362b1bf5da90dcea32ca52fe99cf7fff6e5e4603a, 0x304913e12359c6c50e270892d32cba0d60b2f369c3ee34f5c53037b2393ea1cb, 0x2c7141cef1a7e6bff1cc63da10fed7b3abd0e8b2d49dd536cfee85077b0975f1, 0x1265c1d905d0457a6965e42a0da03071fab7b02e4112e4d211c42279f0d1a4d9, 0x1a4d2bf2abf0ba4fdee612dc2b92efcc2ee5003021ce1d2f85fa5eccacc9aca1, 0x0c401e0a48e995bed34717cd74c972f440fb822204e6cabf786b9624cfa3c469, 0x14f66379c81d544e9eb1704f92d8bd24d02ae0b9e9a6378a1177ab18cc4a6915, 0x00dcde21703f599fc18f2826f3eabda11e7c42183eb7658d8d9f1fad1e1003f5, 0x1702497a9391f37f309ceb7d84c7f57b2bd305553c6760e3a3e1b8fdfa188a22];
        assert_eq(ct, expected);
        let dec = pq1_decrypt(BoundedVec::<Field, PQ1_MESSAGE_CIPHERTEXT_LEN>::from_array(ct), secret).unwrap();
        assert_eq(dec.len(), 5);
        for i in 0..5 {
            assert_eq(dec.get(i), pt[i]);
        }
        let full = [0x0000000000000000000000000000000000000000000000000000000000000001, 0x0000000000000000000000000000000000000000000000000000000000000002, 0x0000000000000000000000000000000000000000000000000000000000000003, 0x0000000000000000000000000000000000000000000000000000000000000004, 0x0000000000000000000000000000000000000000000000000000000000000005, 0x0000000000000000000000000000000000000000000000000000000000000006, 0x0000000000000000000000000000000000000000000000000000000000000007, 0x0000000000000000000000000000000000000000000000000000000000000008, 0x0000000000000000000000000000000000000000000000000000000000000009, 0x000000000000000000000000000000000000000000000000000000000000000a, 0x000000000000000000000000000000000000000000000000000000000000000b, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000];
        let expected_full = [0x0000000000000000000000000000000000000000000000000000000000000009, 0x2a4581a5657410bbe61dce659d3bf1dcb17143f77ef74f031dc87b5b6a91fbb4, 0x28ed5021ed3e0020287ab86cd20c8f29ab85e11ea33b83037f5f6d70a8d0e277, 0x06e416dfdfb7f6a09c58b81b58e6d5c3039d494ba862d1d6abdc72501ea979a6, 0x0504a1c3632c55364a5533cdfaceade2236785708c9fa225b09f959298c69e59, 0x25dc39a73ee93e738e4f0b6ffaff4ea338c6a2b9e8cfac80cef450a48f2614e8, 0x2390b6fd12ba7f3e1d0ff913c7cad0b9aa7e4ec00b637640b8091bf9a7ea9d9d, 0x14ae99dc6a56cb8f176c9ac66ede2492349fbb545ea3ae6c94daff5ae9ec9059, 0x137f2df48f65148b20ef8c80aa89158abefb41f46c8fcabea3550f62ebaa19a8, 0x1f7a35388e8d0b4b368889361a580008774d45918133272fa43e854254794e0a, 0x0d8b2327782b2bced61f53577200fb06ea046cf50d9c28048778efef6548b042, 0x0734ba96e153b1cdd67a2a7e736f3bd32f0ac6821d065f657f325963be8a1af3, 0x2d5614437af934da71323f5304307b0f76eda664c07f2c03c2270c9a697910d7, 0x0c86d3f0924cda0a539ba7fd9a95014ca842c995fb4a79194f714aa19ef1b647, 0x13990833d083940008aed5ba86840ccfcc4986fccdf0344efa0aaf1c1d93c57a];
        assert_eq(pq1_encrypt_with_salt(full, 7, 9), expected_full);
        let empty: [Field; 0] = [];
        let expected_empty = [0x0000000000000000000000000000000000000000000000000000000000000009, 0x2a4581a5657410bbe61dce659d3bf1dcb17143f77ef74f031dc87b5b6a91fba8, 0x28ed5021ed3e0020287ab86cd20c8f29ab85e11ea33b83037f5f6d70a8d0e276, 0x06e416dfdfb7f6a09c58b81b58e6d5c3039d494ba862d1d6abdc72501ea979a4, 0x0504a1c3632c55364a5533cdfaceade2236785708c9fa225b09f959298c69e56, 0x25dc39a73ee93e738e4f0b6ffaff4ea338c6a2b9e8cfac80cef450a48f2614e4, 0x2390b6fd12ba7f3e1d0ff913c7cad0b9aa7e4ec00b637640b8091bf9a7ea9d98, 0x14ae99dc6a56cb8f176c9ac66ede2492349fbb545ea3ae6c94daff5ae9ec9053, 0x137f2df48f65148b20ef8c80aa89158abefb41f46c8fcabea3550f62ebaa19a1, 0x1f7a35388e8d0b4b368889361a580008774d45918133272fa43e854254794e02, 0x0d8b2327782b2bced61f53577200fb06ea046cf50d9c28048778efef6548b039, 0x0734ba96e153b1cdd67a2a7e736f3bd32f0ac6821d065f657f325963be8a1ae9, 0x2d5614437af934da71323f5304307b0f76eda664c07f2c03c2270c9a697910cc, 0x0c86d3f0924cda0a539ba7fd9a95014ca842c995fb4a79194f714aa19ef1b648, 0x19c920884c0b53cab9e5a5c38dc257562aa074a27ed3ed82725cc1d1c4b5714f];
        assert_eq(pq1_encrypt_with_salt(empty, 7, 9), expected_empty);
    }

    #[test]
    unconstrained fn decryption_fails_closed() {
        let secret = 0x15c9288d05f8b63bdc46ff7d50edc231d8d9615a90d607911d71fafb1f8a91a5;
        let ct = [0x1b6f9c0e2d4a8f7e6d5c4b3a29180716f5e4d3c2b1a09f8e7d6c5b4a39281706, 0x2dc369bb1b66850d903b6aa2d1c6a669cd23273773ba0d00b4ae1ef539d37fb0, 0x2bab2b59374f08e0eb4c6d7d1b38f70b7617608653a8fd9d432ae7f66d08b46d, 0x0a16c868b2c2971890aa9bda7a36cfb270402b44ced80a20c56154c5c84f6e9b, 0x261777b836894fd0946cf99b57248762b33d86663d9644e1d633d3192659ed2e, 0x16b8119eb79a7aacbf04b4c5566790b6363c31d356dea6954caa2362da4ad11f, 0x202ba574e7ada0914cf5527362b1bf5da90dcea32ca52fe99cf7fff6e5e4603a, 0x304913e12359c6c50e270892d32cba0d60b2f369c3ee34f5c53037b2393ea1cb, 0x2c7141cef1a7e6bff1cc63da10fed7b3abd0e8b2d49dd536cfee85077b0975f1, 0x1265c1d905d0457a6965e42a0da03071fab7b02e4112e4d211c42279f0d1a4d9, 0x1a4d2bf2abf0ba4fdee612dc2b92efcc2ee5003021ce1d2f85fa5eccacc9aca1, 0x0c401e0a48e995bed34717cd74c972f440fb822204e6cabf786b9624cfa3c469, 0x14f66379c81d544e9eb1704f92d8bd24d02ae0b9e9a6378a1177ab18cc4a6915, 0x00dcde21703f599fc18f2826f3eabda11e7c42183eb7658d8d9f1fad1e1003f5, 0x1702497a9391f37f309ceb7d84c7f57b2bd305553c6760e3a3e1b8fdfa188a22];
        let bv = |c: [Field; PQ1_MESSAGE_CIPHERTEXT_LEN]| BoundedVec::<Field, PQ1_MESSAGE_CIPHERTEXT_LEN>::from_array(c);
        assert(pq1_decrypt(bv(ct), secret).is_some());
        assert(pq1_decrypt(bv(ct), secret + 1).is_none());
        let mut bad = ct;
        bad[3] += 1;
        assert(pq1_decrypt(bv(bad), secret).is_none());
        let mut bad_mac = ct;
        bad_mac[14] += 1;
        assert(pq1_decrypt(bv(bad_mac), secret).is_none());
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
        assert_eq(pq1_handshake_mask(recipient, 0), 0x127f3d54336c2362ff9a3b41f2be7ca6b86ff7c82e01a872b660d1e362411361);
        assert_eq(pq1_handshake_mask(recipient, 44), 0x135a831b2e48f5d01f9575172e678b2770035d887903df1bff5d37609f10d59e);
        let h_ct = pq1_ciphertext_hash(HS_CT);
        let logs = pq1_handshake_log_payloads(recipient, h_ct, HS_CT);
        assert_eq(logs, [[0x127f3d54336c2362ff9a3b41f2be7ca6b86ff7c82e01a872b660d1e362411361, 0x1ffeae3c102fbfb90b6a45197fecf657e5c62d2502268c88844bfd5a20545c00, 0x1a79afc61f4a296254e2db4aba8d19afdad7c41a26ea8dca501f0721fd56fe16, 0x09c57167c5d3abc618efedc5de72a809ff527345ec9f40a1ec19b06250153691, 0x16cae669120c7ed326713ddc80639a223436f48cca5bc64f79bd3e5b257b9a54, 0x01a3f1360e0d550a6b5c53ee19df400531de1982750740537cde23465ceda2b3, 0x14de310c1625f5ac23dc17278ee5108046f6644fa4c949254ff2655caf2bdc79, 0x01903a67b12ac87cb7c7d05a8dbf01948770a914f36cba06370f330cebd988e7, 0x10ab733738484ece3c36edaf7b3c679cfeb0ab47ce131c788a01ac59e6394ce9, 0x0bf6c9d827830006227d8f91bc5bc49ace4da6890079efc296a10f8af0efdaf0, 0x1be482907af4d60332c220880cd768a0939b4afc47bf6b5f530eee48e5f17396, 0x085c2d69d405533c7a4f6d493371e7de7c1a5d1038f18c46e1a846a98c1e36db, 0x1828151e82f11fc707bf4f3df23996649d81fb95b924ae6e707ef207cefcb20b, 0x1c1907d1bd00706294e53539480ad9f6e2213d1489444559b329f164a3ef73a6, 0x13debc3274e345f328d3aa7f3f9227dc7f88b95361fb1277fef36b5df5c20fc9], [0x19721a988d88fe831581fd43c5e8b4bbca436903c8f8ec1b9a20fc68080d7893, 0x2767c04557fb2d95ab4f1275a2b790b926075c1a4751dfc7747b734fc668d7ce, 0x0e006e7bd65e48595a5227ed3a239cc57f4a591ac7a0535169b1f3282eced9f3, 0x170bd8fe11dd06f0c92f07f0af92d6e3b77bd93a0b8c9b04cff48bde80765d36, 0x1e6843f32e6d7453e1ce0d5aada7103b53ac2ad5c61cb8b1d4a19c8521ddc993, 0x00c5b5ae77133f65663f3962bc8b3a00e45d10adcd18d3f7dc68d0900d80549b, 0x14caf1dcae15582d2e16bc0ad8437c184cb7fbc2560dbd7a9446aed6e3f41323, 0x1ffe87368847e5ca1f2444161498fe9ac27c3dc8cc2823a03691ae735c9d5768, 0x078470153eba9b06748e932a9c94da4c20160cf841dff7d3f7a2fbc355a159e6, 0x1570057bcad9b6d4bf2c5f54cd56cfdf2580c7daad7962d9cd77bce776247f0b, 0x18eb088bf339579ae7d359bf79742781da079abe257d318cc669e23c67c3c5c3, 0x128087d11d46f6060cfac35c92f985fba0818603224b719e78808ef782dd45c4, 0x183a695541612d1cd519bf92f06a092134b498e4a51bc0bcf12e73656ed83a1a, 0x160ae8d9c555a056489fb010b1979b990267f9e32ef3aa131bc976c6972fd9ed, 0x084de059ed4282b092840a0ae513a3ee6486a938d9a61fd0fb68f220bf9d8566], [0x0497bb3318c77a49991faf521a36f26b701a53999484a30ddb285c4754b6735e, 0x2e042a5a94127e527e91bd0c425cae8f77fe7d864534fcab8f8c774382d193a4, 0x1f4b8e04d7dd926de03a670a275d45607e4f1a9d6d7651dc66ed2b0a2dc3c567, 0x0d9f44e0f666da90308d82fd786b0a20b0c67378c940ae9d335bf26349f92bfe, 0x1c3ae1cb87eab453d394e1dfc6d90ea90e52d6a9458303dae30e9f71ab16dc60, 0x10d3e49bd9be7b48cba1b78a084438c2591c697d57c2c47c01a6233b36540769, 0x1890edaff2d1bea391f3eca7d5dc3366a7d3e848d32d1b6696bda9d53e20baba, 0x1b4f15e7586c316c3f7721af16099d94b45366dee85fe6b380f76565c1b864a4, 0x035ed93c9a2642d6dc95554a1fbbc714419b28a0cb42d92c82a265026d7ff249, 0x0f07f654e79d8cbec1ce2c00dd3ec6b166ec94fb6224e39bd014ba558e8e3e55, 0x00eb6ae005c32de88f884a6e7487596c9c2eaa4f547d8fb5219f54c91b19c99f, 0x12cb5aa9dfcdc220b56c66c38d2efc6e8119e3ba78f4a3c0ae67e3e31908fa08, 0x1f45531c4b4fb4bb278a9dc34ce4f403d505638fadbaede70d2ee43e5c851f2f, 0x0053491466f891d57be14c1652eb6b6fb983d668c38110a050f6a7db0fdc574b, 0x135a831b2e48f5d01f9575172e678b2770035d887903df1bff5d37609f10d59e]]);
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
