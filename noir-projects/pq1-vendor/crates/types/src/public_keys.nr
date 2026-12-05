use crate::{
    address::public_keys_hash::PublicKeysHash,
    constants::{DOM_SEP__PUBLIC_KEYS_HASH, DOM_SEP__SINGLE_PUBLIC_KEY_HASH},
    hash::{
        pq1_domains::{
            PQ1_KEY_MASTER_SECRET, PQ1_KEY_MSPK_M, PQ1_KEY_NPK_M, PQ1_KEY_OVPK_M, PQ1_KEY_TPK_M,
        },
        pq1_fr_hash, poseidon2_hash_with_separator,
    },
    point::EmbeddedCurvePoint,
    traits::{Deserialize, Hash, Serialize},
};

use std::{default::Default, meta::derive};

pub trait ToPoint {
    fn to_point(self) -> EmbeddedCurvePoint;
}

/// Hash of a Grumpkin public key point (pre-S4; no longer used by `PublicKeys`).
pub fn hash_public_key(p: EmbeddedCurvePoint) -> Field {
    poseidon2_hash_with_separator([p.x, p.y], DOM_SEP__SINGLE_PUBLIC_KEY_HASH as Field)
}

// pq1-fr S4 (SPEC §4): account keys are hashes, not points.
pub global PQ1_KEY_KIND_NSK: Field = 1;
pub global PQ1_KEY_KIND_OVSK: Field = 2;
pub global PQ1_KEY_KIND_TSK: Field = 3;
pub global PQ1_KEY_KIND_MSSK: Field = 4;

/// `X_m = H_MASTER_SECRET(sk, kind)`: kind 1 nsk, 2 ovsk, 3 tsk, 4 mssk.
pub fn pq1_master_secret(sk: Field, kind: Field) -> Field {
    pq1_fr_hash(PQ1_KEY_MASTER_SECRET, [sk, kind])
}

/// A non-owner's view of an account's master public keys (pq1-fr S4): six Fields, in SPEC §4 order
/// (npk, ivpk, ovpk, tpk, mspk, fallback).
///
/// `ivpk_m_hash` is `T253(SHA3-256(ek))` of the account's ML-KEM-768 encapsulation key. SHA3 of `ek` is only computed
/// off-circuit (the handshake checks it), so in-circuit it is an opaque Field. The other four are
/// `H_<KEY>(H_MASTER_SECRET(sk, kind))` (see `from_secret`); `fbpk_m_hash` (fallback) is 0.
#[derive(Deserialize, Eq, Serialize)]
pub struct PublicKeys {
    pub npk_m_hash: Field,
    pub ivpk_m_hash: Field,
    pub ovpk_m_hash: Field,
    pub tpk_m_hash: Field,
    pub mspk_m_hash: Field,
    pub fbpk_m_hash: Field,
}

impl Default for PublicKeys {
    fn default() -> Self {
        // pq1-fr rev 3 §8.2: an instance with no keys has six zero key hashes.
        PublicKeys {
            npk_m_hash: 0,
            ivpk_m_hash: 0,
            ovpk_m_hash: 0,
            tpk_m_hash: 0,
            mspk_m_hash: 0,
            fbpk_m_hash: 0,
        }
    }
}

impl PublicKeys {
    /// SPEC §4 `public_keys_from_secret(sk, ek)`, with `ivpk_hash = T253(SHA3-256(ek))` supplied.
    pub fn from_secret(sk: Field, ivpk_hash: Field) -> Self {
        PublicKeys {
            npk_m_hash: pq1_fr_hash(PQ1_KEY_NPK_M, [pq1_master_secret(sk, PQ1_KEY_KIND_NSK)]),
            ivpk_m_hash: ivpk_hash,
            ovpk_m_hash: pq1_fr_hash(PQ1_KEY_OVPK_M, [pq1_master_secret(sk, PQ1_KEY_KIND_OVSK)]),
            tpk_m_hash: pq1_fr_hash(PQ1_KEY_TPK_M, [pq1_master_secret(sk, PQ1_KEY_KIND_TSK)]),
            mspk_m_hash: pq1_fr_hash(PQ1_KEY_MSPK_M, [pq1_master_secret(sk, PQ1_KEY_KIND_MSSK)]),
            fbpk_m_hash: 0,
        }
    }

    /// `H_PUBLIC_KEYS_HASH(npk, ivpk, ovpk, tpk, mspk, fallback)`.
    pub fn hash(self) -> PublicKeysHash {
        PublicKeysHash::from_field(poseidon2_hash_with_separator(
            [
                self.npk_m_hash,
                self.ivpk_m_hash,
                self.ovpk_m_hash,
                self.tpk_m_hash,
                self.mspk_m_hash,
                self.fbpk_m_hash,
            ],
            DOM_SEP__PUBLIC_KEYS_HASH as Field,
        ))
    }

    /// No key is a point any more (S4): nothing to check on-curve. Kept so callers compile.
    pub fn validate_on_curve(self) {}

    /// See `validate_on_curve`.
    pub fn validate_non_infinity(self) {}
}

pub struct AddressPoint {
    pub inner: EmbeddedCurvePoint,
}

impl ToPoint for AddressPoint {
    fn to_point(self) -> EmbeddedCurvePoint {
        self.inner
    }
}

mod test {
    use crate::{public_keys::PublicKeys, traits::ToField};

    // bake aztec_state/pq1fr/vectors.json (rev 2) "contract": sk 0x5ec2e7, ek = bytes((7*i) & 0xff for i in 0..1184)
    #[test]
    fn pq1_public_keys_vectors() {
        let pk = PublicKeys::from_secret(
            0x5ec2e7,
            0x16ed3869781d9cd96950919d134331c91dc506229a3edbc4a4395bfdee8de4aa,
        );
        assert_eq(pk.npk_m_hash, 0x00da93183e7de8b188ff0f9a078fe53e952a5ef87f47e7d0ce65cae38cbe210e);
        assert_eq(pk.ovpk_m_hash, 0x1c99102debd2bd77d465061e8fecd7055e9244c3fb32e12fc013000475f8c637);
        assert_eq(pk.tpk_m_hash, 0x0cfe210c6e99044b41e69f5c9895fe55591cf865e9a3b68fbbcd47a40cf4acec);
        assert_eq(pk.mspk_m_hash, 0x15c9f14d60bf819399f170150d4f9a74735fb9049d0e6fa4f95506f949ddca79);
        assert_eq(
            pk.hash().to_field(),
            0x0612d4bf3f2f4ae046cc3a18439f85a368c6a4641ce1f2dabfb79b2224e38d2c,
        );
    }
}
