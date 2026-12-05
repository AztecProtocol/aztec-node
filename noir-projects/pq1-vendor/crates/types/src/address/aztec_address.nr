use crate::{
    address::{
        partial_address::PartialAddress, salted_initialization_hash::SaltedInitializationHash,
    },
    constants::{AZTEC_ADDRESS_LENGTH, DOM_SEP__CONTRACT_ADDRESS_V3, MAX_FIELD_VALUE},
    contract_class_id::ContractClassId,
    hash::poseidon2_hash_with_separator,
    public_keys::{PublicKeys, ToPoint},
    traits::{Deserialize, Empty, FromField, Packable, Serialize, ToField},
    utils::field::sqrt,
};

use crate::point::EmbeddedCurvePoint;

use crate::public_keys::AddressPoint;
use std::{
    embedded_curve_ops::{EmbeddedCurveScalar, fixed_base_scalar_mul as derive_public_key},
    ops::Add,
};
use std::meta::derive;

// Aztec address
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct AztecAddress {
    pub inner: Field,
}

impl Empty for AztecAddress {
    fn empty() -> Self {
        Self { inner: 0 }
    }
}

impl ToField for AztecAddress {
    fn to_field(self) -> Field {
        self.inner
    }
}

impl FromField for AztecAddress {
    fn from_field(value: Field) -> AztecAddress {
        AztecAddress { inner: value }
    }
}

impl AztecAddress {
    pub fn zero() -> Self {
        Self { inner: 0 }
    }

    /// Returns `true` if the address is valid.
    ///
    /// An invalid address is one that can be proven to not be correctly derived, meaning it contains no contract code,
    /// public keys, etc., and can therefore not receive messages nor execute calls.
    pub fn is_valid(self) -> bool {
        self.get_y().is_some()
    }

    /// Returns an address's [`AddressPoint`].
    ///
    /// This can be used to create shared secrets with the owner of the address. If the address is invalid (see
    /// [`AztecAddress::is_valid`]) then this returns `Option::none()`, and no shared secrets can be created.
    pub fn to_address_point(self) -> Option<AddressPoint> {
        self.get_y().map(|y| {
            // If we get a negative y coordinate (y > (r - 1) / 2), we swap it to the
            // positive one (where y <= (r - 1) / 2) by negating it.
            let final_y = if Self::is_positive(y) { y } else { -y };

            AddressPoint { inner: EmbeddedCurvePoint { x: self.inner, y: final_y } }
        })
    }

    /// Determines whether a y-coordinate is in the lower (positive) or upper (negative) "half" of the field.
    /// I.e.
    /// y <= (r - 1)/2 => positive.
    /// y > (r - 1)/2 => negative.
    /// An AddressPoint always uses the "positive" y.
    fn is_positive(y: Field) -> bool {
        // Note: The field modulus r is MAX_FIELD_VALUE + 1.
        let MID = MAX_FIELD_VALUE / 2; // (r - 1) / 2
        let MID_PLUS_1 = MID + 1; // (r - 1)/2 + 1
        // Note: y <= m implies y < m + 1.
        y.lt(MID_PLUS_1)
    }

    /// Returns one of the two possible y-coordinates.
    ///
    /// Not all `AztecAddresses` are valid, in which case there is no corresponding y-coordinate. This returns
    /// `Option::none()` for invalid addresses.
    ///
    /// An `AztecAddress` is defined by an x-coordinate, for which two y-coordinates exist as solutions to the curve
    /// equation. This function returns either of them. Note that an [`AddressPoint`] must **always** have a positive
    /// y-coordinate - if trying to obtain the underlying point use [`AztecAddress::to_address_point`] instead.
    fn get_y(self) -> Option<Field> {
        // We compute the address point by taking our address as x, and then solving for y in the
        // equation which defines the grumpkin curve:
        // y^2 = x^3 - 17; x = address
        let x = self.inner;
        let y_squared = x * x * x - 17;

        sqrt(y_squared)
    }

    pub fn compute(public_keys: PublicKeys, partial_address: PartialAddress) -> AztecAddress {
        //
        //                          address = address_point.x
        //                                          |
        //                                    address_point = pre_address * G + Ivpk_m (always choose "positive" y-coord)
        //                                                        |               ^
        //                                                        |               |.....................
        //                                                    pre_address                              .
        //                                               /                   \                         .
        //                                             /                       \                       .
        //                               partial_address                        public_keys_hash       .
        //                           /                    \                  /  /  |  |  |   \         .
        //                         /                        \                /  /   |  |  |    \       .
        //                                                              npk_m_hash Ivpk_m  ovpk_m_hash  tpk_m_hash  mspk_m_hash  fbpk_m_hash
        //          contract_class_id                         \                     |.........................
        //             /   |    \                               \
        // artifact_hash   |    public_bytecode_commitment        salted_initialization_hash
        //                 |                                      /        /                  \                  \
        //     private_function_tree_root           salt   initialization_hash         deployer_address     immutables_hash
        //             /       \                              /             \
        //          ...          ...                 constructor_fn_selector   constructor_args_hash
        //         /                \
        //     /     \            /      \
        //   leaf   leaf        leaf    leaf
        //           ^
        //           |
        //           |---h(function_selector, vk_hash)
        //               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
        //               Each of these represents a private function of the contract.

        let public_keys_hash = public_keys.hash();

        // pq1 (S4): the address is a pq1-fr hash chain, no Grumpkin: H_CONTRACT_ADDRESS(public_keys_hash,
        // partial_address). This removes `pre_address * G + ivpk_m` (fixed_base_scalar_mul + curve add). The address
        // is no longer an encryption point, so `to_address_point` below no longer matches it (encrypt-to-address
        // needs the S4 key handshake instead).
        let address = poseidon2_hash_with_separator(
            [public_keys_hash.to_field(), partial_address.to_field()],
            DOM_SEP__CONTRACT_ADDRESS_V3,
        );
        AztecAddress::from_field(address)
    }

    pub fn compute_from_class_id(
        contract_class_id: ContractClassId,
        salted_initialization_hash: SaltedInitializationHash,
        public_keys: PublicKeys,
    ) -> Self {
        let partial_address = PartialAddress::compute_from_salted_initialization_hash(
            contract_class_id,
            salted_initialization_hash,
        );

        AztecAddress::compute(public_keys, partial_address)
    }

    pub fn is_zero(self) -> bool {
        self.inner == 0
    }

    pub fn assert_is_zero(self) {
        assert(self.to_field() == 0);
    }
}

#[test]
fn check_max_field_value() {
    // Check that it is indeed r-1.
    assert_eq(MAX_FIELD_VALUE + 1, 0);
}

#[test]
fn check_is_positive() {
    assert(AztecAddress::is_positive(0));
    assert(AztecAddress::is_positive(1));
    assert(!AztecAddress::is_positive(-1));
    assert(AztecAddress::is_positive(MAX_FIELD_VALUE / 2));
    assert(!AztecAddress::is_positive((MAX_FIELD_VALUE / 2) + 1));
}

// pq1-fr rev 2 vectors.json "contract": S4 address from sk, ivpk_hash, class id and the salted init hash inputs.
#[test]
fn pq1_address_vector() {
    let public_keys = PublicKeys::from_secret(
        0x5ec2e7,
        0x16ed3869781d9cd96950919d134331c91dc506229a3edbc4a4395bfdee8de4aa,
    );
    let address = AztecAddress::compute_from_class_id(
        ContractClassId::from_field(0x0d437dd92fd89d7933fb10ca29b7690f660036d8a80b02d5e5399cca9a33aa5c),
        SaltedInitializationHash::compute(0x5a17, 0x1717, AztecAddress::from_field(0xde9), 0),
        public_keys,
    );
    assert_eq(address.to_field(), 0x1bdcb43a45a924f3a83e3b19ef12fce42ad229b32521d16d3970b9460bb4ca9c);
}

#[test]
fn compute_preaddress_from_partial_and_pub_keys() {
    let pre_address = poseidon2_hash_with_separator([1, 2], DOM_SEP__CONTRACT_ADDRESS_V3);
    let expected_computed_preaddress_from_partial_and_pubkey =
        0x2e0787752b82b3ab9c28d67b48f24f8a3dac253023bf5136bbcb8ddbf4b1381c;
    assert(pre_address == expected_computed_preaddress_from_partial_and_pubkey);
}

#[test]
fn from_field_to_field() {
    let address = AztecAddress { inner: 37 };
    assert_eq(FromField::from_field(address.to_field()), address);
}

#[test]
fn serde() {
    let address = AztecAddress { inner: 37 };
    // We use the AZTEC_ADDRESS_LENGTH constant to ensure that there is a match between the derived trait
    // implementation and the constant.
    let serialized: [Field; AZTEC_ADDRESS_LENGTH] = address.serialize();
    let deserialized = AztecAddress::deserialize(serialized);
    assert_eq(address, deserialized);
}

#[test]
fn to_address_point_valid() {
    // x = 8 where x^3 - 17 = 512 - 17 = 495, which is a residue in this field
    let address = AztecAddress { inner: 8 };

    assert(address.get_y().is_some()); // We don't bother checking the result of get_y as it is only used internally
    assert(address.is_valid());

    let maybe_point = address.to_address_point();
    assert(maybe_point.is_some());

    let point = maybe_point.unwrap().inner;
    // check that x is preserved
    assert_eq(point.x, Field::from(8));

    // check that the curve equation holds: y^2 == x^3 - 17
    assert_eq(point.y * point.y, point.x * point.x * point.x - 17);
}

#[test]
fn to_address_point_invalid() {
    // x = 3 where x^3 - 17 = 27 - 17 = 10, which is a non-residue in this field
    let address = AztecAddress { inner: 3 };

    assert(address.get_y().is_none());
    assert(!address.is_valid());

    assert(address.to_address_point().is_none());
}
