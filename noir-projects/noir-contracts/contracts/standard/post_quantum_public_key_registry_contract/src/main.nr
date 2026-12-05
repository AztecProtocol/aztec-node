use aztec::macros::aztec;
mod public_key_cache;
mod public_key_logs;
mod test;

/// Registry of accounts' post-quantum public keys.
///
/// An account registers its
/// [`PostQuantumPublicKey`](aztec::keys::post_quantum::mlkem768::PostQuantumPublicKey) once, with
/// [`PostQuantumPublicKeyRegistry::register`], and senders read it with
/// [`PostQuantumPublicKeyRegistry::get_post_quantum_public_key`] to encapsulate to it. A registered key cannot be
/// replaced.
///
/// ## Privacy
///
/// Registering is public by design: anyone who knows an account's address can find whether and when it registered a
/// key, the key itself, and the transaction that registered it.
#[aztec]
pub contract PostQuantumPublicKeyRegistry {
    use crate::{
        public_key_cache::{CachedRegistration, get_registration},
        public_key_logs::{ADDRESS_PREIMAGE_SIZE_IN_FIELDS, emit_public_key_logs},
    };
    use aztec::{
        keys::post_quantum::mlkem768::PostQuantumPublicKey,
        macros::{functions::external, storage::storage},
        oracle::keys::get_public_keys_and_partial_address,
        protocol::address::AztecAddress,
        state_vars::{Owned, SingleUseClaim},
    };

    #[storage]
    struct Storage<Context> {
        /// Each account's right to register a key, exercised on registration so that the key cannot be replaced.
        registrations: Owned<SingleUseClaim<Context>, Context>,
    }

    /// Registers `public_key` as the post-quantum public key of the caller (`msg_sender()`).
    ///
    /// An account registers its own key by calling this from its account contract. Each account can only register their
    /// public key once.
    #[external("private")]
    fn register(public_key: PostQuantumPublicKey) {
        let account = self.msg_sender();
        self.storage.registrations.at(account).claim();

        // The key is published in logs rather than stored because only unconstrained code reads it, since we don't
        // currently prove encapsulation.
        // If we wanted to be able to prove it, which we'd need to in order to have post-quantum constrained delivery
        // via non-interactive handshakes, then we'd need to prove we're using the correct recipient key in a circuit,
        // which cannot be done with logs. The key would then have to be stored in a `PublicImmutable` instead, at a
        // higher DA cost (about double, since each public storage write costs 2 DA fields: one for the slot index and
        // one for the value stored).
        // Publish the rest of the account's address preimage with the key, so that a reader can check the key against
        // the address (`ivpk_m_hash = T253(SHA3-256(ek))`) without trusting the node that serves the logs. Proving
        // that hash here would need SHA3-256 of the key in-circuit; a mismatching key only harms the account itself,
        // since readers refuse it.
        // Safety: the preimage is constrained to derive `account` below.
        let (keys, partial_address) = unsafe { get_public_keys_and_partial_address(account) };
        assert_eq(account, AztecAddress::compute(keys, partial_address), "Invalid public keys hint for address");
        let address_preimage = [
            keys.npk_m_hash,
            keys.ovpk_m_hash,
            keys.tpk_m_hash,
            keys.mspk_m_hash,
            keys.fbpk_m_hash,
            partial_address.to_field(),
        ];
        emit_public_key_logs(self.context, account, public_key, address_preimage);
    }

    /// Returns `account`'s post-quantum public key, or `None` if it had not registered one by the anchor block.
    ///
    /// The key is fetched from the node only on the first read, and cached locally after that.
    #[external("utility")]
    unconstrained fn get_post_quantum_public_key(account: AztecAddress) -> Option<PostQuantumPublicKey> {
        get_registration(self.context.this_address(), self.context.block_header().block_number(), account).map(|registration: CachedRegistration| registration.public_key)
    }

    /// Returns `account`'s post-quantum public key and the rest of its address preimage (`npk_m_hash`, `ovpk_m_hash`,
    /// `tpk_m_hash`, `mspk_m_hash`, `fbpk_m_hash`, partial address), or `None` if it had not registered by the anchor
    /// block. A reader checks the key by recomputing `account` from the preimage and `T253(SHA3-256(key))`.
    #[external("utility")]
    unconstrained fn get_post_quantum_public_key_and_address_preimage(
        account: AztecAddress,
    ) -> Option<(PostQuantumPublicKey, [Field; ADDRESS_PREIMAGE_SIZE_IN_FIELDS])> {
        get_registration(self.context.this_address(), self.context.block_header().block_number(), account).map(|registration: CachedRegistration| {
            (registration.public_key, registration.address_preimage)
        })
    }
}
