use crate::protocol::traits::{Deserialize, Serialize};

use crate::{
    context::PrivateContext,
    ephemeral::EphemeralArray,
    messages::{
        delivery::OnchainDeliveryMode,
        encryption::pq1_notes::{MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS, pq1_handshake_app_secret},
        processing::provided_secret::ProvidedSecret,
    },
    oracle::call_utility_function::call_utility_function,
    protocol::{abis::function_selector::FunctionSelector, address::AztecAddress, hash::sha256_to_field, traits::ToField},
    standard_addresses::STANDARD_HANDSHAKE_REGISTRY_ADDRESS,
};

/// Page size for handshake discovery pagination.
pub global MAX_HANDSHAKES_PER_PAGE: u32 = 8;

/// A handshake discovered during sync: the sender's ML-KEM-768 ciphertext and its hash.
#[derive(Deserialize, Eq, Serialize)]
pub struct DiscoveredHandshake {
    /// `H_PQ_CT(ct)` (pq1-fr notes v1).
    pub h_ct: Field,
    /// The ML-KEM-768 ciphertext, one Field per 31-byte chunk.
    pub ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
}

/// A paginated response of discovered handshakes.
#[derive(Deserialize, Serialize)]
pub struct HandshakePage {
    pub items: BoundedVec<DiscoveredHandshake, MAX_HANDSHAKES_PER_PAGE>,
    pub total_count: u32,
}

/// The app-siloed handshake secrets the registry returns for a `(sender, recipient)` pair.
#[derive(Deserialize, Eq, Serialize)]
pub struct AppSiloedHandshakeSecrets {
    /// The handshake's messaging secret, which the recipient can also derive.
    pub shared: Field,
    /// A secret only the sender knows, which keeps anyone else from emitting the sender's constrained-delivery sequence
    /// nullifiers. It derives from a random secret stored in the sender's handshake note and never shared with the
    /// recipient.
    pub sender_only: Field,
}

pub(crate) global PROVIDED_SECRETS_ARRAY_BASE_SLOT: Field =
    sha256_to_field("AZTEC_NR::PROVIDED_SECRETS_ARRAY_BASE_SLOT".as_bytes());

// This module cannot import the handshake registry interface because the registry contract depends on aztec-nr. These
// selector constants pin the registry ABI surface this library calls. The registry's test suite compares them against
// its macro-generated `HandshakeRegistry::at(...).method(...).selector` values so signature drift fails in tests.
pub global GET_APP_SILOED_SECRETS_SELECTOR: FunctionSelector =
    comptime { FunctionSelector::from_signature("get_app_siloed_secrets((Field),(Field))") };
pub global NON_INTERACTIVE_HANDSHAKE_SELECTOR: FunctionSelector =
    comptime { FunctionSelector::from_signature("non_interactive_handshake((Field),(Field))") };
pub global INTERACTIVE_HANDSHAKE_SELECTOR: FunctionSelector =
    comptime { FunctionSelector::from_signature("interactive_handshake((Field),(Field))") };
pub global GET_NON_INTERACTIVE_HANDSHAKES_SELECTOR: FunctionSelector =
    comptime { FunctionSelector::from_signature("get_non_interactive_handshakes((Field),u32)") };
pub global VALIDATE_HANDSHAKE_SELECTOR: FunctionSelector =
    comptime { FunctionSelector::from_signature("validate_handshake((Field),(Field),(Field,Field))") };

/// Reads the existing app-siloed handshake secrets for `(sender, recipient)` from the registry.
///
/// Returns `None` when no handshake has been registered for the pair yet, in which case the caller decides how to
/// source a messaging secret (see [`super::tag::resolve_delivery_messaging_secret`]).
pub(crate) unconstrained fn get_existing_app_siloed_handshake_secrets(
    registry: AztecAddress,
    sender: AztecAddress,
    recipient: AztecAddress,
) -> Option<AppSiloedHandshakeSecrets> {
    let returns = call_utility_function(
        registry,
        GET_APP_SILOED_SECRETS_SELECTOR,
        [sender.to_field(), recipient.to_field()],
    );
    Deserialize::deserialize(returns)
}

/// Establishes a non-interactive handshake for `(sender, recipient)` and returns its app-siloed secrets.
///
/// The registry inserts a fresh handshake note and returns the app-siloed secrets. The constrained return value is the
/// source of truth for the secrets, so constrained delivery anchoring a newly established handshake needs no separate
/// call to the registry's `validate_handshake`.
///
/// Any handshake already registered for the pair is overwritten.
pub(crate) fn create_non_interactive_handshake(
    context: &mut PrivateContext,
    registry: AztecAddress,
    sender: AztecAddress,
    recipient: AztecAddress,
) -> AppSiloedHandshakeSecrets {
    context
        .call_private_function(registry, NON_INTERACTIVE_HANDSHAKE_SELECTOR, [sender.to_field(), recipient.to_field()])
        .get_preimage()
}

/// Establishes an interactive handshake for `(sender, recipient)` and returns its app-siloed secrets.
///
/// As with [`create_non_interactive_handshake`], the constrained return value is the source of truth for the secrets.
///
/// Any handshake already registered for the pair is overwritten.
pub(crate) fn create_interactive_handshake(
    context: &mut PrivateContext,
    registry: AztecAddress,
    sender: AztecAddress,
    recipient: AztecAddress,
) -> AppSiloedHandshakeSecrets {
    context
        .call_private_function(registry, INTERACTIVE_HANDSHAKE_SELECTOR, [sender.to_field(), recipient.to_field()])
        .get_preimage()
}

/// Fetches discovered handshakes from the HandshakeRegistry and derives app-siloed messaging secrets for each.
///
/// A sync searches for logs tagged with these secrets when it receives them through `with_provided_secrets` of
/// [`SyncSecretsOptions`](crate::messages::discovery::sync_secrets_options::SyncSecretsOptions).
pub unconstrained fn get_handshake_secrets(
    contract_address: AztecAddress,
    recipient: AztecAddress,
) -> EphemeralArray<ProvidedSecret> {
    let provided_secrets = EphemeralArray::<ProvidedSecret>::empty_at(PROVIDED_SECRETS_ARRAY_BASE_SLOT);

    let mut page_offset: u32 = 0;
    let mut has_more = true;
    while has_more {
        let page = fetch_handshake_page(recipient, page_offset);

        for j in 0..page.items.len() {
            let handshake = page.items.get(j);
            // The PXE decapsulates with the recipient's ML-KEM key; none when it does not hold the keys.
            let maybe_secret = pq1_handshake_app_secret(recipient, handshake.h_ct, handshake.ct, contract_address);
            if maybe_secret.is_some() {
                let secret = maybe_secret.unwrap();
                // Handshakes are mode-agnostic; emit one entry per on-chain tag domain for PXE to scan.
                provided_secrets.push(ProvidedSecret { secret, mode: OnchainDeliveryMode::onchain_unconstrained() });
                provided_secrets.push(ProvidedSecret { secret, mode: OnchainDeliveryMode::onchain_constrained() });
            }
        }

        page_offset += page.items.len();
        has_more = page_offset < page.total_count;
    }

    provided_secrets
}

/// Calls the HandshakeRegistry's `get_non_interactive_handshakes` utility function and deserializes the response.
unconstrained fn fetch_handshake_page(recipient: AztecAddress, page_offset: u32) -> HandshakePage {
    let args: [Field; 2] = [recipient.to_field(), page_offset as Field];
    let response = call_utility_function(
        STANDARD_HANDSHAKE_REGISTRY_ADDRESS,
        GET_NON_INTERACTIVE_HANDSHAKES_SELECTOR,
        args,
    );
    HandshakePage::deserialize(response)
}

mod test {
    use crate::messages::delivery::handshake::{
        DiscoveredHandshake, get_handshake_secrets, HandshakePage, MAX_HANDSHAKES_PER_PAGE,
    };
    use crate::messages::delivery::OnchainDeliveryMode;
    use crate::protocol::{address::AztecAddress, traits::{FromField, Serialize}};
    use crate::test::helpers::test_environment::TestEnvironment;
    use std::test::OracleMock;

    fn handshake(h_ct: Field) -> DiscoveredHandshake {
        DiscoveredHandshake { h_ct, ct: [h_ct; 36] }
    }

    #[test]
    unconstrained fn get_handshake_secrets_returns_secrets_from_single_page() {
        let env = TestEnvironment::new();
        let recipient = AztecAddress::from_field(1);
        let contract_address = AztecAddress { inner: 0xdeadbeef };

        env.utility_context_at(contract_address, |_| {
            let mut items: BoundedVec<DiscoveredHandshake, MAX_HANDSHAKES_PER_PAGE> = BoundedVec::new();
            items.push(handshake(1));
            items.push(handshake(2));
            let page = HandshakePage { items, total_count: 2 };
            let _ = OracleMock::mock("aztec_utl_callUtilityFunction").returns(page.serialize());
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::some(111)).times(1);
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::some(222)).times(1);

            let secrets = get_handshake_secrets(contract_address, recipient);

            assert_eq(secrets.len(), 4);
            assert_eq(secrets.get(0).secret, 111);
            assert(secrets.get(0).mode == OnchainDeliveryMode::onchain_unconstrained());
            assert_eq(secrets.get(1).secret, 111);
            assert(secrets.get(1).mode == OnchainDeliveryMode::onchain_constrained());
            assert_eq(secrets.get(2).secret, 222);
            assert_eq(secrets.get(3).secret, 222);
        });
    }

    #[test]
    unconstrained fn get_handshake_secrets_fetches_multiple_pages() {
        let env = TestEnvironment::new();
        let recipient = AztecAddress::from_field(1);
        let contract_address = AztecAddress { inner: 0xdeadbeef };

        env.utility_context_at(contract_address, |_| {
            let mut page_1_items: BoundedVec<DiscoveredHandshake, MAX_HANDSHAKES_PER_PAGE> = BoundedVec::new();
            page_1_items.push(handshake(1));
            page_1_items.push(handshake(2));
            let page_1 = HandshakePage { items: page_1_items, total_count: 3 };
            let mut page_2_items: BoundedVec<DiscoveredHandshake, MAX_HANDSHAKES_PER_PAGE> = BoundedVec::new();
            page_2_items.push(handshake(8));
            let page_2 = HandshakePage { items: page_2_items, total_count: 3 };

            let _ = OracleMock::mock("aztec_utl_callUtilityFunction").returns(page_1.serialize()).times(1);
            let _ = OracleMock::mock("aztec_utl_callUtilityFunction").returns(page_2.serialize()).times(1);
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::some(111)).times(1);
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::some(222)).times(1);
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::some(333)).times(1);

            let secrets = get_handshake_secrets(contract_address, recipient);
            assert_eq(secrets.len(), 6);
            assert_eq(secrets.get(0).secret, 111);
            assert_eq(secrets.get(2).secret, 222);
            assert_eq(secrets.get(4).secret, 333);
            assert(secrets.get(5).mode == OnchainDeliveryMode::onchain_constrained());
        });
    }

    #[test]
    unconstrained fn get_handshake_secrets_returns_empty_when_recipient_keys_not_held() {
        let env = TestEnvironment::new();
        let recipient = AztecAddress::from_field(1);
        let contract_address = AztecAddress { inner: 0xdeadbeef };

        env.utility_context_at(contract_address, |_| {
            let mut items = BoundedVec::new();
            items.push(handshake(1));
            let page = HandshakePage { items, total_count: 1 };
            let _ = OracleMock::mock("aztec_utl_callUtilityFunction").returns(page.serialize());
            let _ = OracleMock::mock("aztec_utl_pq1frHandshakeSecret").returns(Option::<Field>::none());

            let secrets = get_handshake_secrets(contract_address, recipient);
            assert_eq(secrets.len(), 0);
        });
    }
}
