use crate::messages::delivery::{OnchainDeliveryMode, ResolvedMessagingSecretStrategy};
use crate::protocol::address::AztecAddress;

/// Resolves the messaging secret strategy for a message to `recipient`.
///
/// Consulted only when no onchain handshake has been registered for the `(sender, recipient)` pair yet; the secret
/// from a registered handshake is reused without asking the wallet. PXE applies the wallet's messaging secret
/// strategy (performing app-siloing as needed) and returns the ready-to-use [`ResolvedMessagingSecretStrategy`].
///
/// Under pq1-fr every address is a valid recipient: an address is a hash, not the x-coordinate of an address point,
/// and messaging secrets come from ML-KEM handshakes and tagging keys rather than from the address. The pq1-fr form of
/// an invalid recipient is one with no registered post-quantum key: for unconstrained delivery the PXE then resolves a
/// random unconstrained secret instead of a handshake, so a recipient chosen by an attacker cannot make the send fail.
pub(crate) unconstrained fn resolve_messaging_secret_strategy(
    sender: AztecAddress,
    recipient: AztecAddress,
    mode: OnchainDeliveryMode,
) -> ResolvedMessagingSecretStrategy {
    resolve_messaging_secret_strategy_oracle(sender, recipient, mode)
}

#[oracle(aztec_prv_resolveMessagingSecretStrategy)]
unconstrained fn resolve_messaging_secret_strategy_oracle(
    _sender: AztecAddress,
    _recipient: AztecAddress,
    _mode: OnchainDeliveryMode,
) -> ResolvedMessagingSecretStrategy {}

mod test {
    use crate::messages::delivery::{OnchainDeliveryMode, ResolvedMessagingSecretStrategy};
    use crate::protocol::{address::AztecAddress, traits::FromField};
    use super::resolve_messaging_secret_strategy;
    use std::test::OracleMock;

    global VALID_RECIPIENT: AztecAddress = AztecAddress::from_field(8);
    global NOT_A_CURVE_X: AztecAddress = AztecAddress::from_field(3);

    #[test]
    unconstrained fn asks_the_wallet_for_a_valid_recipient() {
        let resolved_secret = ResolvedMessagingSecretStrategy::unconstrained_secret(123);
        let _ = OracleMock::mock("aztec_prv_resolveMessagingSecretStrategy").returns(resolved_secret);

        let resolved = resolve_messaging_secret_strategy(
            AztecAddress::from_field(1),
            VALID_RECIPIENT,
            OnchainDeliveryMode::onchain_unconstrained(),
        );
        assert_eq(resolved, resolved_secret);
    }

    #[test]
    unconstrained fn asks_the_wallet_for_a_recipient_that_is_not_a_curve_x() {
        let resolved_secret = ResolvedMessagingSecretStrategy::recipient_tsk(456);
        let resolve_oracle = OracleMock::mock("aztec_prv_resolveMessagingSecretStrategy").returns(resolved_secret);

        let resolved = resolve_messaging_secret_strategy(
            AztecAddress::from_field(1),
            NOT_A_CURVE_X,
            OnchainDeliveryMode::onchain_constrained(),
        );
        assert_eq(resolved, resolved_secret);
        assert_eq(resolve_oracle.times_called(), 1);
    }
}
