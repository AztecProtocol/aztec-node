use aztec::{
    macros::notes::note,
    messages::{delivery::handshake::AppSiloedHandshakeSecrets, encryption::pq1_notes::pq1_app_secret},
    protocol::{
        address::AztecAddress,
        constants::DOM_SEP__CONSTRAINED_MSG_SENDER_SECRET,
        hash::poseidon2_hash_with_separator,
        traits::{Deserialize, Packable, Serialize, ToField},
    },
};

/// A record of a handshake established by the note's owner (the sender).
///
/// Stored in [`crate::HandshakeRegistry`]'s `handshakes` state. The registry only hands out the app-siloed forms of its
/// secrets.
#[derive(Deserialize, Eq, Packable, Serialize)]
#[note]
pub struct HandshakeNote {
    /// The handshake's pair secret `S` (see
    /// [`pq1_pair_secret`](aztec::messages::encryption::pq1_notes::pq1_pair_secret)).
    secret: Field,
    /// The random secret the [sender-only secret][AppSiloedHandshakeSecrets::sender_only] derives from, generated when
    /// the handshake is stored and never shared with the recipient.
    sender_secret: Field,
}

impl HandshakeNote {
    pub(crate) fn new(shared_secret: Field, sender_secret: Field) -> Self {
        Self { secret: shared_secret, sender_secret }
    }

    /// Returns the [app-siloed handshake secrets][AppSiloedHandshakeSecrets] for `caller`, so that each contract gets
    /// different values for the same note.
    pub(crate) fn app_siloed_secrets_for(self, caller: AztecAddress) -> AppSiloedHandshakeSecrets {
        AppSiloedHandshakeSecrets {
            shared: pq1_app_secret(self.secret, caller),
            sender_only: poseidon2_hash_with_separator(
                [self.sender_secret, caller.to_field()],
                DOM_SEP__CONSTRAINED_MSG_SENDER_SECRET,
            ),
        }
    }
}
