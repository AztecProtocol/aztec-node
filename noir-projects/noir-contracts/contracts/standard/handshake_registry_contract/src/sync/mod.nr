pub(crate) mod cursor;
pub(crate) mod discovered_handshakes;
pub(crate) mod rewindable_register;

use crate::sync::{cursor::SyncCursor, discovered_handshakes::record_discovered_handshake};
use aztec::{
    context::UtilityContext,
    ephemeral::EphemeralArray,
    messages::{
        delivery::handshake::DiscoveredHandshake,
        discovery::{
            ComputeNoteHash, ComputeNoteNullifier, CustomMessageHandler, do_sync_state_without_handshake_discovery,
        },
        encryption::pq1_notes::{
            MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS, PQ1_HANDSHAKE_LOG_DATA, PQ1_HANDSHAKE_LOG_LEN, PQ1_HANDSHAKE_LOGS,
            PQ1_KEY_PQ_CT,
        },
        processing::{
            log_retrieval_request::{LogRetrievalRequest, LogSource},
            log_retrieval_response::LogRetrievalResponse,
            offchain::OffchainInboxSync,
        },
    },
    oracle::{block_reference::BlockReference, message_processing},
    protocol::{
        address::AztecAddress,
        constants::DOM_SEP__NON_INTERACTIVE_HANDSHAKE_LOG_TAG,
        hash::{compute_log_tag, pq1::pq1_fr_hash_len, sha256_to_field},
        traits::ToField,
    },
};

/// Ephemeral-array slot used by [`get_handshake_logs_in_range`] to batch a single log-retrieval request to the oracle.
global LOG_RETRIEVAL_REQUEST_ARRAY_SLOT: Field =
    sha256_to_field("HANDSHAKE_REGISTRY::LOG_RETRIEVAL_REQUEST_ARRAY".as_bytes());

/// Discovers non-interactive handshakes addressed to the syncing account.
///
/// On every sync, scans the recipient-keyed tag of handshake logs over the blocks mined since the previous sync,
/// decrypts each matching log to recover the handshake `eph_pk`, and records it as a retractable fact whose origin is
/// the block the log landed in, so a reorg pruning that block makes the handshake invisible again. It then falls
/// through to [`do_sync_state_without_handshake_discovery`] so that normal note/event/partial-note discovery still
/// happens.
///
/// `scope` is the account PXE is syncing for, which doubles as both the recipient whose tag we scan and the fact
/// scope we persist under, so handshakes for one account never leak into another's list.
pub(crate) unconstrained fn handshake_registry_sync(
    contract_address: AztecAddress,
    compute_note_hash: ComputeNoteHash,
    compute_note_nullifier: ComputeNoteNullifier,
    process_custom_message: Option<CustomMessageHandler>,
    offchain_inbox_sync: Option<OffchainInboxSync>,
    scope: AztecAddress,
) {
    let cursor = SyncCursor::at(contract_address, scope);
    let from_block = cursor.next_block_to_scan();
    let anchor_block_header = UtilityContext::new().block_header();
    let anchor_block = anchor_block_header.block_number();

    // `to_block` is exclusive, so we add 1 to include the anchor block in the scan
    let next_block = anchor_block + 1;
    let should_scan = from_block.map(|b| b != next_block).unwrap_or(true);
    if should_scan {
        // Find all handshakes for the given recipient
        let tag = compute_log_tag(scope.to_field(), DOM_SEP__NON_INTERACTIVE_HANDSHAKE_LOG_TAG);
        let logs = get_handshake_logs_in_range(contract_address, tag, from_block, Option::some(next_block));

        // Record all valid handshakes
        // pq1-fr: a handshake is PQ1_HANDSHAKE_LOGS logs `[j, H_ct, ct chunk j]` (one tx, so one scan). Reassemble each
        // H_ct group, keep it only if H_PQ_CT(ct) == H_ct, and record it once.
        let n = logs.len();
        for a in 0..n {
            let first = logs.get(a);
            if is_handshake_log(first) & (first.log_payload.get(0) == 0) {
                let h_ct = first.log_payload.get(1);
                let mut ct = [0; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS];
                let mut found: u32 = 0;
                for b in 0..n {
                    let part = logs.get(b);
                    if is_handshake_log(part) & (part.log_payload.get(1) == h_ct) & (part.tx_hash == first.tx_hash) {
                        let j = part.log_payload.get(0);
                        if j.lt(PQ1_HANDSHAKE_LOGS as Field) {
                            let j = j as u32;
                            found |= 1 << j;
                            for i in 0..PQ1_HANDSHAKE_LOG_DATA {
                                let k = PQ1_HANDSHAKE_LOG_DATA * j + i;
                                if k < MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS {
                                    ct[k] = part.log_payload.get(2 + i);
                                }
                            }
                        }
                    }
                }
                let complete = found == (1 << PQ1_HANDSHAKE_LOGS) - 1;
                let hash = pq1_fr_hash_len(PQ1_KEY_PQ_CT[0], PQ1_KEY_PQ_CT[1], ct, MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS);
                if complete & (hash == h_ct) {
                    record_discovered_handshake(
                        contract_address,
                        scope,
                        DiscoveredHandshake { h_ct, ct },
                        BlockReference { block_number: first.block_number, block_hash: first.block_hash },
                    );
                }
            }
        }

        cursor.advance(anchor_block_header);
    }

    do_sync_state_without_handshake_discovery(
        contract_address,
        compute_note_hash,
        compute_note_nullifier,
        process_custom_message,
        offchain_inbox_sync,
        scope,
    );
}

/// Fetches all private logs emitted under `tag` in the block range `[from_block, to_block)`.
///
/// Thin wrapper around [`message_processing::get_logs_by_tag`] that batches a single request and unwraps the single
/// matching response array.
unconstrained fn is_handshake_log(log: LogRetrievalResponse) -> bool {
    log.log_payload.len() == PQ1_HANDSHAKE_LOG_LEN
}

unconstrained fn get_handshake_logs_in_range(
    contract_address: AztecAddress,
    tag: Field,
    from_block: Option<u32>,
    to_block: Option<u32>,
) -> EphemeralArray<LogRetrievalResponse> {
    let requests = EphemeralArray::empty_at(LOG_RETRIEVAL_REQUEST_ARRAY_SLOT);
    requests.push(
        LogRetrievalRequest {
            contract_address,
            unsiloed_tag: tag,
            source: LogSource.PRIVATE,
            from_block: from_block.map(|b| b as Field),
            to_block: to_block.map(|b| b as Field),
        },
    );

    message_processing::get_logs_by_tag(requests).get(0)
}
