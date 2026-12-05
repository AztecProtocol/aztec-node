pub(crate) mod cursor;
pub(crate) mod discovered_handshakes;
pub(crate) mod rewindable_register;

use crate::sync::{
    cursor::SyncCursor,
    discovered_handshakes::{get_all_discovered_handshakes, record_discovered_handshake},
};
use aztec::{
    context::UtilityContext,
    ephemeral::EphemeralArray,
    messages::{
        delivery::handshake::DiscoveredHandshake,
        discovery::{
            ComputeNoteHash, ComputeNoteNullifier, CustomMessageHandler, do_sync_state_without_handshake_discovery,
        },
        encryption::pq1_notes::{
            MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS, PQ1_HANDSHAKE_LOG_DATA, PQ1_HANDSHAKE_LOGS,
            PQ1_KEY_PQ_CT, pq1_is_canonical_ciphertext, pq1_unmask_handshake_log,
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

/// Most new handshakes one sync records. When a scan range holds more, the cursor stays put, so the next sync scans
/// the range again and records the next ones (the ones recorded are skipped as duplicates).
global MAX_HANDSHAKES_PER_SCAN: u32 = 16;

/// Discovers non-interactive handshakes addressed to the syncing account.
///
/// On every sync, scans the recipient-keyed tag of handshake logs over the blocks mined since the previous sync,
/// unmasks each handshake's three logs to recover its ML-KEM ciphertext, and records it as a retractable fact whose
/// origin is the block the logs landed in, so a reorg pruning that block makes the handshake invisible again. It then
/// falls through to [`do_sync_state_without_handshake_discovery`] so that normal note/event/partial-note discovery
/// still happens.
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

        // pq1-fr: a handshake is PQ1_HANDSHAKE_LOGS consecutive logs of one tx, each `[j, H_ct, ct chunk j]` masked to
        // the recipient. Group them in one linear pass, keep a group only if its ciphertext is canonical and hashes to
        // H_ct, and skip an H_ct already recorded (a replay or a re-scan). Logs of one tag arrive ordered by (block,
        // tx index, log index): the node's log store keys them so, the kernel orders a tx's private logs by counter,
        // and PXE stitches pages in cursor order. A node that reorders them can only hide a handshake, as it can by
        // withholding its logs.
        let known = get_all_discovered_handshakes(contract_address, scope);
        let mut recorded: BoundedVec<Field, MAX_HANDSHAKES_PER_SCAN> = BoundedVec::new();
        let mut complete_scan = true;
        let n = logs.len();
        let mut a = 0;
        for _ in 0..n {
            if a + PQ1_HANDSHAKE_LOGS <= n {
                let group = unmask_group(scope, logs, a);
                if group.is_some() {
                    let (h_ct, ct, first) = group.unwrap();
                    let seen = known.any(|h: DiscoveredHandshake| h.h_ct == h_ct) | recorded.any(|h| h == h_ct);
                    if !seen {
                        if recorded.len() == MAX_HANDSHAKES_PER_SCAN {
                            complete_scan = false;
                        } else {
                            recorded.push(h_ct);
                            record_discovered_handshake(
                                contract_address,
                                scope,
                                DiscoveredHandshake { h_ct, ct },
                                BlockReference { block_number: first.block_number, block_hash: first.block_hash },
                            );
                        }
                    }
                    a += PQ1_HANDSHAKE_LOGS;
                } else {
                    a += 1;
                }
            }
        }

        if complete_scan {
            cursor.advance(anchor_block_header);
        }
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

/// Unmasks the handshake whose logs `logs[a..a + PQ1_HANDSHAKE_LOGS]` would be: log `a + j` unmasks to index `j`,
/// all are in one tx and carry the same H_ct, and the reassembled ciphertext is canonical and hashes to H_ct. Returns
/// `(H_ct, ct, first log)`, or none.
unconstrained fn unmask_group(
    recipient: AztecAddress,
    logs: EphemeralArray<LogRetrievalResponse>,
    a: u32,
) -> Option<(Field, [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS], LogRetrievalResponse)> {
    let first = logs.get(a);
    let mut ok = true;
    let mut h_ct = 0;
    let mut ct = [0; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS];
    for j in 0..PQ1_HANDSHAKE_LOGS {
        if ok {
            let part = logs.get(a + j);
            let unmasked = pq1_unmask_handshake_log(recipient, part.log_payload);
            if unmasked.is_none() | (part.tx_hash != first.tx_hash) {
                ok = false;
            } else {
                let (index, payload) = unmasked.unwrap();
                if j == 0 {
                    h_ct = payload[1];
                }
                if (index != j) | (payload[1] != h_ct) {
                    ok = false;
                } else {
                    for i in 0..PQ1_HANDSHAKE_LOG_DATA {
                        let k = PQ1_HANDSHAKE_LOG_DATA * j + i;
                        if k < MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS {
                            ct[k] = payload[2 + i];
                        }
                    }
                }
            }
        }
    }
    if ok {
        ok = pq1_is_canonical_ciphertext(ct)
            & (pq1_fr_hash_len(PQ1_KEY_PQ_CT[0], PQ1_KEY_PQ_CT[1], ct, MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS) == h_ct);
    }
    if ok {
        Option::some((h_ct, ct, first))
    } else {
        Option::none()
    }
}

/// Fetches all private logs emitted under `tag` in the block range `[from_block, to_block)`.
///
/// Thin wrapper around [`message_processing::get_logs_by_tag`] that batches a single request and unwraps the single
/// matching response array.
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
