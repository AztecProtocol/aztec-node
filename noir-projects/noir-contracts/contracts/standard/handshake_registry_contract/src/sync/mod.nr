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
            MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS, PQ1_HANDSHAKE_LOG_DATA, PQ1_HANDSHAKE_LOG_LEN, PQ1_HANDSHAKE_LOGS,
            PQ1_KEY_PQ_CT, pq1_handshake_raw_tag, pq1_is_canonical_ciphertext, pq1_unmask_handshake_log,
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
/// On every sync, scans the recipient-keyed tags of handshake logs (one per log index) over the blocks mined since the
/// previous sync, groups one log of each tag by tx hash, unmasks the group to recover its ML-KEM ciphertext, and
/// records it as a retractable fact whose origin is the block the logs landed in, so a reorg pruning that block makes
/// the handshake invisible again. It then falls through to [`do_sync_state_without_handshake_discovery`] so that
/// normal note/event/partial-note discovery still happens.
///
/// `scope` is the account PXE is syncing for, which doubles as both the recipient whose tags we scan and the fact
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
        // pq1-fr: a handshake is PQ1_HANDSHAKE_LOGS logs of one tx, log `j` under its own tag and carrying
        // `[j, H_ct, ct chunk j]` masked to the recipient. Each log of tag 0 is grouped with the logs of tags 1.. in
        // the same tx (same tx hash; the search stays within its block, since every tag's logs arrive ordered by
        // block). A group is kept only if it unmasks to indices 0.., one H_ct, and a canonical ciphertext hashing to
        // it; an H_ct already recorded (a replay or a re-scan) is skipped. A node that withholds or reorders logs can
        // only hide a handshake.
        let mut tags = [0; PQ1_HANDSHAKE_LOGS];
        for j in 0..PQ1_HANDSHAKE_LOGS {
            tags[j] = compute_log_tag(pq1_handshake_raw_tag(scope, j), DOM_SEP__NON_INTERACTIVE_HANDSHAKE_LOG_TAG);
        }
        let logs = get_handshake_logs_in_range(contract_address, tags, from_block, Option::some(next_block));

        let known = get_all_discovered_handshakes(contract_address, scope);
        let mut recorded: BoundedVec<Field, MAX_HANDSHAKES_PER_SCAN> = BoundedVec::new();
        let mut complete_scan = true;
        let mut starts = [0; PQ1_HANDSHAKE_LOGS];
        let firsts = logs.get(0);
        for a in 0..firsts.len() {
            let group = group_handshake(scope, logs, firsts.get(a), &mut starts);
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

/// Groups the handshake whose log 0 is `first`: for every `j`, a log of tag `j` in `first`'s tx that unmasks to index
/// `j` with `first`'s H_ct; then the reassembled ciphertext must be canonical and hash to H_ct. `starts[j]` is where
/// the search in tag `j`'s logs begins; it only moves forward, past logs of earlier blocks. Returns
/// `(H_ct, ct, first)`, or none.
unconstrained fn group_handshake(
    recipient: AztecAddress,
    logs: EphemeralArray<EphemeralArray<LogRetrievalResponse>>,
    first: LogRetrievalResponse,
    starts: &mut [u32; PQ1_HANDSHAKE_LOGS],
) -> Option<(Field, [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS], LogRetrievalResponse)> {
    let mut ok = false;
    let mut h_ct = 0;
    let mut ct = [0; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS];
    let unmasked = pq1_unmask_handshake_log(recipient, first.log_payload);
    if unmasked.is_some() {
        let (index, payload) = unmasked.unwrap();
        if index == 0 {
            ok = true;
            h_ct = payload[1];
            ct = add_chunk(ct, 0, payload);
        }
    }
    for j in 1..PQ1_HANDSHAKE_LOGS {
        if ok {
            let tagged = logs.get(j);
            let n = tagged.len();
            for k in starts[j]..n {
                if tagged.get(k).block_number < first.block_number {
                    starts[j] = k + 1;
                }
            }
            let mut found = false;
            for k in starts[j]..n {
                let part = tagged.get(k);
                if !found & (part.block_number == first.block_number) & (part.tx_hash == first.tx_hash) {
                    let candidate = pq1_unmask_handshake_log(recipient, part.log_payload);
                    if candidate.is_some() {
                        let (index, payload) = candidate.unwrap();
                        if (index == j) & (payload[1] == h_ct) {
                            found = true;
                            ct = add_chunk(ct, j, payload);
                        }
                    }
                }
            }
            ok = found;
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

/// Copies ciphertext chunk `j` of an unmasked handshake log `[j, H_ct, chunk..]` into `ct`.
unconstrained fn add_chunk(
    mut ct: [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS],
    j: u32,
    payload: [Field; PQ1_HANDSHAKE_LOG_LEN],
) -> [Field; MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS] {
    for i in 0..PQ1_HANDSHAKE_LOG_DATA {
        let k = PQ1_HANDSHAKE_LOG_DATA * j + i;
        if k < MLKEM768_CIPHERTEXT_SIZE_IN_FIELDS {
            ct[k] = payload[2 + i];
        }
    }
    ct
}

/// Fetches the private logs emitted under each of `tags` in the block range `[from_block, to_block)`, one response
/// array per tag, in one batched [`message_processing::get_logs_by_tag`] call.
unconstrained fn get_handshake_logs_in_range(
    contract_address: AztecAddress,
    tags: [Field; PQ1_HANDSHAKE_LOGS],
    from_block: Option<u32>,
    to_block: Option<u32>,
) -> EphemeralArray<EphemeralArray<LogRetrievalResponse>> {
    let requests = EphemeralArray::empty_at(LOG_RETRIEVAL_REQUEST_ARRAY_SLOT);
    for j in 0..PQ1_HANDSHAKE_LOGS {
        requests.push(
            LogRetrievalRequest {
                contract_address,
                unsiloed_tag: tags[j],
                source: LogSource.PRIVATE,
                from_block: from_block.map(|b| b as Field),
                to_block: to_block.map(|b| b as Field),
            },
        );
    }

    message_processing::get_logs_by_tag(requests)
}
