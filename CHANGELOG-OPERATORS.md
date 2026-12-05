# Operator changelog

Changes node operators have to act on, or will notice: CLI flags and environment variables, changed defaults, keystore and Helm values, node RPC methods, artifact locations, and behaviour visible in their logs, metrics or sync. Internal refactors, tests and CI do not belong here, and neither does anything only contract, app or wallet developers see: those go in the [developer changelog](./CHANGELOG-DEVELOPERS.md).

Each release line keeps its own copy of this file on its own branch. This one is `main`, which ships as v7; the 6.x line's copy is on the `v6` branch. An entry belongs on every branch whose releases carry the change, which for a backport means both.

The published [operator changelog](https://github.com/AztecProtocol/aztec-packages/tree/next/docs/docs-operate/operators/reference/changelog) in aztec-packages is written from these entries at release time, so an entry here is the record, not a draft of one — write it for the operator who will read it, not for the reviewer of the PR.

## Format

One `###` heading per change, under the `## Unreleased` section, newest first. Name the flag or variable in the heading when there is one, and link the PR.

Give the before and after for anything an operator has configured, and a **Migration** line whenever the change needs action. A change that needs none says so.

A change to any of the following is breaking, and its entry says how to migrate:

- **P2P wire format**: gossip message encoding, topics, req/resp protocols, peer scoring. Nodes on the old and new version must still interoperate, or the PR must say they can't.
- **Database schema**: archiver, world state, p2p, and slasher stores. Bump the schema version and say whether nodes need a resync.
- **Node RPC API**: public and admin JSON-RPC methods, their params and return types.
- **Operator interface**: CLI flags, environment variables, config defaults, keystore format, Helm values.
- **Protocol**: block, checkpoint, or blob format; constants; circuits; L1 contract interactions and ABIs; slashing conditions.
- **Observability**: renamed or removed metrics and log fields that dashboards or alerts depend on.

```markdown
### `FOO_TIMEOUT_MS` replaces `FOO_TIMEOUT` ([#123](https://github.com/aztec-labs-eng/aztec-node/pull/123))

The timeout is now read in milliseconds, and the old name is no longer read at all: a node still
setting it starts with the default of 30s rather than the value it was given.

**Migration**: rename the variable and multiply the value by 1000.
```

## Unreleased

### leanVM client proofs: `LEANVM_VERIFIER_ADDON`, `LEANVM_PROGRAMS_FILE`, `LEANVM_STATEMENT_BINDING` (prototype)

A node can verify leanVM tx proofs instead of Chonk proofs. Set `LEANVM_VERIFIER_ADDON` to the native addon built from leanVM-bake `crates/node_verifier_napi`, and `LEANVM_PROGRAMS_FILE` to a JSON list of the tx programs it accepts (`[{ "source": "tx.py", "classes": [1, 2], "expectedId": "0x..." }]`). `LEANVM_STATEMENT_BINDING` is `strict` (default) or `digest-only`, which the node refuses unless `LEANVM_ALLOW_DIGEST_ONLY=1` is also set (tests only: it trusts the proof's own range checks). With these set, the program set replaces the VK tree root in the p2p version, so the node only peers with nodes accepting the same programs. The node refuses to start if any `BAKE_*` variable is set. The gossip and req/resp tx size limit rises from 512 KB to 1 MB. Statements may be v1a, v2 (VM rev 4: 12 effect-group chains, which the node rebuilds from the tx) or v3 (the rev 4 VM's statement: items in full plus the block header; up to 128 KiB). v3 is test-only for now: the verifier refuses it unless `LEANVM_ALLOW_V3=1` is set, until the VM constrains fee payer, gas and expiry. `LEANVM_KEYS` picks the v2/v3 statement key set: `v1` or `fr1` for pq1-fr programs. It defaults to `fr1` when `AZTEC_PROTOCOL_HASH=pq1fr` and `v1` otherwise, and a pq1fr node set to `v1` refuses to start.

**Migration:** none for a node that does not set `LEANVM_VERIFIER_ADDON`, apart from the larger tx size limit.

### `P2P_MAX_PENDING_TX_BYTES`: byte cap on the pending tx pool

New, default 0 (off). When set, the pool evicts its lowest-priority pending txs (and refuses lower-priority newcomers) to keep the pending txs' total serialized size under the cap, alongside `P2P_MAX_PENDING_TX_COUNT`. A leanVM tx is 0.3-0.4 MB, so a count of 1,000 alone could hold 400 MB.

**Migration:** none.

### `PROVER_NODE_LEANVM_LIBRARY_MANIFEST` and `library` programs: one program list for nodes and the aggregator

`PROVER_NODE_LEANVM_LIBRARY_MANIFEST` names the aggregator library's manifest (the aggregation key's `BAKE_LIB`). The prover node derives each client program's id and key index from it with the leanVM addon (`LEANVM_VERIFIER_ADDON`), as the aggregator compiles them, instead of a typed `PROVER_NODE_LEANVM_PROGRAM_IDS`; with both set they must agree. A `LEANVM_PROGRAMS_FILE` entry may likewise be `{ "library": "<manifest>", "classes": [] }`, so a node admits proofs of exactly the programs the prover node can merge. Library proofs carry no size class yet, so such an entry needs `LEANVM_ALLOW_ANY_PROOF=1` (devnets and tests).

**Migration**: none; off by default.

### `PROVER_NODE_LEANVM_AGGREGATE` and `LEANVM_AGGREGATOR_BIN_PATH`: the prover node merges leanVM client proofs

With `PROVER_NODE_EPOCH_PROOF=zkvm` and `PROVER_NODE_LEANVM_AGGREGATE=1`, the prover node merges each epoch's leanVM client proofs into one aggregate as its checkpoints arrive: every merge is a `LEANVM_MERGE` job at the broker, which prover agents run with the leanVM aggregator (`LEANVM_AGGREGATOR_BIN_PATH`, `LEANVM_AGGREGATOR_LIB`, `LEANVM_AGGREGATOR_THREADS`; each agent keeps one aggregator process). The epoch's input is then written by `PROVER_NODE_LEANVM_AGG_INPUT_BUILDER_BIN`. An agent without the aggregator configured fails `LEANVM_MERGE` jobs without retrying them.

**Migration**: none; off by default.

### `PROVER_NODE_LEANVM_TX_PROOF`: the prover node builds the epoch input from leanVM client proofs

With `PROVER_NODE_LEANVM_AGGREGATE=1` and `PROVER_NODE_LEANVM_TX_PROOF=1`, the prover node reads each tx's `leanVmProof` (statement and proof) instead of a Chonk proof. It merges those proofs with `LEANVM_MERGE` jobs, and the epoch input builder service runs the `leanvm-agg-v1a` route: each tx is sent as its program index and statement, and the epoch's aggregate is handed to the builder at finish. `PROVER_NODE_LEANVM_PROGRAM_IDS` lists the program ids (hex, comma separated) in the order of the aggregation key's program library. `PROVER_NODE_LEANVM_AGG_KEY_DIR` names the aggregation key, and `PROVER_NODE_LEANVM_VK_TREE_ROOT` overrides the VK tree root, which defaults to the node's. A tx whose program id is not in the list fails the epoch.

**Migration**: none; off by default.

### `aztec start --prover-node --prover-broker` starts the broker in the prover node's process

The combination was refused with "Starting a prover broker with --node, --sequencer, ... is not supported", because `--prover-node` implies `--node`. It now starts a prover node with an in-process proving broker, as `--prover-node` with `--prover-broker-url` already worked against a remote one. A broker next to `--sequencer`, `--p2p-bootstrap` or `--txe`, or next to a plain `--node` without `--prover-node`, is still refused.

A prover node that enqueues jobs into its own broker passes them by function call, so they do not pass through the RPC server's request body limit. Prover agents that connect to this broker still do.

**Migration**: none. Nodes that run the broker as a separate process keep working.

### Prover nodes can prove epochs with the epoch builder and an epoch prover: `PROVER_NODE_EPOCH_PROOF`, `PROVER_NODE_EPOCH_BUILDER_BIN`

`PROVER_NODE_EPOCH_PROOF` selects how a prover node produces an epoch proof: `mock` (the default) or `zkvm`. In `zkvm` mode the node feeds every checkpoint it gathers to the `aztec-epoch-builder` service, whose binary is set with `PROVER_NODE_EPOCH_BUILDER_BIN` (required in this mode), and the node fails to start without it. The default behaves as before.

Prover nodes no longer re-execute each checkpoint's public calls. A checkpoint now counts as executed once its transactions are gathered (`mock`) or once the builder accepted it (`zkvm`), so a node no longer spends time and a world-state fork on that re-execution, and `Txs failed processing` failures from it no longer occur.

### Prover agents prove epochs through the executable `EPOCH_PROVE_BIN_PATH` names

Epoch proving now goes through a broker job of type `EPOCH_ZKVM_PROOF`, whose input is the epoch program's input and the digest L1 expects. A prover agent with `EPOCH_PROVE_BIN_PATH` set runs `<EPOCH_PROVE_BIN_PATH> prove <input file> <out dir>` in its own process group. The executable writes the proof L1's verifier takes to `<out dir>/proof` and the digest the program committed to `<out dir>/digest`, and prints a `steps=<n>` line. The agent fails the job if the executable fails or the digest differs from the one L1 expects, and aborts a job by sending SIGINT to the process group.

An agent without `EPOCH_PROVE_BIN_PATH` rejects every epoch job and says to set it. The job's input is 23 MB for a recorded epoch, so a broker that agents reach over RPC needs a shared proof store (`PROVER_PROOF_STORE`) rather than the inline default, whose URI exceeds the RPC server's default body limit.

**Migration**: none.

### Prover nodes prove epochs that an early proof already covered ([#693](https://github.com/aztec-labs-eng/aztec-node/pull/693))

A proof that lands while its epoch is still open, such as an early-withdrawal partial proof requested through `startProof`, moves the proven tip past the epoch. L1 registers that proof as non-full and still rewards a full-epoch proof from every prover until the epoch's submission window closes. Prover nodes used to schedule from the proven tip alone, so they skipped such an epoch and lost its prover reward share and activity-score increase.

Prover nodes now prove such an epoch in full while L1 holds no full-epoch proof of it from their prover id, and catch-up after a restart no longer skips it. Expect extra proving work and an extra proof submission for each epoch covered this way. A node with `PROVER_NODE_DISABLE_FULL_EPOCH_PROVING` set still proves only the epochs requested through `startProof`.

Stopping a prover node no longer waits out its checkpoints' tx gathering, which could take up to `PROVER_NODE_TX_GATHERING_TIMEOUT_MS`: a stop cancels the gathering's retries and waits between them. A request already sent to a tx source still has to settle first, so a stalled node RPC can still delay the stop. A gather cut short by a stop or a prune logs `Retrieved N out of M txs for block` at `verbose` with `aborted: true` instead of at `warn`, and its missing txs no longer count toward `aztec.tx_collector.missing_txs_count`.

**Migration**: none.

### Startup L1 logs check reads from the node's latest checkpoint ([#683](https://github.com/aztec-labs-eng/aztec-node/pull/683))

At startup the archiver asked every URL in `ETHEREUM_HOSTS` for the Rollup's deployment event, and refused to start if any URL returned nothing or an error. A node on L1 full nodes needed `ARCHIVER_SKIP_HISTORICAL_LOGS_CHECK=true` even when restored from a recent snapshot.

It now asks each URL for the event of the latest checkpoint the node already holds, and only asks for the deployment event on a node with no checkpoints yet. A URL that answers with an error, including JSON-RPC error 4444 for pruned history, now only logs a warning, since requests move past it to the next URL. Startup still fails when a URL returns an empty result from a block it holds: such a URL hides logs from sync without an error, even alongside good URLs. A full node passes as long as it keeps logs back to the node's latest checkpoint, roughly the last 12 hours with a recent snapshot.

**Migration**: none required. If you set `ARCHIVER_SKIP_HISTORICAL_LOGS_CHECK=true` only to start against full nodes or a provider that answers 4444 for old ranges, you can remove it. If startup fails naming a URL, that L1 node returns empty results for logs it has pruned: upgrade it (Reth 2.8.0 and later answer with an error, including on snapshot-synced nodes), keep the Rollup and Inbox logs with Reth's `prune.segments.receipts_log_filter` (plus the Registry on sequencers and validators, whose slasher reads its deployment logs), or remove the URL.

### Nightly tags from `main` are now `v7.0.0-nightly.<date>` ([#656](https://github.com/aztec-labs-eng/aztec-node/pull/656))

`main` has moved to the 7.0.0 line, and the 6.x line now lives on the `v6` branch, which cuts its own nightlies. Both are tagged every night, so `v6.1.0-nightly.20261105` and `v7.0.0-nightly.20261105` both exist and are different code.

**Migration**: if you track nightlies, check which line you are pulling. Anything following the 6.x series wants the `v6.1.0-nightly.<date>` tags and the images built from them. `v7.0.0-nightly.<date>` is the next major, not a newer build of what you are running.

### Max-gas gossip rejections no longer disconnect the relayer ([#582](https://github.com/aztec-labs-eng/aztec-node/pull/582))

The gossip max-gas check measures a transaction against this node's own read of the rollup's mana limit. In the minutes after governance raises that limit, a node that has not read the raise yet rejects transactions an updated peer is relaying honestly, and each rejection cost that peer a mid-tolerance penalty — six of them disconnected it. The penalty is now high tolerance, matching the other checks that fail on stale local state.

Only reachable around a governance change to the mana limit, and nothing to configure. Lagged rejections still count briefly against a peer's gossipsub score; they no longer get it dropped or banned.

### Validators check a checkpoint's opening block fees against L1 ([#517](https://github.com/aztec-labs-eng/aztec-node/pull/517))

The block that opens a checkpoint was re-executed with the gas fees from the proposal's own header, so nothing compared those fees with L1's mana minimum before the block was stored. Validators now price that block themselves, the way the proposer does, and compare.

Two rejection reasons are new in validator logs. `gas_fees_mismatch` means the proposal's fees differ from the price this node computes. `gas_fees_unavailable` means the price could not be read before the attestation deadline. Neither is slashable, since both rest on this node's own view of L1.

A node that lacks the data waits through forced archiver syncs until the deadline rather than attesting against an approximate price, so a node with a slow or lagging L1 endpoint may now withhold attestations where it used to give them. A run of `gas_fees_unavailable` points at your L1 endpoint, not at the proposer.

### Proving jobs retry when the machine fails, not only when the circuit does ([#532](https://github.com/aztec-labs-eng/aztec-node/pull/532))

Witness generation runs `noir-execute` as a child process. A child killed by the OOM killer, a child that could not be spawned, and an OS-level file error all surfaced as plain errors, which the proving agent counted as permanent: the broker failed the job after a single attempt, that failure sank the checkpoint prover, and the node never proved the epoch. These are now classified as retryable, so `PROVER_BROKER_JOB_MAX_RETRIES` applies and any agent can pick the job up again. A genuine constraint failure is still permanent after one attempt, as before.

A prover that was losing whole epochs to memory pressure will now work through them. The memory pressure is still worth fixing — retries make it survivable, not free.

### An invalid checkpoint on L1 no longer costs the honest proposals behind it ([#527](https://github.com/aztec-labs-eng/aztec-node/pull/527), [#529](https://github.com/aztec-labs-eng/aztec-node/pull/529))

A checkpoint with invalid attestations, posted at the number an honest proposer was about to use, did two kinds of damage. Every archiver compared it against the local proposed checkpoint of that number and evicted that proposal — and every proposal after it — before getting as far as rejecting the invalid one, so the next proposer built on the wrong parent and a slot was lost. Separately, a proposer that had built without a proposed parent never invalidated the bad checkpoint, so its own proposal could not land and the cleanup fell to a later slot.

Archivers now keep a proposed checkpoint from a later slot than the L1 one, and a proposer invalidates the bad checkpoint standing in its way. Visible as slots no longer lost after someone posts a checkpoint every node rejects. Nothing to configure.

### Relayers are no longer penalized for transactions that expire at a slot boundary ([#480](https://github.com/aztec-labs-eng/aztec-node/pull/480))

A gossiped transaction is checked for expiry against the receiver's own next-slot timestamp, which advances a full slot at each boundary. A relayer a slot behind could be penalized for a transaction it had seen as valid, and repeated hits pushed honest peers past the gossip, publish and graylist thresholds. A transaction that expired within the last slot is now ignored with no penalty; one expired by more than a slot is still rejected and its sender penalized.

Expect fewer peers scored down or dropped around slot boundaries.

### A node that restarts at a new address is reachable again ([#631](https://github.com/aztec-labs-eng/aztec-node/pull/631))

Peers replace a stored ENR only when they see a higher sequence number. A node that kept its peer ID but came back at a new IP published a sequence starting from zero, so peers kept the old record, kept dialling the old address, and the node drew no inbound connections until every peer expired it. The sequence is now seeded from the wall clock, so a restart always advertises a record peers accept. Bootnodes too.

Worth knowing if you run on a scheduler that hands a rescheduled node a new address, or on a dynamic IP. Nothing to configure.
