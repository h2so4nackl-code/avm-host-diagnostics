# AVM Event Index · v5.0.0

A local, offline SQLite index for saved Acki Nacki Block Manager AVM event pages.
Find a contract's observations by its full DApp/account pair, group records by
event, inspect a block or transaction, then export reproducible JSONL for support
or analysis. The index never contacts a node, signs, or sends a transaction.

## Run

Requires Python 3.10+ and its standard SQLite module. No Python packages,
browser, node, or private credentials are required.

1. `python3 avm_event_index.py init --db demo.sqlite`
2. `python3 avm_event_index.py ingest --db demo.sqlite --network shellnet demo-events.json`
3. `python3 avm_event_index.py query --db demo.sqlite --network shellnet --event wallet.callback`
4. `python3 avm_event_index.py query --db demo.sqlite --network shellnet --jsonl > observations.jsonl`

The bundled demo is synthetic. Use a fresh database for actual observations.
On Windows use `py -3` in place of `python3`. Windows was not tested.

## Ingest a saved page from Block Manager

Save a UTF-8 response to a read-only GraphQL query such as the included
`events.graphql`. Its response has `data.blockchain.avm_events.edges[].node`.
Ingest one file at a time; responses with GraphQL errors are rejected even if
they also contain rows. `--network` is a label you assign: the tool does not
infer which network produced the capture. Use different labels for different
networks. `--expect-sha256` optionally pins the original saved response bytes.

Each event is keyed by the network label and GraphQL chain order. Reimport
overlapping pages safely: identical rows are deduplicated and retain all source
SHA-256s. Two different normalized events at the same key fail the entire
import, so inconsistency cannot silently overwrite evidence. The index stores
the documented selected event fields, not the raw response or extra GraphQL
fields. Keep your input snapshots separately to re-check their hashes. Protect
the database and captured event payloads as you would your own local data.

`query --block HEX64`, `--tx HEX64`, `--event NAME`, and
`--address <dapp>::<account>` may be combined. Both address halves must
contain 64 lowercase hex characters; a single colon is also accepted.
Find the next page with `--after` set to the returned `next_after` value.
For JSONL, resume with the last result's `event.chain_order`. The sort
key is the opaque, lowercase hexadecimal GraphQL chain order, not timestamp.
Default query limit is 100; maximum 1,000. Each import is limited to 16 MiB
and 5,000 edges.

## Inspect coverage and recheck a capture

`python3 avm_event_index.py coverage --db events.sqlite --network shellnet`

Coverage counts only rows, blocks, and source snapshots present in the local
database. Per-block summaries include the observed chain-order/time range,
distinct capture count, and observation-link count. Paginate blocks with
`--limit` and `--after-block` (use the returned `next_after_block`). An empty
or nonempty report never establishes chain coverage or block completeness.

`python3 avm_event_index.py check-snapshot --db events.sqlite --network shellnet capture.json`

Recheck the SHA-256 of the original bytes and compare all deduplicated
event rows, links, and recorded byte count against the index. Optional
`--expect-sha256` also checks an independently obtained digest. Even
whitespace changes the original-byte digest. The report distinguishes a
never-indexed snapshot from inconsistent index rows and from a mismatch
against an expected digest. Exit 0 means the saved source and local index
agree, exit 2 means invalid input or an operational error, and exit 3
means not indexed or a consistency mismatch. It does not authenticate
the origin of the snapshot or replace block verification.

Databases created by v0.1.0 are compatible with v1.0.0 without migration.
Existing query, JSONL, and Block Receipt audit interfaces are unchanged.

## Compare with a separately decoded block

Run the companion **AVM Block Receipt** on a saved block. Save its JSON
report (`avm.block-receipt.v1`) as `block-receipt.json`.

`python3 avm_event_index.py audit --db events.sqlite --network shellnet block-receipt.json`

The audit compares a multiset of event identities: event name, logical time,
transaction hash and full source address, within the receipt's specified block.
Repeated events are counted; comparing identities does not compare fields,
topics, timestamps or event order. By default receipt-only events are disclosed
but do not fail a subset snapshot (a saved GraphQL page may be incomplete).
Use `--expect-complete` only if you captured every event for that block. An
empty observation set is inconclusive, never a green result. Exit codes: 0
success, 2 invalid input / operational error, 3 mismatch or no observations.

**Evidence boundary:** ordinary indexed records are indexer observations, not
proofs. The audit compares two saved inputs and does not authenticate the
receipt JSON, verify block signatures or establish finality. A receipt can
report wire-only parsing with embedded config provenance rather than an
independently reconstructed network config. Neither command establishes that
a transaction succeeded. There is no live sync, Mainnet integration, or write
access to a node.

## SDK provenance and tests

Reference: [AVM SDK 0.7.4 host libraries](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/docs/host-libraries.md) and
[fixture provenance](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/verification-tests/fixtures/SOURCES.md).
No upstream Rust code, host binaries, or official fixture data is distributed
in this tool. For raw event decoding, the separate Block Receipt uses the
upstream host codec under its
[Acki Nacki Node License](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/LICENSE.md).

`python3 -m unittest -v`

To additionally run the real-data smoke test, obtain
`host/verification-tests/fixtures/shellnet/events.json` from the exact SDK
commit, with SHA-256
`acbcb8ea59f2637642f1c0cbd661661b2239d5001924522e4ca9b06ae44a8caf`.
Set the environment variable `AVM_SHELLNET_FIXTURE` to its path before
running the suite. This checks five historical event observations, not
current live Shellnet connectivity. You can also set `AVM_EVENT_INDEX_V01`
 to a saved v0.1.0 CLI to exercise cross-version read/write compatibility.

## Compare two archived captures without opening the index

`python3 avm_event_index.py compare-snapshots --network shellnet before.json after.json`

Use identical query filters and page ranges. The default `--policy exact`
requires equality of normalized observations, not file bytes or JSON ordering;
identical duplicates are counted but do not change the semantic result.
`--policy preserve-baseline` permits candidate-only rows while requiring all
baseline rows to remain unchanged; it does not assert chronological extension.
The comparison uses `chain_order` within the supplied label and reports changed
field names, not old/new event values. It includes both full-file SHA-256 digests;
`--baseline-sha256` and `--candidate-sha256` independently pin either capture.
Each input must be a regular file no larger than 16 MiB or 5,000 edges.

Exit codes: 0 policy satisfied; 3 valid inputs but policy or expected digest did
not match; 2 malformed/unreadable input or invalid invocation.
Different pages, filters or sources can explain differences; differences do
not establish a network reorganization or loss, and agreement (even between
two empty captures) does not prove completeness, chain origin or finality.
No database is read or changed by this command. Older commands and the SQLite
schema are unchanged.

Run the new CLI tests with `python3 -m unittest -v test_compare_snapshots`.

## Audit a Block Receipt batch against one saved index

`python3 avm_event_index.py audit-batch --db demo.sqlite --network shellnet batch-report.json`

The report must be a saved `avm.block-receipt-batch.v1` from Block Receipt,
not its input manifest. The command accepts 1–16 rows and reads at most 64 MiB.
It checks each accepted embedded receipt against the same read-only SQLite
snapshot and preserves report order. It distinguishes rejected source rows,
blocks with no indexed observations, event identity mismatches and matching
observed event identities. An optional `--expect-sha256` pins the exact batch
report bytes before parsing or opening the index. Use a digest you obtained
independently, not a digest computed from a report you already distrust.

By default, receipt-only events are reported without failing a matching subset.
Use `--expect-complete` only if you expect the collection to be exhaustive; it
adds a comparison requirement, not proof of completeness. A match does not
verify the supplied receipt independently, check event bodies, authenticate
origin, verify the Block Keeper signature, or establish finality.
Exit codes: 0 all rows' observed identities matched; 3 any finding, any source
rejection, missing observations, or incorrect pin; 2 malformed/unreadable
input or database. No migration or database writes.

Batch CLI tests: `python3 -m unittest -v test_audit_batch`.

## Compare two archived indexes against one batch

`python3 avm_event_index.py audit-replicas --left-db left.sqlite --right-db right.sqlite --network shellnet batch-report.json`

Uses the same bounded batch format and optional SHA-256 pin as audit-batch,
with a separate consistent read-only SQLite snapshot per file. It compares
identity multisets, not only counts: even equally sized valid subsets can
disagree. A row is reported as a rejection at source, missing observations,
disagreement between the indexes, agreement that still contradicts the receipt,
or matching observed identities in both indexes. Per-side counts indicate
whether observations were present and whether they matched the receipt. By
default only observed identities must match; `--expect-complete` additionally
requires no receipt-only records. Exit 0 means all rows matched in both
indexes; exit 3 means findings or a bad pin; exit 2 means invalid/unreadable input.

Use separately collected snapshots; two distinct files can contain the same
copied data, so agreement never demonstrates independence, same network height,
or finality. The same file path, a symlink alias or a hard-link alias is refused.
Use stable local files (don't rename or swap them during the audit). No paths,
event payloads, or raw event identities are emitted in the replica report.
No SQLite migration or writes are made by this utility.

Replica CLI tests: `python3 -m unittest -v test_audit_replicas`.

## Produce a redacted triage checklist

`python3 avm_event_index.py triage-replicas replica-report.json`

Reads the saved JSON output of **audit-replicas** (not the original block
receipt batch, captures or index files), up to 1 MiB. This checks exact v1 report
shape and the consistency of row labels, row and summary counts, and stated
assurance limits. Optional `--expect-sha256` checks the saved report bytes
against an independently obtained digest before parsing. It does not rerun
the audit, authenticate the report's creator, or consult a network or database.

The task list prioritizes receipt mismatches, replica disagreements, rejected
source receipts and missing observations in that order. Default output omits
network labels, paths, block IDs, report digests and raw rejection reasons.
`--include-row-numbers` adds one-based positions to locate findings in the private
copy of the report. Source pin failures are inconclusive, never no-follow-up.
Exit 0: a structurally consistent saved report with no follow-up findings;
exit 3: follow-up, inconclusive report or incorrect expected digest;
exit 2: malformed or unreadable report. Even a no-follow-up output does not
establish provenance, replica independence, completeness or finality.

Triage CLI tests: `python3 -m unittest -v test_triage_replicas`.
