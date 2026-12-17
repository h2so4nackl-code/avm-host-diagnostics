# AVM Block Receipt 1.0.0

Local Rust CLI pinned to AVM SDK 0.7.4. It checks the AVM block part and decodes event identities plus consumed and same-block message hashes. No network requests are performed by the executable.

From this directory, compile using Rust 1.98.0 or newer (tested on 1.99.1). Cargo may need the network to download pinned dependencies at build time.

`cargo build --locked`

`cargo test --locked`

`target/debug/avm-block-receipt --help`

## Check a saved Block Manager response

`target/debug/avm-block-receipt check --graphql saved-block.json --profile wasmtime-release-profile.v1 --minters system-minters.txt`

The JSON input must include the saved block's `data`, `block_id`, and 16 `block_merkle_tree_leaves`. The profile and minter list must be for the block's network version; minter lines are `dapp_id:account_id selected_code_id currency_id` as in the official fixture. Add `--root <64-hex-id>` to compare with a root acquired separately from a trusted source; the tool cannot authenticate that source. Do not copy the JSON's root into this flag and treat it as independent evidence.

If independently sourced configuration is unavailable, the explicit `--wire-only` mode still checks the Merkle leaves and the commitment, but uses the config hash declared in the AVM part rather than making an independent config match. The JSON reports these distinctions.

## Check a stored stand block

`target/debug/avm-block-receipt check --stored stand-block-file --profile stand-profile.v1 --minters stand-minters.txt`

Stored files are checked against the AVM commitment carried by the file, without a separate Merkle root check or verified source. No mode verifies block attestation, BLS signatures, network finality, or any payout. Invalid inputs return exit 2 without a success report. Technical output can contain public event identifiers; review before sharing.

SDK host sources and fixtures are not included. Use an independently obtained checkout of the [pinned commit](https://github.com/gosh-sh/avm-sdk/commit/54ec233286adc07a53f33545bb41cd3f2a5305f2), and review its [host license](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/LICENSE.md) before distributing builds or using this in production.

## Version 1.0.0: choose the checks that must pass

`cargo run --locked -- --version --json` prints the tool version, report schema and pinned SDK commit.

A successful receipt keeps `schema: avm.block-receipt.v1` and every field used by the Event Index. The additional `tool_version` and `decision` fields show which policy was accepted and which checks matched, were not requested, or could not be made. A rejection still exits 2 and writes no receipt.

- `--policy diagnostic` (default) supports the original behavior. Exact config is expected unless you explicitly add `--wire-only`.
- `--policy pinned-input --input-sha256 HEX` checks the exact input file bytes using an independently supplied SHA-256 before decoding it. It is available for both input formats and does not upgrade a wire-only report to exact-config verification.
- `--policy anchored-exact --input-sha256 HEX --root HASH` requires a GraphQL snapshot, the exact AVM config, a matching file checksum, and a matching caller-supplied block root. It rejects wire-only mode. Get both expected values from sources you trust; a value copied from the suspect file or computed locally after receiving it is not independent authentication. Even this policy does not verify signatures, finality or data outside the AVM checks.

For the reproducible official-fixture suite run `python3 tests/official_smoke.py PATH_TO_PINNED_SDK PATH_TO_BINARY` after building; Python 3 and `zstd` are needed. Tests cover two public Shellnet fixtures in wire-only mode, a real next-node stand fixture in exact-config mode, tampered inputs, and a **synthetic** GraphQL Merkle envelope around the stand block for a positive anchored-exact policy test.

## v2.0 batch verification

Run `avm-block-receipt batch --manifest manifest.json` against a local evidence bundle
with 1–16 distinct GraphQL block captures. All entries use one exact profile and minter
set by default. Relative paths stay in the manifest directory; do not let an untrusted
process modify the directory during verification. Paths and contents are not printed
in rejection rows. All hashes are 64 hexadecimal characters.

Manifest example (replace the uppercase placeholders with actual SHA-256 digests
and a separately trusted Merkle root):

```json
{
  "schema": "avm.block-receipt-manifest.v1",
  "profile": "profile.txt",
  "profile_sha256": "PROFILE_SHA256",
  "minters": "minters.txt",
  "minters_sha256": "MINTERS_SHA256",
  "blocks": [
    {"id": "sample", "graphql": "captures/sample.json", "input_sha256": "CAPTURE_SHA256", "root": "TRUSTED_MERKLE_ROOT"}
  ]
}
```

The report binds the exact manifest bytes and includes one ordered result per
entry. Accepted rows carry the unchanged single-receipt schema under `receipt`
(up to 2 MiB per receipt, measured as compact JSON). Rejected rows are not receipts.
Exit 0 = all accepted, 1 = at least one row rejected (JSON emitted), or 2 = invalid
manifest/CLI error (no report). Duplicate roots, paths or labels are refused.

If exact network profile information is unavailable, the manifest may explicitly
set `"wire_only": true`; this still requires and compares the SHA-256 and supplied
root for every row, but **does not verify the exact config**. Even with the strict
default, root provenance is the caller's responsibility. The CLI does not verify
BLS signatures, chain membership or finality. No network calls.

## v3.0: reverify a saved batch report in CI

Use `avm-block-receipt reverify --manifest manifest.json --manifest-sha256 MANIFEST_SHA256 --report batch.json --report-sha256 REPORT_SHA256`
to re-run exactly the captures named by a previously saved batch and check the
result without trusting JSON copied into a ticket or build log. Store both
expected SHA-256 values in a trusted, separate record when you collect the
evidence. Computing both pins from suspect files immediately before reverification
only checks self-consistency; it does not authenticate the evidence.

The command reads both files once, verifies both raw SHA-256 pins, validates the
saved JSON without duplicate keys, and regenerates the entire report from the
original capture paths. The original bundle should remain unchanged and trusted
against concurrent edits. The equality check ignores JSON whitespace and object
key order, but preserves array order and compares every report field. Native
v2.0.0 through v5.0.0 reports are supported; replayed version labels alone are set
to the saved version for comparison. Records are not emitted again: the output
is a compact JSON decision with raw pins and replay counts.

- Exit 0: exact normalized match, all captures accepted.
- Exit 1: a normalized mismatch, or an exact match to a report with rejected captures.
- Exit 2: invalid input, invalid pins, unsupported report, or inability to rerun.

This is evidence reproducibility, not a signature, consensus or finality check.
The command makes no network calls. Fixture verification can optionally include
the v2, v3 and v4 CLIs as optional arguments to `tests/official_smoke.py` for direct compatibility.

## v4.0: compare baseline and candidate reports offline

Run `avm-block-receipt review --baseline before.json --baseline-sha256 BASELINE_SHA256 --candidate after.json --candidate-sha256 CANDIDATE_SHA256`
to compare independently pinned v2 through v5 saved batch reports in CI.
This command does not re-open the capture files; use `reverify` to validate
a report against its original captures first. Both operations are independent
of network finality.

Review checks the report schema, strict JSON (no duplicate keys), unique row IDs,
counts, nested receipt shape and scope consistency. It compares rows by ID,
not by position, reporting `added`, `missing`, `changed`, `rejected`, `recovered`,
or `unchanged`. A candidate rejection is always flagged, even if the same
rejection was present in the baseline. Context changes include manifest hash,
profile/minter digests, policy and scope; a move from exact config to wire only
is marked `scope_downgrade: true`. Version labels are validated but differences
between supported tool versions alone do not trigger drift.

- Exit 0: all rows accepted and equivalent; no context drift.
- Exit 1: differences or rejected rows; review JSON emitted.
- Exit 2: invalid schema, flags or pins; no review JSON.

A matched file digest does not authenticate a claimed block or origin. Preserve
expected digests in an independently trusted record. The report never upgrades
saved evidence into verified BLS signatures, chain membership or finality.

## v5.0: privacy-preserving triage for CI

Run `avm-block-receipt triage --review review.json --review-sha256 REVIEW_SHA256`
using a v4 or v5 `review` result and a separately recorded SHA-256 pin.
The command bounds the input, checks the pin and rejects duplicate JSON keys,
unknown schema fields and inconsistent row counts, transitions, scope or gate
decisions. It emits aggregate counts and suggested next steps, without input
paths, row labels, block IDs, or full hashes.

- Exit 0: clear.
- Exit 1: evidence drift requires review (added/missing/changed/recovered rows or context changes).
- Exit 2: invalid input, schema, pin or command; no triage JSON.
- Exit 3: critical (candidate rejection or downgrade from exact config to wire only).

This command only triages saved evidence; it does not rerun captures. Use
`reverify` to rerun a batch from its inputs (now supports v2, v3, v4 and v5).
Neither command verifies consensus or BLS signatures, chain membership or finality.
