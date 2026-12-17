# AVM Message Status Watch v5.0.0

A Python 3.9+ standard-library CLI for the ingress status of an **already submitted AVM message**, observed by the node that originally queued it. This is a standalone implementation of the read-only wire protocol exposed by AVM SDK 0.7.4. No SDK code is copied, bundled, linked or redistributed. It does not sign, send, retry a submission, redirect to other producers, or claim consensus finality.

## Run

Choose the origin from the original submission report (strip its `/v2/avm/messages` suffix). Give the AVM **message** hash, not the block ID, transaction hash or account address.

```sh
python3 avm_message_watch.py --endpoint https://your-node.example --hash <64-hex-message-hash>
python3 avm_message_watch.py --endpoint https://your-node.example --hash <64-hex-message-hash> --polls 5 --interval 1 --timeout 15
python3 -B -m unittest -v
```

The pinned SDK docs list `http://94.156.178.12:8602` as Shellnet's node API and distinguish it from the Block Manager. Use that origin only if it is still the correct queuing node for the hash. Public non-HTTPS origins require explicit `--allow-http`; your network may see the message hash and alter the response. No authenticated/private nodes are supported; there is no token flag. HTTPS uses Python's default TLS certificate verification. Neither HTTPS nor a successful response independently verifies a block.

The JSON output is shareable by default: it omits the origin, raw response bodies and full message hash. The default `message_ref` is a short stable fingerprint; it is **pseudonymous**, not anonymous. `--include-identifiers` includes the full hash and origin. The origin and hash are necessarily visible to the destination and may be visible locally in command history/process inspection.

| Outcome | Meaning |
| --- | --- |
| `consumed` | Same-hash result from the chosen node; processed in a block, but finality and contract effects are unverified. |
| `queued` | Same-hash result, still pending at last observation. A poll limit never becomes an SDK submission-stage `not_final`. |
| `rejected` | Explicit node `MESSAGE_REJECTED` error on the requested status resource. |
| `not_found` | Node returned 404; the chosen node may not have queued it, or may have forgotten it (about 10 minutes, capacity also applies). Not proof of a rejection or wrong hash. |
| `wrong_producer`, `node_error`, `access_denied`, `invalid_response` | Inconclusive/unusable answer, no redirect or resend. |
| `unavailable`, `timeout` | Network or server failure; no conclusion about chain outcomes. |

`--polls` is capped at 60 and `--timeout` at 120 s. Each attempt has a separate time budget; an isolated process bounds slow DNS/connect/read in normal operation. While polling, queued/timeouts/unavailable can be rechecked until budget is exhausted. Reports are strict on the expected message hash and capped at 64 KiB of response body per poll.

Exit status: **0** consumed, **2** input error, **3** explicitly rejected, **4** any other observation. Exit 0 is not a proof of transaction success or finality. Never use an inconclusive result as a reason to automatically resubmit.

## Batch status review (v1.0.0)

Create a local `hashes.txt` file with one message hash per line (64 hex characters; optional `0x`; blank lines and lines beginning with `#` are ignored).

```sh
python3 avm_message_watch.py --endpoint https://your-node.example --hash-file hashes.txt --polls 4 --interval 1 --timeout 20
```

All inputs are validated before any request. Hashes are deduplicated case-insensitively and processed in the order they first appeared, one read per eligible hash per round. The report lists each result, attempt history, aggregate counts and hashes not checked before the batch-wide deadline. Its schema is `avm-message-watch/batch-v1`; single-hash invocation/output is unchanged. The batch allows 16 KiB, up to 64 input entries, 20 unique hashes and at most 100 requests in all. It uses exactly one origin. Batch exit **0** means all hashes consumed; **3** all explicitly rejected; **2** input error; **4** any mixed or inconclusive result. None of those assert blockchain finality.

## Provenance

Verified against exact commit [54ec233286adc07a53f33545bb41cd3f2a5305f2](https://github.com/gosh-sh/avm-sdk/commit/54ec233286adc07a53f33545bb41cd3f2a5305f2):
- [Host client and its request/response tests](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/crates/avm-network-client/src/lib.rs)
- [Local status retention and network separation](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/docs/network.md)
- [Status semantics](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/docs/statuses-and-errors.md)

SDK 0.7.4 host crates have their own Acki Nacki Node License. This tool does not depend on them, or on external Python libraries. Automated checks run against loopback mocks; there is no live Shellnet qualification in this package.


## Compare saved observations offline (v2.0.0)

Save the JSON stdout from two existing single-hash or batch runs, then compare them without contacting an endpoint:

`python3 avm_message_watch.py compare --before before.json --after after.json`

Optionally add `--before-sha256` and/or `--after-sha256` with expected 64-character lowercase digests to pin the exact bytes. This is integrity checking against caller-supplied values, not authentication. Each input must be a regular local UTF-8 JSON file, at most 128 KiB. Invalid input exits **2** without a report; a completed comparison exits **0**, even when differences exist.

Rows report both outcomes, attempt counts, and whether the reference appears in only one capture. A missing row is not a missing on-chain message. Cross-format matches by truncated redacted reference are weaker than full-hash matches and are explicitly labeled. Output never includes full hashes or endpoint URLs. Equal or reversed capture clocks and different or unknown origins are visible in the report. An apparent change between reports is an observation difference, not a proven transition, and a node reporting `consumed` is not a finality proof. The command performs no DNS lookup, transaction submission, or polling.

## Reconcile a watch capture with Block Receipt (v3.0.0)

`python3 avm_message_watch.py reconcile --watch watch.json --receipt receipt.json`

The receipt file may be a single Block Receipt v1 or batch report produced by the suite. Only accepted inline batch receipts are considered. Extracted consumed hashes are compared against **full message hashes** in the watch file. For a new capture, include full hashes at collection time with `--include-identifiers` and keep that watch file private: it includes the node origin. The reconciliation output includes only redacted message references and does not copy block IDs, endpoint URLs, raw hashes or file paths. Redacted-only inputs are unknown, even when a short reference could be guessed from a receipt. A message not observed in the supplied receipts is not evidence that it failed or never appeared on chain.

Use `--watch-sha256` and `--receipt-sha256` to optionally pin exact saved bytes. Pins authenticate neither the original producer nor the content. The command summarizes existing receipt output; it doesn't rerun verification, contact a node, send transactions or verify finality. Input limits: 128 KiB for watch capture, 40 MiB for receipt, 16 receipt rows. Exit 0 means the offline report was produced, not that messages are finalized; exit 2 means invalid evidence or a pin mismatch.

## Timeline of saved captures (v4.0.0)

`python3 avm_message_watch.py timeline --report before.json --report middle.json --report after.json`

Supply 2–8 single or batch Message Status Watch captures in the order you want to review them. To pin exact input bytes, repeat `--pin POSITION=SHA256` with 1-based positions and lowercase hashes; add `--require-pins` to require every supplied position to be pinned. Inputs are loaded and validated completely before any output; each file is limited to 128 KiB. Exit 0 means the offline report was produced; exit 2 means invalid input or a pin mismatch.

Rows with the same full hash are tracked together, without emitting that hash or endpoint. Redacted captures remain in separate short-reference buckets with unknown identity, even when the short reference equals one from a full-hash track. An omitted row is not an observation or evidence of absence. Consecutive samples within each track or bucket surface different outcome labels, uncertain or different origins, equal or reversed report clocks, unchecked slots, and a different observed label after a captured `consumed` for the same full hash. Repeated report digests are flagged. Labels are reported in input order, not blockchain order. Even matching origins are origin strings reported by the captures, not verified node identity; pins verify input bytes only. No observation difference proves a state change, failure, reorg or finality. The command never contacts a node or submits a transaction.

## Support triage from a pinned saved timeline (v5.0.0)

`python3 avm_message_watch.py triage --timeline timeline.json --timeline-sha256 EXPECTED_SHA256`

Pin the exact saved timeline (up to 256 KiB) and review a deterministic list of support categories, affected capture positions and concrete next steps. The output excludes endpoints, paths, full hashes and short references. It checks the timeline's internal structure but does not reopen or reverify the source captures; the source pin count is only what the timeline declares. The pin preserves bytes, not provenance or truth. This does not infer a chain transition, imply a transaction failed, verify finality or contact the network. A repeated capture is not independent evidence. Match or origin claims are taken from the saved evidence, not independently established.

Exit **0** means no review groups detected, **3** means review suggested, **2** means malformed/unreadable timeline, missing pin, or byte pin mismatch.
