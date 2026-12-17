# AVM Host Diagnostics v5.0.0

Three off-chain tools for investigating Acki Nacki AVM SDK 0.7.4 incidents. Inspect saved evidence locally, separate discrepancies from missing data, and generate redacted support summaries. These are community tools, not an official SDK release.

| Tool | What it does | v5.0 addition |
| --- | --- | --- |
| [Block Receipt](block-receipt/) | Checks commitments against archived block captures, generates receipts, replays a batch, and compares two saved reports. | Triage a SHA-256-pinned review and flag rejected captures or weaker verification. |
| [Event Index](event-index/) | Indexes saved GraphQL event observations in SQLite; compares them against receipts and against a second local index. | Turn a saved replica audit into a prioritized follow-up checklist. |
| [Message Status Watch](message-watch/) | Reads existing message status with GET, compares saved observations, and correlates exact hashes with receipts. | Triage a SHA-256-pinned timeline without revealing message references or node URLs. |

## Get started

- Python 3.10+ for Event Index, Message Status Watch and the test runner.
- Rust/Cargo and the pinned SDK host dependencies for Block Receipt. See its README for build commands and profiles.
- Run `python3 verify_suite.py` from the repository root for the standard-library Python suites. For the historical Shellnet integration, add the pinned SDK checkout and built Block Receipt executable as described in [START-HERE.md](START-HERE.md).
- See [TESTED.md](TESTED.md) for what was run. The shipping package is source-only; it includes neither licensed SDK source nor compiled binaries.

## Evidence boundaries

A digest checks file integrity against a separately obtained reference. A matching receipt does not establish trust in the supplied root, verify BLS signatures, certify finality, or prove Mainnet compatibility. Two local indexes can agree without being independent. A node's status is an observation, not a confirmed on-chain transition. None of these tools signs or submits transactions.

Compatibility reference: [AVM SDK 0.7.4 at 54ec233](https://github.com/gosh-sh/avm-sdk/commit/54ec233286adc07a53f33545bb41cd3f2a5305f2). The SDK host dependencies are governed by the upstream [Acki Nacki Node License](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/LICENSE.md); do not assume MIT terms apply to them.
