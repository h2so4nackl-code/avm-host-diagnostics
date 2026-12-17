#!/usr/bin/env python3
"""Offline integration for three tools using historical SDK and loopback fixtures."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
EVENT_SHA = "acbcb8ea59f2637642f1c0cbd661661b2239d5001924522e4ca9b06ae44a8caf"
BLOCKS = {
    "93f806699ba4f81f123142272e5b5dd004a616b740afc95b0db82d3797aa45a2":
        "c4a0e9e351e808164f28f133a88fab039e5c7bf354f48ec4b2f6f199e4257d87",
    "8fad59f607992a187f4829e64417717a0378e40336032d6640c7ed90c3092887":
        "8bbf066346ddb2c8945ae94624df7d9ce7b92618dbcaf50db8cfb12c54417131",
}


def call(*args, expected=0):
    p = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=30)
    if p.returncode != expected:
        raise RuntimeError(f"expected exit {expected}, got {p.returncode}: {p.stderr.strip()[:400]}")
    return p.stdout


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", required=True, type=Path, help="Local clean SDK checkout at " + PIN)
    parser.add_argument("--block-cli", required=True, type=Path, help="Built avm-block-receipt executable")
    parser.add_argument("--legacy-block-cli", type=Path, help="Optional trusted v2.0.0, v3.0.0 or v4.0.0 executable for readback compatibility")
    ns = parser.parse_args()
    sdk, block_cli = ns.sdk.resolve(), ns.block_cli.resolve()
    version = json.loads(call(block_cli, "--version", "--json"))
    require(version["version"] == "5.0.0" and version["receipt_schema"] == "avm.block-receipt.v1"
            and version["sdk_commit"] == PIN, "wrong Block Receipt release")
    require(call("git", "-C", sdk, "rev-parse", "HEAD").strip() == PIN, "SDK revision mismatch")
    require(not call("git", "-C", sdk, "status", "--porcelain").strip(), "SDK checkout must be clean")
    fixture = sdk / "host/verification-tests/fixtures/shellnet"
    events = fixture / "events.json"
    blocks = [(fixture / f"block-{block_id}.json", digest) for block_id, digest in BLOCKS.items()]
    for path, digest in [(events, EVENT_SHA), *blocks]:
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"fixture changed: {path.name}")
    index = Path(__file__).resolve().parent / "event-index/avm_event_index.py"
    ix = (sys.executable, "-B", index)
    with tempfile.TemporaryDirectory(prefix="avm074-test-") as tmp:
        db, receipt = Path(tmp) / "events.sqlite", Path(tmp) / "receipt.json"
        call(*ix, "init", "--db", db)
        call(*ix, "ingest", "--db", db, "--network", "shellnet", "--expect-sha256", EVENT_SHA, events)
        provenance = json.loads(call(*ix, "check-snapshot", "--db", db, "--network", "shellnet",
                                     "--expect-sha256", EVENT_SHA, events))
        require(provenance["result"] == "snapshot_matches_index" and
                provenance["expected_hash_matches"] is True and provenance["index_linked_rows"] == 5,
                "snapshot and index do not match")
        coverage = json.loads(call(*ix, "coverage", "--db", db, "--network", "shellnet"))
        require(coverage["event_rows"] == 5 and coverage["observed_blocks"] == 5
                and coverage["network_coverage"] == "unknown", "wrong coverage or scope")
        snapshot_copy = Path(tmp) / "same-events.json"
        snapshot_copy.write_bytes(events.read_bytes() + b"\n")
        compared = json.loads(call(*ix, "compare-snapshots", "--network", "shellnet",
                                   "--baseline-sha256", EVENT_SHA, events, snapshot_copy))
        require(compared["counts"]["unchanged"] == 5 and not compared["same_bytes"],
                "rewrapped snapshot changed observational comparison")
        dataset = json.loads(events.read_bytes())
        dataset["data"]["blockchain"]["avm_events"]["edges"].pop()
        snapshot_copy.write_text(json.dumps(dataset), encoding="utf-8")
        compared = json.loads(call(*ix, "compare-snapshots", "--network", "shellnet",
                                   "--policy", "preserve-baseline", events, snapshot_copy, expected=3))
        require(len(compared["baseline_only"]) == 1, "missing event not detected")
        total = 0
        for block, digest in blocks:
            command = (block_cli, "check", "--graphql", block, "--profile",
                       sdk / "profiles/wasmtime-release-profile.v1", "--minters", fixture / "system-minters.txt",
                       "--wire-only", "--policy", "pinned-input", "--input-sha256")
            require(not call(*command, "0" * 64, expected=2).strip(), "wrong SHA-256 emitted a receipt")
            text = call(*command, digest)
            report = json.loads(text)
            require(report["scope"] == "wire_only" and report["root_anchor"] == "unanchored", "unexpected receipt assurance")
            require(report["avm_commitment_matches"] is True, "AVM commitment not checked")
            require(report["decision"]["policy"] == "pinned-input" and
                    report["decision"]["checks"]["caller_input_sha256"] == "matched", "input digest not checked")
            receipt.write_text(text, encoding="utf-8")
            audit = json.loads(call(*ix, "audit", "--db", db, "--network", "shellnet", receipt))
            require(audit["result"] == "observed_identities_match" and audit["matched_count"] >= 1, "events did not match")
            require(audit["finality"] == audit["bls_signatures"] == "not_verified", "overstated proof")
            total += audit["matched_count"]
        # These roots identify pinned historical fixtures, not independently
        # authenticated block attestations. We deliberately require wire-only.
        bundle = Path(tmp) / "batch"
        bundle.mkdir()
        shutil.copyfile(sdk / "profiles/wasmtime-release-profile.v1", bundle / "profile")
        shutil.copyfile(fixture / "system-minters.txt", bundle / "minters")
        manifest = {
            "schema": "avm.block-receipt-manifest.v1",
            "profile": "profile",
            "profile_sha256": "0e36e6ce01596e053766ce7ab04f3bdb0fdbb05f96db3da3ed6326be4422ae68",
            "minters": "minters",
            "minters_sha256": "77f773476bbd14e3a697043158d7c36ba5635c51dc0ae4d99499fdac4db05db2",
            "wire_only": True, "blocks": [],
        }
        for i, ((block_id, digest), (source, _)) in enumerate(zip(BLOCKS.items(), blocks)):
            name = f"capture-{i}.json"
            shutil.copyfile(source, bundle / name)
            manifest["blocks"].append({"id": f"capture-{i}", "graphql": name,
                                       "root": block_id, "input_sha256": digest})
        path = bundle / "manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        batch_text = call(block_cli, "batch", "--manifest", path)
        batch = json.loads(batch_text)
        saved_batch = bundle / "saved-batch.json"
        saved_batch.write_text(batch_text, encoding="utf-8")
        manifest_digest = hashlib.sha256(path.read_bytes()).hexdigest()
        report_digest = hashlib.sha256(saved_batch.read_bytes()).hexdigest()
        def reverify(report_file, digest, expected=0):
            return json.loads(call(block_cli, "reverify", "--manifest", path, "--manifest-sha256",
                                   manifest_digest, "--report", report_file, "--report-sha256", digest,
                                   expected=expected))
        again = reverify(saved_batch, report_digest)
        require(again["decision"] == "matched", "exact batch did not reproduce")
        changed = json.loads(batch_text)
        changed["rows"][0]["receipt"]["events"][0]["event_name"] = "changed"
        edited = bundle / "edited-batch.json"
        edited.write_text(json.dumps(changed), encoding="utf-8")
        require(reverify(edited, hashlib.sha256(edited.read_bytes()).hexdigest(), expected=1)["decision"]
                == "mismatch", "edited receipt was not detected with newly calculated digest")
        def review(candidate, digest, expected=0):
            return json.loads(call(block_cli, "review", "--baseline", saved_batch,
                                   "--baseline-sha256", report_digest, "--candidate", candidate,
                                   "--candidate-sha256", digest, expected=expected))
        require(review(saved_batch, report_digest)["decision"] == "equivalent",
                "saved report failed exact comparison")
        if ns.legacy_block_cli:
            legacy = ns.legacy_block_cli.resolve()
            require(json.loads(call(legacy, "--version", "--json"))["version"] in {"2.0.0", "3.0.0", "4.0.0"},
                    "legacy executable must be 2.0.0, 3.0.0 or 4.0.0")
            old = bundle / "old-batch.json"
            old.write_text(call(legacy, "batch", "--manifest", path), encoding="utf-8")
            old_digest = hashlib.sha256(old.read_bytes()).hexdigest()
            require(reverify(old, old_digest)["decision"] == "matched",
                    "legacy batch did not reproduce using v4")
            require(review(old, old_digest)["decision"] == "equivalent",
                    "version labels alone triggered a review")
        require(batch["accepted"] == 2 and batch["rejected"] == 0
                and batch["scope"] == "wire_only" and batch["finality"] == "not_verified",
                "wrong batch result or overstated assurance")
        batch_total = 0
        for row in batch["rows"]:
            receipt.write_text(json.dumps(row["receipt"]), encoding="utf-8")
            audit = json.loads(call(*ix, "audit", "--db", db, "--network", "shellnet", receipt))
            require(audit["result"] == "observed_identities_match", "batch handoff mismatch")
            batch_total += audit["matched_count"]
        require(batch_total == total == 2, "batch changed observed event count")
        before_bytes = db.read_bytes()
        audit_cmd = (*ix, "audit-batch", "--db", db, "--network", "shellnet")
        all_audit = json.loads(call(*audit_cmd, "--expect-sha256", report_digest, saved_batch))
        require(all_audit["result"] == "observed_identities_match"
                and all_audit["counts"]["observed_identities_match"] == 2
                and db.read_bytes() == before_bytes, "batch audit failed or wrote to the index")
        db2 = bundle / "replica.sqlite"
        call(*ix, "init", "--db", db2)
        call(*ix, "ingest", "--db", db2, "--network", "shellnet", "--expect-sha256", EVENT_SHA, events)
        replica_before = db2.read_bytes()
        def replica_audit(expected=0):
            return json.loads(call(*ix, "audit-replicas", "--left-db", db, "--right-db", db2,
                                   "--network", "shellnet", "--expect-sha256", report_digest,
                                   saved_batch, expected=expected))
        replica = replica_audit()
        require(replica["result"] == "dual_observed_identities_match"
                and replica["counts"]["dual_observed_identities_match"] == 2
                and replica["independent_provenance"] == "not_verified" and db.read_bytes() == before_bytes
                and db2.read_bytes() == replica_before, "replica audit failed or changed a database")
        # A newly initialized replica has no observations. Match on one index
        # must not hide missing data on the other.
        db2.unlink()
        call(*ix, "init", "--db", db2)
        raw_replica = call(*ix, "audit-replicas", "--left-db", db, "--right-db", db2,
                           "--network", "shellnet", saved_batch, expected=3)
        missing = json.loads(raw_replica)
        replica_report = bundle / "replica-audit.json"
        replica_report.write_text(raw_replica, encoding="utf-8")
        replica_triage = call(*ix, "triage-replicas", "--expect-sha256",
                              hashlib.sha256(replica_report.read_bytes()).hexdigest(),
                              replica_report, expected=3)
        require(json.loads(replica_triage)["result"] == "findings_need_follow_up" and
                all(x not in replica_triage for x in BLOCKS) and "capture-" not in replica_triage,
                "replica triage did not report missing data safely")
        require(missing["result"] == "replica_audit_has_findings"
                and missing["counts"]["missing_observations"] == 2,
                "missing replica data did not trigger a finding")
        manifest["blocks"][1]["input_sha256"] = "0"*64
        path.write_text(json.dumps(manifest), encoding="utf-8")
        mixed_file = bundle / "mixed.json"
        mixed_file.write_text(call(block_cli, "batch", "--manifest", path, expected=1), encoding="utf-8")
        mixed = json.loads(mixed_file.read_bytes())
        mixed_digest = hashlib.sha256(mixed_file.read_bytes()).hexdigest()
        review_file = bundle / "review.json"
        review_file.write_text(call(block_cli, "review", "--baseline", saved_batch,
                                    "--baseline-sha256", report_digest, "--candidate", mixed_file,
                                    "--candidate-sha256", mixed_digest, expected=1), encoding="utf-8")
        require(json.loads(review_file.read_bytes())["decision"] == "review_required",
                "rejected evidence did not block comparison")
        triaged = call(block_cli, "triage", "--review", review_file, "--review-sha256",
                       hashlib.sha256(review_file.read_bytes()).hexdigest(), expected=3)
        require(json.loads(triaged)["decision"] == "critical" and
                all(x not in triaged for x in BLOCKS) and "capture-" not in triaged,
                "block triage did not flag the rejection safely")
        mixed_audit = json.loads(call(*audit_cmd, mixed_file, expected=3))
        require(mixed_audit["counts"]["source_receipt_rejected"] == 1
                and mixed_audit["counts"]["observed_identities_match"] == 1,
                "batch audit did not keep rejection separate")
        require(mixed["accepted"] == mixed["rejected"] == 1
                and "receipt" not in mixed["rows"][1], "rejected row emitted a receipt")
        # Node outcomes here are simulated; block receipts above use historical SDK bytes.
        watch_dir = Path(__file__).resolve().parent / "message-watch"
        sys.path.insert(0, str(watch_dir))
        from test_avm_message_watch import mock_node, envelope
        watch = (sys.executable, "-B", watch_dir / "avm_message_watch.py")
        msg_hash = "b3e4992126cb54c6bac4f0146f39c5c827d37aa9e3b6786c26240f44a0a06950"
        observed = bundle / "watch.json"
        earlier = bundle / "watch-earlier.json"
        later = bundle / "watch-later.json"
        with mock_node([(200, envelope("consumed", msg_hash), {})]*2 +
                       [(200, envelope("queued", msg_hash), {})]) as (origin, calls):
            for args in [("--include-identifiers",), ()]:
                observed.write_text(call(*watch, "--endpoint", origin, "--hash", msg_hash, *args),
                                    encoding="utf-8")
                if args:
                    earlier.write_bytes(observed.read_bytes())
                report_text = call(*watch, "reconcile", "--watch", observed, "--receipt", saved_batch,
                                   "--watch-sha256", hashlib.sha256(observed.read_bytes()).hexdigest(),
                                   "--receipt-sha256", report_digest)
                found = json.loads(report_text)
                key = "observed_in_accepted_receipt" if args else "redacted_hash_unknown"
                require(found["summary"][key] == 1 and not found["finality_verified"]
                        and msg_hash not in report_text and origin not in report_text,
                        "message correlation failed or exposed identifiers")
            later.write_text(call(*watch, "--endpoint", origin, "--hash", msg_hash, "--include-identifiers",
                                  expected=4), encoding="utf-8")
            timeline_text = call(*watch, "timeline", "--report", earlier, "--report", later,
                                 "--pin", "1=" + hashlib.sha256(earlier.read_bytes()).hexdigest(),
                                 "--pin", "2=" + hashlib.sha256(later.read_bytes()).hexdigest(),
                                 "--require-pins")
            timeline = json.loads(timeline_text)
            require(timeline["schema"] == "avm-message-watch/timeline-v1" and len(timeline["results"]) == 1
                    and timeline["summary"]["consumed_followed_by_other_outcome"] == 1
                    and timeline["summary"]["full_hash_tracks"] == 1 and not timeline["finality_verified"]
                    and msg_hash not in timeline_text and origin not in timeline_text,
                    "timeline did not retain a single redacted track")
            time_file = bundle / "timeline.json"
            time_file.write_text(timeline_text, encoding="utf-8")
            support = call(*watch, "triage", "--timeline", time_file, "--timeline-sha256",
                           hashlib.sha256(time_file.read_bytes()).hexdigest(), expected=3)
            require(json.loads(support)["status"] == "review_suggested" and msg_hash not in support
                    and origin not in support, "message status discrepancy did not become safe triage")
            require(calls == [("GET", "/v2/avm/messages/" + msg_hash, None, None)]*3,
                    "check was not loopback GET only")
        print(f"PASS: {total} event identities across {len(blocks)} pinned historical blocks,"
              " reviewed, replayed and audited on two indexes; loopback timeline, drift controls and all three triage commands passed;"
              " no finality or BLS verification")


if __name__ == "__main__":
    main()
