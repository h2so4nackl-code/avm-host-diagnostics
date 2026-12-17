#!/usr/bin/env python3
"""Exercise the CLI against pinned official fixtures. No network calls."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
FIXTURES = {
    "93f806699ba4f81f123142272e5b5dd004a616b740afc95b0db82d3797aa45a2": (
        "c4a0e9e351e808164f28f133a88fab039e5c7bf354f48ec4b2f6f199e4257d87", "avm.account.init"),
    "8fad59f607992a187f4829e64417717a0378e40336032d6640c7ed90c3092887": (
        "8bbf066346ddb2c8945ae94624df7d9ce7b92618dbcaf50db8cfb12c54417131", "wallet.callback"),
}
STAND = "8f82adc6cf285a26dccd4426e4dc9d1fd812d41533afffb048789273e9eed451"
STAND_SHA = "4488ccb4f1e01f40b7aea689c9bba4901c042bfacac4b6f268b5aca6619ce3d9"


def read_exact(file, digest):
    data = file.read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, file
    return data


def main():
    if not 3 <= len(sys.argv) <= 6:
        raise SystemExit("usage: official_smoke.py SDK_CHECKOUT CLI_BINARY [V2_CLI_BINARY [V3_CLI_BINARY [V4_CLI_BINARY]]]")
    repo, cli = (Path(arg).resolve() for arg in sys.argv[1:3])
    legacy = [(str(i) + ".0.0", Path(arg).resolve()) for i, arg in enumerate(sys.argv[3:], 2)]
    assert subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip() == PIN
    fixtures = repo / "host/verification-tests/fixtures"
    shell = fixtures / "shellnet"
    stand = fixtures / "next-node-stand"
    profile = repo / "profiles/wasmtime-release-profile.v1"

    tests = 0
    version = subprocess.run([cli, "--version", "--json"], capture_output=True, check=True, text=True)
    metadata = json.loads(version.stdout)
    assert metadata == {"tool": "avm-block-receipt", "version": "5.0.0",
                        "receipt_schema": "avm.block-receipt.v1", "sdk_commit": PIN}
    tests += 1

    def check(fmt, block, profile, minters, opts=(), error=None):
        nonlocal tests
        proc = subprocess.run(
            [cli, "check", "--" + fmt, block, "--profile", profile, "--minters", minters, *opts],
            capture_output=True, timeout=30, text=True, check=False,
        )
        tests += 1
        if error is not None:
            assert proc.returncode == 2 and not proc.stdout and error in proc.stderr, proc
            return None
        assert proc.returncode == 0, proc
        receipt = json.loads(proc.stdout)
        assert receipt["schema"] == "avm.block-receipt.v1" and receipt["sdk_commit"] == PIN
        assert receipt["tool_version"] == "5.0.0"
        assert receipt["decision"]["status"] == "accepted"
        assert receipt["avm_commitment_matches"] is True
        assert receipt["bls_signatures"] == receipt["finality"] == "not_verified"
        return receipt

    for block_id, (digest, expected_event) in FIXTURES.items():
        p = shell / f"block-{block_id}.json"
        read_exact(p, digest)
        receipt = check("graphql", p, profile, shell / "system-minters.txt", ("--wire-only",))
        assert receipt["block_id"] == block_id and receipt["merkle_root_matches"] is True
        assert receipt["root_anchor"] == "unanchored" and receipt["scope"] == "wire_only"
        assert receipt["exact_config_matched"] is None
        matches = [e for e in receipt["events"] if e["event_name"] == expected_event]
        assert matches and any(
            e["tx_hash"] in receipt["consumed_message_hashes"] + receipt["same_block_local_message_hashes"]
            for e in matches
        )
        anchored = check("graphql", p, profile, shell / "system-minters.txt",
                         ("--wire-only", "--root", block_id))
        assert anchored["root_anchor"] == "caller_supplied"
        check("graphql", p, profile, shell / "system-minters.txt", error="configuration mismatch")
        options = ("--policy", "pinned-input", "--input-sha256", digest, "--wire-only")
        pinned = check("graphql", p, profile, shell / "system-minters.txt", options)
        assert pinned["decision"]["policy"] == "pinned-input"
        assert pinned["decision"]["checks"]["caller_input_sha256"] == "matched"
        assert pinned["decision"]["checks"]["network_config"] == "wire_only"
        check("graphql", p, profile, shell / "system-minters.txt",
              ("--policy", "pinned-input", "--wire-only"), error="requires --input-sha256")
        check("graphql", p, profile, shell / "system-minters.txt",
              ("--policy", "anchored-exact", "--input-sha256", digest, "--wire-only", "--root", block_id),
              error="forbids --wire-only")
        check("graphql", p, profile, shell / "system-minters.txt",
              ("--policy", "anchored-exact", "--input-sha256", digest),
              error="requires --graphql and --root")
        check("graphql", p, profile, shell / "system-minters.txt",
              ("--policy", "pinned-input", "--input-sha256", "0" * 64, "--wire-only"),
              error="input SHA-256 differs")

    p = stand / STAND
    stand_bytes = read_exact(p, STAND_SHA)
    exact = check("stored", p, stand / "wasmtime-release-profile.v1", stand / "system-minters.txt")
    assert exact["exact_config_matched"] is True and exact["scope"] == "exact_config"
    assert exact["block_id"] is None and exact["merkle_root_matches"] is None
    assert exact["consumed_message_hashes"] or exact["same_block_local_message_hashes"]
    check("stored", p, profile, stand / "system-minters.txt", error="configuration mismatch")
    pinned = check("stored", p, stand / "wasmtime-release-profile.v1", stand / "system-minters.txt",
                   ("--policy", "pinned-input", "--input-sha256", STAND_SHA))
    assert pinned["decision"]["checks"]["network_config"] == "matched"
    assert pinned["decision"]["checks"]["avm_merkle_leaf"] == "not_available"

    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "tampered.json"

        # Synthetic Merkle envelope for a genuine exact-config stand block.
        # Tests an accepted anchored-exact decision, not a real chain anchor.
        sig_end = 8 + int.from_bytes(stand_bytes[:8], "little")
        count = int.from_bytes(stand_bytes[sig_end:sig_end+8], "little")
        inner = stand_bytes[sig_end+8+4*count:]
        assert len(inner[8:]) == int.from_bytes(inner[:8], "little")
        assert inner.count(b"AVMP") == 1
        mark = inner.index(b"AVMP")
        merkle_leaves = [bytes([i])*32 for i in range(16)]
        merkle_leaves[9] = inner[mark+4:mark+36]
        level = merkle_leaves
        while len(level) > 1:
            level = [hashlib.sha256(level[i]+level[i+1]).digest() for i in range(0,len(level),2)]
        root = level[0].hex()
        envelope = {"data":{"blockchain":{"block":{
            "block_id": root,
            "block_merkle_tree_leaves": [leaf.hex() for leaf in merkle_leaves],
            "data": base64.b64encode(inner).decode(),
        }}}}
        path.write_text(json.dumps(envelope))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        opts = ("--policy", "anchored-exact", "--input-sha256", digest, "--root", root)
        anchored = check("graphql", path, stand / "wasmtime-release-profile.v1", stand / "system-minters.txt", opts)
        assert anchored["decision"]["policy"] == "anchored-exact"
        assert anchored["decision"]["checks"]["caller_input_sha256"] == "matched"
        assert anchored["decision"]["checks"]["caller_merkle_root"] == "matched"
        assert anchored["root_anchor"] == "caller_supplied"
        bundle = Path(temp)
        for src, name in [(stand / "wasmtime-release-profile.v1", "profile"),
                          (stand / "system-minters.txt", "minters")]:
            (bundle / name).write_bytes(src.read_bytes())

        def block_row(label, path, digest, root):
            return {"id": label, "graphql": path, "input_sha256": digest, "root": root}

        manifest = {
            "schema": "avm.block-receipt-manifest.v1",
            "profile": "profile",
            "profile_sha256": hashlib.sha256((bundle / "profile").read_bytes()).hexdigest(),
            "minters": "minters",
            "minters_sha256": hashlib.sha256((bundle / "minters").read_bytes()).hexdigest(),
            "blocks": [block_row("first", path.name, digest, root)],
        }

        def batch(expected):
            nonlocal tests
            manifest_path = bundle / "manifest.json"
            raw = json.dumps(manifest).encode()
            manifest_path.write_bytes(raw)
            proc = subprocess.run([cli, "batch", "--manifest", manifest_path],
                                  capture_output=True, timeout=30, check=False)
            tests += 1
            assert proc.returncode == expected, proc
            if expected == 2:
                assert not proc.stdout and proc.stderr
                return None
            report = json.loads(proc.stdout)
            assert report["schema"] == "avm.block-receipt-batch.v1"
            assert report["manifest_sha256"] == hashlib.sha256(raw).hexdigest()
            assert report["finality"] == report["bls_signatures"] == "not_verified"
            assert str(bundle).encode() not in proc.stdout
            return report

        strict = batch(0)
        assert strict["accepted"] == 1 and strict["rows"][0]["receipt"] == anchored
        manifest["blocks"].append(block_row("missing", "missing.json", digest, "0" * 64))
        mixed = batch(1)
        assert mixed["accepted"] == mixed["rejected"] == 1
        assert mixed["rows"][1]["reason"] == "receipt_check_failed"
        manifest["blocks"][1]["root"] = root.upper()
        batch(2)
        manifest["blocks"].pop()
        original = manifest["profile_sha256"]
        manifest["profile_sha256"] = "0" * 64
        assert batch(1)["rows"][0]["reason"] == "configuration_input_digest_mismatch"
        manifest["profile_sha256"] = original
        manifest["blocks"][0]["graphql"] = "../tampered.json"
        batch(2)
        manifest["blocks"][0]["graphql"] = path.name
        manifest["blocks"][0]["input_sha256"] = "0" * 64
        assert batch(1)["rows"][0]["reason"] == "capture_digest_mismatch"
        manifest["blocks"][0]["input_sha256"] = digest
        manifest["blocks"][0]["root"] = "0" * 64
        assert batch(1)["rows"][0]["reason"] == "caller_root_mismatch"
        manifest["blocks"][0]["root"] = root
        manifest["typo"] = True
        batch(2)
        del manifest["typo"]
        manifest["wire_only"] = True
        weak = batch(0)
        assert weak["scope"] == "wire_only" and weak["policy"] == "pinned-input"
        assert weak["rows"][0]["receipt"]["exact_config_matched"] is None

        manifest["wire_only"] = False
        strict = batch(0)
        manifest_path = bundle / "manifest.json"
        report_path = bundle / "report.json"

        def reverify(saved, expected, decision=None, wrong_manifest=False, wrong_report=False):
            nonlocal tests
            payload = saved if isinstance(saved, bytes) else json.dumps(saved).encode()
            report_path.write_bytes(payload)
            pin = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            report_pin = hashlib.sha256(payload).hexdigest()
            proc = subprocess.run(
                [cli, "reverify", "--manifest", manifest_path, "--manifest-sha256",
                 "0" * 64 if wrong_manifest else pin, "--report", report_path,
                 "--report-sha256", "0" * 64 if wrong_report else report_pin],
                capture_output=True, timeout=30, check=False,
            )
            tests += 1
            assert proc.returncode == expected, proc
            if expected == 2:
                assert not proc.stdout and proc.stderr
                return None
            result = json.loads(proc.stdout)
            assert result["schema"] == "avm.block-receipt-reverification.v1"
            assert result["decision"] == decision
            assert result["manifest_sha256"] == pin and result["report_sha256"] == report_pin
            assert result["finality"] == result["bls_signatures"] == "not_verified"
            assert str(bundle).encode() not in proc.stdout
            return result

        # Exact identity is JSON semantics, not whitespace/object key order.
        assert reverify(json.dumps(strict, sort_keys=True, indent=1).encode(), 0, "matched")["replayed_accepted"] == 1
        reverify(strict, 2, wrong_manifest=True)
        reverify(strict, 2, wrong_report=True)
        edited = json.loads(json.dumps(strict))
        edited["rows"][0]["receipt"]["events"].append({"edited": True})
        reverify(edited, 1, "mismatch")
        raw = json.dumps(strict)
        duplicate = raw.replace('"finality": "not_verified"', '"finality": "false", "finality": "not_verified"', 1)
        assert duplicate != raw
        reverify(duplicate.encode(), 2)
        def review(before, after, expected, wrong_pin=None):
            nonlocal tests
            left = bundle / "baseline.json"
            right = bundle / "candidate.json"
            left_bytes = before if isinstance(before, bytes) else json.dumps(before).encode()
            right_bytes = after if isinstance(after, bytes) else json.dumps(after).encode()
            left.write_bytes(left_bytes)
            right.write_bytes(right_bytes)
            left_pin = hashlib.sha256(left_bytes).hexdigest()
            right_pin = hashlib.sha256(right_bytes).hexdigest()
            proc = subprocess.run(
                [cli, "review", "--baseline", left, "--baseline-sha256",
                 "0" * 64 if wrong_pin == "left" else left_pin, "--candidate", right,
                 "--candidate-sha256", "0" * 64 if wrong_pin == "right" else right_pin],
                capture_output=True, timeout=30, check=False,
            )
            tests += 1
            assert proc.returncode == expected, proc
            if expected == 2:
                assert not proc.stdout and proc.stderr
                return None
            value = json.loads(proc.stdout)
            assert value["schema"] == "avm.block-receipt-review.v1"
            assert value["decision"] == ("equivalent" if expected == 0 else "review_required")
            assert value["baseline_sha256"] == left_pin and value["candidate_sha256"] == right_pin
            assert value["captures_replayed"] is False
            assert value["bls_signatures"] == value["finality"] == "not_verified"
            assert str(bundle).encode() not in proc.stdout
            return value

        def triage(value, expected, decision=None, wrong_pin=False):
            nonlocal tests
            triage_path = bundle / "review.json"
            raw = value if isinstance(value, bytes) else json.dumps(value).encode()
            triage_path.write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            proc = subprocess.run(
                [cli, "triage", "--review", triage_path, "--review-sha256",
                 "0" * 64 if wrong_pin else pin],
                capture_output=True, timeout=30, check=False,
            )
            tests += 1
            assert proc.returncode == expected, proc
            if expected == 2:
                assert not proc.stdout and proc.stderr
                return None
            result = json.loads(proc.stdout)
            assert result["schema"] == "avm.block-receipt-triage.v1"
            assert result["decision"] == decision
            assert result["review_sha256"] == "matched"
            assert result["captures_replayed"] is False
            assert result["finality"] == result["bls_signatures"] == "not_verified"
            assert str(bundle).encode() not in proc.stdout
            assert pin.encode() not in proc.stdout
            assert b"private_case_887" not in proc.stdout
            return result

        for version_text, original_cli in legacy:
            old_version = subprocess.check_output([original_cli, "--version", "--json"])
            assert json.loads(old_version)["version"] == version_text
            old_report = subprocess.check_output([original_cli, "batch", "--manifest", manifest_path], timeout=30)
            assert reverify(old_report, 0, "matched")["saved_tool_version"] == version_text
            assert review(old_report, strict, 0)["counts"]["unchanged"] == 1
            if version_text == "4.0.0":
                left = bundle / "actual-legacy-report.json"
                left.write_bytes(old_report)
                legacy_pin = hashlib.sha256(old_report).hexdigest()
                legacy_review = subprocess.check_output(
                    [original_cli, "review", "--baseline", left, "--baseline-sha256", legacy_pin,
                     "--candidate", left, "--candidate-sha256", legacy_pin], timeout=30)
                assert triage(legacy_review, 0, "clear")["source_review_version"] == "4.0.0"

        # Differences are about saved evidence, not new proof validation.
        unchanged = review(strict, strict, 0)
        assert not triage(unchanged, 0, "clear")["critical"]
        triage(unchanged, 2, wrong_pin=True)
        invalid_review = json.loads(json.dumps(unchanged))
        invalid_review["counts"]["unchanged"] += 1
        triage(invalid_review, 2)
        invalid_review = json.loads(json.dumps(unchanged))
        invalid_review["decision"] = "review_required"
        triage(invalid_review, 2)
        invalid_review = json.loads(json.dumps(unchanged))
        invalid_review["rows"][0]["classification"] = "missing"
        triage(invalid_review, 2)
        invalid_review = json.loads(json.dumps(unchanged))
        invalid_review["rows"].append(invalid_review["rows"][0])
        triage(invalid_review, 2)
        duplicate_review = json.dumps(unchanged).replace('"scope_downgrade": false', '"scope_downgrade": true, "scope_downgrade": false')
        assert duplicate_review != json.dumps(unchanged)
        triage(duplicate_review.encode(), 2)
        review(strict, strict, 2, wrong_pin="left")
        review(strict, strict, 2, wrong_pin="right")
        review(strict, duplicate.encode(), 2)
        relabeled = json.loads(json.dumps(strict))
        relabeled["rows"][0]["id"] = "private_case_887"
        difference = review(strict, relabeled, 1)
        assert difference["counts"]["added"] == difference["counts"]["missing"] == 1
        result = triage(difference, 1, "evidence_drift")
        assert {item["code"] for item in result["drift"]} == {"added", "missing"}
        duplicate_row = json.loads(json.dumps(strict))
        duplicate_row["rows"].append(duplicate_row["rows"][0])
        duplicate_row["accepted"] += 1
        review(strict, duplicate_row, 2)
        corrupted_summary = json.loads(json.dumps(strict))
        corrupted_summary["rows"][0]["events"] += 1
        review(strict, corrupted_summary, 2)
        wrong_counts = json.loads(json.dumps(strict))
        wrong_counts["rejected"] = 1
        review(strict, wrong_counts, 2)
        edited = json.loads(json.dumps(strict))
        edited["rows"][0]["receipt"]["same_block_local_message_hashes"].append("5" * 64)
        drift = review(strict, edited, 1)
        assert drift["counts"]["changed"] == 1 and drift["rows"][0]["changed_fields"] == ["receipt"]
        manifest["wire_only"] = True
        weaker = batch(0)
        downside = review(strict, weaker, 1)
        assert downside["scope_downgrade"] is True
        assert triage(downside, 3, "critical")["critical"][0]["code"] == "scope_downgrade"
        downside["scope_downgrade"] = False
        triage(downside, 2)
        assert review(weaker, strict, 1)["scope_downgrade"] is False
        manifest["wire_only"] = False
        batch(0)
        failed = json.loads(json.dumps(strict))
        failed["rows"] = [{"id": "first", "status": "rejected", "reason": "capture_digest_mismatch"}]
        failed["accepted"] = 0
        failed["rejected"] = 1
        assert review(strict, failed, 1)["counts"]["rejected"] == 1
        assert review(failed, strict, 1)["counts"]["recovered"] == 1
        rejected = review(failed, failed, 1)
        assert rejected["counts"]["rejected"] == 1
        result = triage(rejected, 3, "critical")
        assert result["critical"][0]["code"] == "candidate_rejections"
        manifest["blocks"].append(block_row("missing", "missing.json", digest, "0" * 64))
        mixed = batch(1)
        assert reverify(mixed, 1, "matched")["replayed_rejected"] == 1
        manifest["blocks"].pop()
        batch(0)
        # New provenance is compared even if output data would otherwise agree.
        manifest_path.write_bytes(manifest_path.read_bytes() + b"\n")
        reverify(strict, 1, "mismatch")
        manifest_path.write_bytes(manifest_path.read_bytes().strip())
        path.write_text("changed bytes")
        assert reverify(strict, 1, "mismatch")["replayed_accepted"] == 0
        check("graphql", path, stand / "wasmtime-release-profile.v1", stand / "system-minters.txt", opts,
              error="input SHA-256 differs")
        block_id = next(iter(FIXTURES))
        p = shell / f"block-{block_id}.json"
        args = ("--wire-only",)
        check("graphql", p, profile, shell / "system-minters.txt", (*args, "--root", "0" * 64),
              error="caller-supplied anchor")

        doc = json.loads(p.read_bytes())
        block = doc["data"]["blockchain"]["block"]
        leaves = block["block_merkle_tree_leaves"]
        old_leaf = leaves[2]
        leaves[2] = "0" * 64 if old_leaf != "0" * 64 else "1" * 64
        path.write_text(json.dumps(doc))
        check("graphql", path, profile, shell / "system-minters.txt", args, error="Merkle root differs")
        leaves[2] = old_leaf

        compressed = base64.b64decode(block["data"])
        raw = bytearray(subprocess.run(["zstd", "-qdc"], input=compressed, capture_output=True, check=True).stdout)
        assert raw.count(b"AVMP") == 1
        offset = raw.index(b"AVMP")
        raw[offset + 4 + 32 + 8 + 100] ^= 1  # alter the AVM header on this pinned fixture
        block["data"] = base64.b64encode(raw).decode()  # exercises raw encoding too
        path.write_text(json.dumps(doc))
        check("graphql", path, profile, shell / "system-minters.txt", args, error="AVM commitment rejected")

    print(f"{tests} CLI cases passed (real pinned Shellnet + next-node stand, offline).")


if __name__ == "__main__":
    main()
