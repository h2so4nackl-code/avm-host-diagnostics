from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("avm_event_index.py")
PIN = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
FIXTURE_HASH = "acbcb8ea59f2637642f1c0cbd661661b2239d5001924522e4ca9b06ae44a8caf"

def event(at="00a", seq=0, name="wallet.callback"):
    return {"chain_order": at, "block_id": "a"*64, "tx_hash": "b"*64,
            "lt": "18446744073709551615", "time": 1797425963, "seq": seq, "kind": "EXTERNAL",
            "event_class": "11220642207492267559", "event_name": name,
            "src_dapp_id": "c"*64, "src_account": "d"*64, "topics": ["b"*64],
            "fields": [{"name": "amount", "type": "u128", "value": "340282366920938463463374607431768211455"},
                       {"name": "extra", "type": "data", "value": ""}]}

def snapshot(rows):
    return {"data": {"blockchain": {"avm_events": {"edges": [{"node": r} for r in rows]}}}}

def receipt(rows):
    keys = ("tx_hash", "lt", "src_dapp_id", "src_account", "event_name")
    return {"schema": "avm.block-receipt.v1", "sdk_commit": PIN, "block_id": "a"*64,
            "scope": "wire_only", "merkle_root_matches": True, "root_anchor": "unanchored",
            "bls_signatures": "not_verified", "finality": "not_verified",
            "events": [dict(((k, r[k]) for k in keys), event_index=i) for i, r in enumerate(rows)]}

class CLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "events with space #1.sqlite"
        self.path = self.root / "capture.json"
        self.run_cli("init")

    def run_cli(self, command, *args, status=0):
        r = subprocess.run([sys.executable, str(TOOL), command, "--db", str(self.db), *map(str, args)],
                           check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, status, (r.stdout, r.stderr))
        return r

    def write(self, obj, path=None):
        path = self.path if path is None else path
        path.write_text(json.dumps(obj), encoding="utf-8")
        return path

    def ingest(self, rows, *args, status=0):
        return self.run_cli("ingest", "--network", "shellnet", self.write(snapshot(rows)), *args, status=status)

    def query(self, *args):
        return json.loads(self.run_cli("query", "--network", "shellnet", *args).stdout)

    def test_import_idempotence_and_precision(self):
        first = json.loads(self.ingest([event()]).stdout)
        second = json.loads(self.ingest([event(), event()]).stdout)
        self.assertEqual((first["inserted"], second["inserted"], second["duplicate_rows"]), (1, 0, 2))
        row = self.query()["events"][0]
        self.assertEqual(row["event"], event())
        self.assertEqual(row["scope"], "indexer_observation_only")
        self.assertEqual(set(row["source_sha256"]), {first["snapshot_sha256"], second["snapshot_sha256"]})

    def test_identical_source_import_does_not_duplicate_link(self):
        first = json.loads(self.ingest([event()]).stdout)
        second = json.loads(self.ingest([event()]).stdout)
        self.assertEqual(first["snapshot_sha256"], second["snapshot_sha256"])
        self.assertEqual(second["observation_links_added"], 0)

    def test_filters_and_pagination(self):
        self.ingest([event("00c"), event(), event("00b", name="avm.account.init")])
        one = self.query("--limit", 1)
        self.assertEqual(one["next_after"], "00a")
        self.assertEqual([r["event"]["chain_order"] for r in self.query("--after", one["next_after"])["events"]],
                         ["00b", "00c"])
        self.assertEqual(len(self.query("--event", "wallet.callback", "--block", "a"*64, "--tx", "b"*64,
                                        "--address", "c"*64 + "::" + "d"*64)["events"]), 2)
        self.assertEqual(self.query("--event", "' OR 1=1 --")["events"], [])

    def test_jsonl_export_separates_records(self):
        self.ingest([event(), event("00b", 1)])
        lines = self.run_cli("query", "--network", "shellnet", "--jsonl").stdout.splitlines()
        self.assertEqual([json.loads(l)["event"]["seq"] for l in lines], [0, 1])

    def test_network_separation(self):
        self.ingest([event()])
        self.run_cli("ingest", "--network", "other", self.write(snapshot([event(name="different")])))
        self.assertEqual(self.query()["events"][0]["event"]["event_name"], "wallet.callback")
        self.assertEqual(json.loads(self.run_cli("query", "--network", "other").stdout)["events"][0]["event"]["event_name"],
                         "different")

    def test_conflict_rolls_back_events_and_source(self):
        self.ingest([event()])
        original = self.query()
        r = self.ingest([event("00b"), event(name="different")], status=2)
        self.assertIn("conflicting event", r.stderr)
        self.assertEqual(self.query(), original)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 1)

    def test_graphql_errors_and_duplicate_keys_refused(self):
        self.write(dict(snapshot([event()]), errors=[{"message": "partial"}]))
        r = self.run_cli("ingest", "--network", "shellnet", self.path, status=2)
        self.assertIn("GraphQL response", r.stderr)
        self.path.write_text('{"data": {}, "data": {}}', encoding="utf-8")
        self.assertIn("duplicate JSON key", self.run_cli("ingest", "--network", "shellnet", self.path, status=2).stderr)
        self.assertEqual(self.query()["events"], [])

    def test_sha_mismatch(self):
        bad = self.ingest([event()], "--expect-sha256", "0"*64, status=2)
        self.assertIn("snapshot SHA-256 mismatch", bad.stderr)
        self.assertEqual(self.query()["events"], [])

    def test_shape_and_field_validation(self):
        for key, value in (("lt", "18446744073709551616"), ("event_class", "01"), ("time", True),
                           ("src_account", "0:ignored"), ("topics", [4]), ("fields", [{"name": "v", "type": "data", "value": None}])):
            with self.subTest(key=key):
                row = event()
                row[key] = value
                self.ingest([row], status=2)
        self.assertEqual(self.query()["events"], [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_non_regular_refused(self):
        os.mkfifo(self.path)
        r = self.run_cli("ingest", "--network", "shellnet", self.path, status=2)
        self.assertIn("regular non-symlink", r.stderr)

    def test_oversized_refused(self):
        with self.path.open("wb") as fd:
            fd.truncate(16 * 1024 * 1024 + 1)
        self.assertIn("16 MiB", self.run_cli("ingest", "--network", "shellnet", self.path, status=2).stderr)

    def test_init_will_not_overwrite_existing_index(self):
        self.ingest([event()])
        self.run_cli("init", status=2)
        self.assertEqual(len(self.query()["events"]), 1)

    def test_audit_subset_does_not_claim_completeness(self):
        self.ingest([event()])
        matched = json.loads(self.run_cli("audit", "--network", "shellnet",
                                         self.write(receipt([event(), event(name="other")]))).stdout)
        self.assertEqual((matched["observed_count"], matched["matched_count"], matched["receipt_count"]), (1, 1, 2))
        self.assertEqual(matched["finality"], "not_verified")
        self.assertEqual(matched["receipt_only"][0]["event_name"], "other")
        gate = json.loads(self.run_cli("audit", "--network", "shellnet", "--expect-complete",
                                      self.path, status=3).stdout)
        self.assertEqual(gate["result"], "identity_mismatch")

    def test_audit_uses_multiset_and_rejects_mismatch(self):
        self.ingest([event(), event("00b", 1)])
        report = json.loads(self.run_cli("audit", "--network", "shellnet", self.write(receipt([event()])), status=3).stdout)
        self.assertEqual(report["matched_count"], 1)
        self.assertEqual(report["observed_but_not_in_receipt"][0]["count"], 1)

    def test_audit_empty_is_inconclusive(self):
        report = json.loads(self.run_cli("audit", "--network", "shellnet", self.write(receipt([])), status=3).stdout)
        self.assertEqual(report["result"], "no_observations")

    def test_audit_rejects_altered_pin_unsupported_claims_and_bad_ordinals(self):
        base = receipt([event(), event("00b")])
        for alteration in (dict(sdk_commit="0"*40), dict(finality="verified"),
                           dict(merkle_root_matches=False)):
            self.run_cli("audit", "--network", "shellnet", self.write(dict(base, **alteration)), status=2)
        duplicates = deepcopy(base)
        duplicates["events"][1]["event_index"] = 0
        self.run_cli("audit", "--network", "shellnet", self.write(duplicates), status=2)

    def test_coverage_counts_unique_events_separately_from_captures(self):
        first = event()
        second = dict(event("00b", 1), block_id="e"*64, time=1797425964)
        self.ingest([first, second])
        self.ingest([first])
        self.run_cli("ingest", "--network", "other", self.write(snapshot([second])))
        c = json.loads(self.run_cli("coverage", "--network", "shellnet", "--limit", 1).stdout)
        self.assertEqual((c["event_rows"], c["observed_blocks"], c["source_count"], c["observation_links"]),
                         (2, 2, 2, 3))
        self.assertEqual(c["network_coverage"], "unknown")
        self.assertEqual(c["block_completeness"], "unknown")
        self.assertEqual(c["blocks"][0]["source_count"], 2)
        self.assertEqual(c["blocks"][0]["observation_links"], 2)
        page = json.loads(self.run_cli("coverage", "--network", "shellnet", "--after-block", c["next_after_block"]).stdout)
        self.assertEqual([x["block_id"] for x in page["blocks"]], ["e"*64])
        self.assertIsNone(page["next_after_block"])

    def test_coverage_empty_index_is_not_complete(self):
        c = json.loads(self.run_cli("coverage", "--network", "shellnet").stdout)
        self.assertEqual((c["blocks"], c["source_count"], c["event_rows"]), ([], 0, 0))
        self.assertEqual(c["network_coverage"], "unknown")
        self.assertIsNone(c["min_event_time"])

    def test_check_snapshot_exact_and_duplicate_rows(self):
        self.ingest([event(), event()])
        sha = hashlib.sha256(self.path.read_bytes()).hexdigest()
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", "--expect-sha256", sha, self.path).stdout)
        self.assertEqual(report["result"], "snapshot_matches_index")
        self.assertTrue(report["expected_hash_matches"])
        self.assertEqual((report["snapshot_rows"], report["snapshot_unique_rows"], report["index_linked_rows"]), (2, 1, 1))
        self.assertEqual(report["origin"], "not_verified")
        self.assertEqual(report["finality"], "not_verified")

    def test_check_snapshot_whitespace_changes_identity_and_pinned_bytes(self):
        self.ingest([event()])
        original = self.path.read_bytes()
        sha = hashlib.sha256(original).hexdigest()
        self.path.write_bytes(original + b"\n")
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", self.path, status=3).stdout)
        self.assertEqual(report["result"], "snapshot_not_indexed")
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", "--expect-sha256", sha,
                                         self.path, status=3).stdout)
        self.assertEqual(report["result"], "expected_hash_mismatch")

    def test_check_snapshot_reports_changed_missing_and_extra(self):
        self.ingest([event(), event("00b", 1)])
        sha = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.ingest([event("00c", 2)])
        self.write(snapshot([event(), event("00b", 1)]))
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE events SET body='{}' WHERE chain_order='00a'")
            db.execute("DELETE FROM observations WHERE chain_order='00b'")
            db.execute("INSERT INTO observations VALUES ('shellnet','00c',?)", (sha,))
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", self.path, status=3).stdout)
        self.assertEqual(report["result"], "index_mismatch")
        self.assertEqual(report["missing_index_rows"], ["00b"])
        self.assertEqual(report["different_index_rows"], ["00a"])
        self.assertEqual(report["unexpected_index_rows"], ["00c"])

    def test_check_snapshot_scope_is_network_specific(self):
        self.ingest([event()])
        report = json.loads(self.run_cli("check-snapshot", "--network", "different", self.path, status=3).stdout)
        self.assertEqual(report["result"], "snapshot_not_indexed")

    def test_check_snapshot_reports_incorrect_recorded_byte_count(self):
        self.ingest([event()])
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE sources SET byte_count=0")
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", self.path, status=3).stdout)
        self.assertEqual(report["result"], "index_mismatch")
        self.assertEqual(report["indexed_snapshot_bytes"], 0)

    @unittest.skipUnless(os.environ.get("AVM_EVENT_INDEX_V01"), "pass the v0.1 tool path in AVM_EVENT_INDEX_V01")
    def test_existing_v01_database_needs_no_migration(self):
        old = os.environ["AVM_EVENT_INDEX_V01"]
        db = self.root / "v01.sqlite"
        for args in (["init"], ["ingest", "--network", "shellnet", str(self.write(snapshot([event()])))]):
            r = subprocess.run([sys.executable, old, args[0], "--db", str(db), *args[1:]], check=False,
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.db = db
        self.assertEqual(self.query()["events"][0]["event"], event())
        before = db.read_bytes()
        c = json.loads(self.run_cli("coverage", "--network", "shellnet").stdout)
        self.assertEqual(c["source_count"], 1)
        report = json.loads(self.run_cli("check-snapshot", "--network", "shellnet", self.path).stdout)
        self.assertEqual(report["result"], "snapshot_matches_index")
        self.assertEqual(db.read_bytes(), before)
        self.ingest([event("00b", 1)])
        r = subprocess.run([sys.executable, old, "query", "--db", str(db), "--network", "shellnet"],
                           check=True, capture_output=True, text=True, timeout=10)
        self.assertEqual(len(json.loads(r.stdout)["events"]), 2)

    @unittest.skipUnless(os.environ.get("AVM_SHELLNET_FIXTURE"), "pass the official fixture path in AVM_SHELLNET_FIXTURE")
    def test_official_shellnet_fixture(self):
        path = Path(os.environ["AVM_SHELLNET_FIXTURE"])
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), FIXTURE_HASH)
        report = json.loads(self.run_cli("ingest", "--network", "shellnet", "--expect-sha256", FIXTURE_HASH, path).stdout)
        self.assertEqual(report["inserted"], 5)
        self.assertEqual(len(self.query("--event", "avm.account.init")["events"]), 2)
        match = self.query("--event", "wallet.callback")["events"][0]
        self.assertTrue(match["event"]["block_id"].startswith("8fad59f6"))
        self.assertEqual(match["scope"], "indexer_observation_only")

if __name__ == "__main__":
    unittest.main()
