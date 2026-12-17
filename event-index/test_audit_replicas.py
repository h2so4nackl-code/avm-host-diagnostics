import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_audit_batch import accepted, batch
from test_avm_event_index import TOOL, event, snapshot


class ReplicaCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.left = self.root / "left.sqlite"
        self.right = self.root / "right.sqlite"
        self.command("init", "--db", self.left)
        self.command("init", "--db", self.right)

    def command(self, *args, status=0):
        proc = subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True,
                              text=True, timeout=10)
        self.assertEqual(proc.returncode, status, proc.stdout + proc.stderr)
        return proc

    def ingest(self, db, *rows):
        p = self.root / "observations.json"
        p.write_text(json.dumps(snapshot(rows)))
        self.command("ingest", "--db", db, "--network", "shellnet", p)

    def audit(self, report, *options, status=0, right=None):
        p = self.root / "report.json"
        p.write_text(json.dumps(report))
        proc = self.command("audit-replicas", "--left-db", self.left, "--right-db", right or self.right,
                            "--network", "shellnet", p, *options, status=status)
        if status == 2:
            self.assertEqual(proc.stdout, "")
            return proc.stderr
        return json.loads(proc.stdout)

    def test_equal_saved_files_do_not_prove_independence_or_finality(self):
        row = event()
        self.ingest(self.left, row)
        shutil.copyfile(self.left, self.right)
        before = [p.read_bytes() for p in (self.left, self.right)]
        r = self.audit(batch(accepted("one", [row])))
        self.assertEqual(r["result"], "dual_observed_identities_match")
        self.assertEqual(r["independent_provenance"], "not_verified")
        self.assertEqual(r["snapshot_synchronization"], "not_verified")
        self.assertEqual(r["finality"], "not_verified")
        self.assertEqual(before, [p.read_bytes() for p in (self.left, self.right)])

    def test_same_file_and_alias_rejected(self):
        report = batch(accepted("one", []))
        self.assertIn("same database file", self.audit(report, status=2, right=self.left))
        alias = self.root / "alias.sqlite"
        for create in (lambda: os.link(self.left, alias), lambda: alias.symlink_to(self.left)):
            create()
            self.assertIn("same database file", self.audit(report, status=2, right=alias))
            alias.unlink()

    def test_equal_sized_different_subsets_disagree(self):
        a, b = event("00a"), event("00b", 1, name="other")
        self.ingest(self.left, a)
        self.ingest(self.right, b)
        r = self.audit(batch(accepted("different", [a, b])), status=3)["rows"][0]
        self.assertEqual(r["result"], "replica_disagreement")
        self.assertEqual(r["left"], r["right"])
        self.assertEqual(r["left_only_count"], 1)
        self.assertFalse(r["replicas_agree"])

    def test_missing_is_not_two_matches_and_source_status_propagates(self):
        a = event()
        self.ingest(self.left, a)
        report = batch(accepted("one", [a]), accepted("both-empty", [a], "b"*64),
                       dict(id="rejected", status="rejected", reason="receipt_check_failed"))
        rows = self.audit(report, status=3)["rows"]
        self.assertEqual([r["result"] for r in rows], ["missing_observations", "missing_observations",
                                                      "source_receipt_rejected"])
        self.assertIsNone(rows[1]["replicas_agree"])

    def test_identical_replicas_may_conflict_with_receipt(self):
        a, b = event("00a"), event("00b", 1, name="other")
        self.ingest(self.left, a)
        self.ingest(self.right, a)
        r = self.audit(batch(accepted("one", [b])), status=3)["rows"][0]
        self.assertTrue(r["replicas_agree"])
        self.assertEqual(r["result"], "identity_mismatch")
        self.assertEqual(self.audit(batch(accepted("one", [a, b])), "--expect-complete",
                                    status=3)["rows"][0]["result"], "identity_mismatch")

    def test_bad_pin_short_circuits_missing_db(self):
        self.right.unlink()
        r = self.audit(batch(accepted("one", [])), "--expect-sha256", "0"*64, status=3)
        self.assertEqual(r["result"], "expected_hash_mismatch")
        self.assertEqual(r["distinct_file_check"], "not_run")
