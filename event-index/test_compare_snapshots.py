from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_avm_event_index import TOOL, event, snapshot


class CompareCLI(unittest.TestCase):
    def compare(self, before, after, *options, status=0):
        with tempfile.TemporaryDirectory() as d:
            baseline, candidate = [Path(d, n) for n in ("before.json", "after.json")]
            for file, value in ((baseline, before), (candidate, after)):
                file.write_bytes(value if isinstance(value, bytes) else json.dumps(snapshot(value)).encode())
            run = subprocess.run([sys.executable, str(TOOL), "compare-snapshots", "--network", "shellnet",
                                  *options, str(baseline), str(candidate)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, status, (run.stdout, run.stderr))
        if status == 2:
            self.assertEqual(run.stdout, "")
            return run.stderr
        return json.loads(run.stdout)

    def test_equal_observations_even_if_file_bytes_differ(self):
        a, b = event("00a"), event("00b")
        r = self.compare([a, b], [b, a, b])
        self.assertFalse(r["same_bytes"])
        self.assertEqual(r["candidate"]["unique_rows"], 2)
        self.assertEqual(r["counts"]["unchanged"], 2)
        self.assertEqual(r["finality"], "not_verified")
        self.assertEqual(r["block_completeness"], "unknown")

    def test_policies_addition_and_missing(self):
        a, b = event("00a"), event("00b")
        self.assertEqual(self.compare([a], [b, a], status=3)["candidate_only"], ["00b"])
        self.assertEqual(self.compare([a], [b, a], "--policy", "preserve-baseline")["candidate_only"], ["00b"])
        self.assertEqual(self.compare([a, b], [a], "--policy", "preserve-baseline", status=3)["baseline_only"], ["00b"])

    def test_changed_fields_report_no_values(self):
        a = event()
        b = deepcopy(a)
        b["fields"][0]["value"] = "new-value-not-in-report"
        b["event_name"] = "renamed"
        r = self.compare([a], [b], "--policy", "preserve-baseline", status=3)
        self.assertEqual(r["changed"], [{"chain_order": "00a", "changed_fields": ["event_name", "fields"]}])
        self.assertNotIn("new-value-not-in-report", json.dumps(r))

    def test_conflicting_duplicates_are_invalid(self):
        a, b = event(), event(name="renamed")
        self.assertIn("candidate: conflicting event", self.compare([a], [a, b], status=2))

    def test_independent_pins(self):
        data = json.dumps(snapshot([event()])).encode()
        digest = hashlib.sha256(data).hexdigest()
        r = self.compare(data, data, "--baseline-sha256", digest, "--candidate-sha256", digest)
        self.assertTrue(r["same_bytes"])
        self.assertTrue(r["candidate"]["expected_hash_matches"])
        r = self.compare(data, data + b"\n", "--baseline-sha256", digest, "--candidate-sha256", digest, status=3)
        self.assertEqual(r["result"], "expected_hash_mismatch")
        self.assertTrue(r["baseline"]["expected_hash_matches"])
        self.assertFalse(r["candidate"]["expected_hash_matches"])

    def test_invalid_capture_never_emits_a_success_report(self):
        self.assertIn("GraphQL response", self.compare([], b'{"errors":[{}]}', status=2))

    def test_empty_captures_do_not_claim_coverage(self):
        r = self.compare([], [])
        self.assertEqual(sum(r["counts"].values()), 0)
        self.assertEqual(r["network_coverage"], "unknown")
        self.assertEqual(r["origin"], "not_verified")


if __name__ == "__main__":
    unittest.main()
