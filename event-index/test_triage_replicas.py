import hashlib
import json

from test_audit_batch import accepted, batch
from test_audit_replicas import ReplicaCLI
from test_avm_event_index import event


class TriageCLI(ReplicaCLI):
    def triage(self, body, *flags, status=0):
        p = self.root / "saved-audit.json"
        p.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
        proc = self.command("triage-replicas", p, *flags, status=status)
        return proc if status == 2 else json.loads(proc.stdout)

    def test_triage_success_from_real_replica_command(self):
        row = event()
        for db in self.left, self.right:
            self.ingest(db, row)
        audit = self.audit(batch(accepted("private-label", [row])))
        data = json.dumps(audit).encode()
        out = self.triage(data, "--expect-sha256", hashlib.sha256(data).hexdigest())
        self.assertEqual(out["result"], "no_follow_up")
        self.assertEqual(out["matched_rows"], 1)
        self.assertEqual(out["groups"], [])
        self.assertEqual(out["independent_provenance"], "not_verified")
        self.assertEqual(out["finality"], "not_verified")

    def test_triage_priority_and_default_redaction(self):
        row = event()
        a, b = event("01", 1, "other left"), event("02", 2, "other right")
        for r in a, b:
            r["block_id"] = "b" * 64
        self.ingest(self.left, row, a)
        self.ingest(self.right, row, b)
        audit = self.audit(batch(accepted("private-receipt", [row], "c"*64),
                                 dict(id="private-rejection", status="rejected", reason="receipt_check_failed"),
                                 accepted("private-disagreement", [a, b], "b"*64),
                                 accepted("private-mismatch", [event(name="wrong")])), status=3)
        out = self.triage(audit, status=3)
        self.assertEqual(out["result"], "findings_need_follow_up")
        self.assertEqual([g["category"] for g in out["groups"]],
                         ["identity_mismatch", "replica_disagreement", "source_receipt_rejected", "missing_observations"])
        self.assertNotIn("row_numbers", json.dumps(out))
        for text in ("private-", "shellnet", "b"*64, "receipt_check_failed", "report_sha256"):
            self.assertNotIn(text, json.dumps(out))
        included = self.triage(audit, "--include-row-numbers", status=3)
        self.assertEqual([g["row_numbers"] for g in included["groups"]], [[4], [3], [2], [1]])

    def test_triage_pin_fail_closed_even_with_unparseable_bytes(self):
        out = self.triage(b"not JSON", "--expect-sha256", "0"*64, status=3)
        self.assertEqual(out["result"], "expected_hash_mismatch")
        self.assertIsNone(out["reviewed_rows"])
        self.assertEqual(out["groups"], [])

    def test_triage_source_pin_mismatch_is_not_no_follow_up(self):
        audit = self.audit(batch(accepted("one", [])), "--expect-sha256", "0"*64, status=3)
        out = self.triage(audit, status=3)
        self.assertEqual(out["result"], "saved_audit_inconclusive")
        self.assertEqual(out["groups"][0]["category"], "source_batch_digest_mismatch")

    def test_triage_rejects_unsupported_or_inconsistent_saved_claims(self):
        audit = self.audit(batch(accepted("one", [])), status=3)
        for bad in (dict(audit, independent_provenance="verified"), dict(audit, extraneous=True),
                    dict(audit, counts=dict(audit["counts"], missing_observations=True)),
                    dict(audit, rows=[dict(audit["rows"][0], left_only_count=1)]),
                    dict(audit, rows=[dict(audit["rows"][0], replicas_agree=False)]),
                    dict(audit, rows=audit["rows"] * 2)):
            with self.subTest(bad=bad):
                self.assertEqual(self.triage(bad, status=2).stdout, "")
        self.assertEqual(self.triage(b'{"schema":"X","schema":"Y"}', status=2).stdout, "")


def load_tests(loader, _suite, _pattern):
    return loader.suiteClass(TriageCLI(name) for name in sorted(vars(TriageCLI)) if name.startswith("test_"))
