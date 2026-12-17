import hashlib
import json

from test_avm_event_index import CLI, event, receipt

PROFILE, MINTERS, INPUT, COMMITMENT = (c * 64 for c in "abcd")


def accepted(label, events, block="a" * 64):
    inner = receipt(events)
    inner.update(decision={"policy": "pinned-input", "status": "accepted"},
                 root_anchor="caller_supplied", block_id=block, input_sha256=INPUT,
                 profile_sha256=PROFILE, minters_sha256=MINTERS, avm_commitment=COMMITMENT,
                 consumed_message_hashes=[])
    return dict(id=label, status="accepted", block_id=block, input_sha256=INPUT,
                avm_commitment=COMMITMENT, events=len(events), consumed_messages=0, receipt=inner)


def batch(*rows):
    count = sum(r["status"] == "accepted" for r in rows)
    return dict(schema="avm.block-receipt-batch.v1", sdk_commit=receipt([])["sdk_commit"],
                policy="pinned-input", scope="wire_only", manifest_sha256="e"*64,
                profile_sha256=PROFILE, minters_sha256=MINTERS, root_provenance="caller_supplied",
                finality="not_verified", bls_signatures="not_verified",
                accepted=count, rejected=len(rows)-count, rows=rows)


class BatchAudit(CLI):
    # Reuse setup/helpers but not the inherited tests; see load_tests below.
    def audit_batch(self, body, *flags, status=0):
        p = self.write(body)
        r = self.run_cli("audit-batch", "--network", "shellnet", p, *flags, status=status)
        return r if status == 2 else json.loads(r.stdout)

    def test_batch_same_read_only_db(self):
        row = event()
        self.ingest([row])
        before = self.db.read_bytes()
        out = self.audit_batch(batch(accepted("one", [row])))
        self.assertEqual(out["result"], "observed_identities_match")
        self.assertEqual(out["counts"]["observed_identities_match"], 1)
        self.assertEqual(out["finality"], "not_verified")
        self.assertEqual(out["block_completeness"], "unknown")
        self.assertEqual(self.db.read_bytes(), before)

    def test_batch_distinguishes_four_results(self):
        row = event()
        self.ingest([row])
        out = self.audit_batch(batch(accepted("match", [row]), accepted("changed", [event(name="other")]),
                                     accepted("unseen", [row], "b"*64),
                                     dict(id="bad", status="rejected", reason="receipt_check_failed")), status=3)
        self.assertEqual(out["result"], "batch_has_findings")
        self.assertEqual(set(out["counts"].values()), {1})
        self.assertEqual(out["rows"][-1], dict(id="bad", result="source_receipt_rejected",
                                               source_reason="receipt_check_failed"))

    def test_batch_strict_option_does_not_infer_completeness(self):
        row = event()
        self.ingest([row])
        src = batch(accepted("subset", [row, event("00b", 1)]))
        self.assertEqual(self.audit_batch(src)["counts"]["observed_identities_match"], 1)
        out = self.audit_batch(src, "--expect-complete", status=3)
        self.assertEqual(out["counts"]["identity_mismatch"], 1)
        self.assertEqual(out["block_completeness"], "unknown")

    def test_batch_pin_validated_before_db(self):
        row = event()
        body = batch(accepted("one", [row]))
        self.ingest([row])
        self.assertTrue(self.audit_batch(body, "--expect-sha256",
                                         hashlib.sha256(json.dumps(body).encode()).hexdigest())["expected_hash_matches"])
        self.db.unlink()
        r = self.audit_batch(body, "--expect-sha256", "0"*64, status=3)
        self.assertEqual(r["result"], "expected_hash_mismatch")
        self.assertFalse(r["expected_hash_matches"])
        self.assertFalse(self.db.exists())

    def test_batch_refuses_false_assurance_and_binding_mismatch(self):
        for mutate in (lambda obj: obj.update(finality="verified"),
                       lambda obj: obj.update(accepted=True),
                       lambda obj: obj["rows"][0]["receipt"].update(input_sha256="f"*64),
                       lambda obj: obj["rows"][0].update(events=0),
                       lambda obj: obj["rows"][0]["receipt"].update(root_anchor="unanchored")):
            with self.subTest(mutate=mutate):
                body = batch(accepted("one", [event()]))
                mutate(body)
                r = self.audit_batch(body, status=2)
                self.assertEqual(r.stdout, "")

    def test_batch_refuses_duplicate_ids_and_report_outside_bounds(self):
        for body in (batch(accepted("one", [event()]), accepted("one", [event()])),
                     batch(),
                     batch(*(accepted(str(n), []) for n in range(17)))):
            with self.subTest(size=len(body["rows"])):
                r = self.audit_batch(body, status=2)
                self.assertEqual(r.stdout, "")


def load_tests(loader, _suite, _pattern):
    return loader.suiteClass(BatchAudit(name) for name in sorted(vars(BatchAudit)) if name.startswith("test_"))
