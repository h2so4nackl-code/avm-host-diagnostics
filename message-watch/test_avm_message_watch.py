from contextlib import contextmanager
import http.server
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import os
import sys
import threading
import time
import unittest

TOOL = Path(__file__).with_name("avm_message_watch.py")
HASH = "ab" * 32
PATH = "/v2/avm/messages/" + HASH
SECRET = "DO_NOT_LEAK"


def envelope(status, h=HASH):
    return {"result": {"message_hash": h, "status": status}, "error": None}


@contextmanager
def mock_node(responses, delay=0):
    observations = []
    remaining = list(responses)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            observations.append((self.command, self.path, self.headers.get("Authorization"),
                                 self.headers.get("Content-Length")))
            if delay:
                time.sleep(delay)
            code, body, headers = (remaining.pop(0) if remaining else (500, b"unexpected", {}))
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            try:
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass

        do_POST = do_GET

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        t = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01))
        t.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", observations
        finally:
            server.shutdown()
            t.join()


def cli(origin, *options, message_hash=HASH):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), "--endpoint", origin, "--hash", message_hash, *options],
        capture_output=True, timeout=8, text=True,
    )


class CliTests(unittest.TestCase):
    def assert_case(self, status, body, outcome, expected_exit=4):
        with mock_node([(status, body, {})]) as (origin, calls):
            p = cli(origin)
        self.assertEqual(p.returncode, expected_exit, p.stderr)
        output = json.loads(p.stdout)
        self.assertEqual(output["outcome"], outcome)
        self.assertEqual(output["observations"][0]["http_status"], status)
        self.assertFalse(output["finality_verified"])
        self.assertFalse(output["transaction_submitted"])
        self.assertEqual(calls, [("GET", PATH, None, None)])
        self.assertNotIn(HASH, p.stdout)
        self.assertNotIn(origin, p.stdout)
        self.assertNotIn(SECRET, p.stdout)
        return output

    def test_consumed_then_proof_required(self):
        self.assert_case(200, envelope("consumed"), "consumed", 0)

    def test_transition_polling_and_get_only(self):
        with mock_node([(200, envelope(s), {}) for s in ["queued", "queued", "consumed"]]) as (origin, calls):
            p = cli(origin, "--polls", "4", "--interval", "0.1", message_hash="0x" + HASH.upper())
        report = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0)
        self.assertEqual([o["outcome"] for o in report["observations"]], ["queued", "queued", "consumed"])
        self.assertEqual(calls, [("GET", PATH, None, None)] * 3)

    def test_queued_poll_limit_not_not_final(self):
        report = self.assert_case(200, envelope("queued"), "queued")
        self.assertEqual(report["stop_reason"], "poll_limit")

    def test_missing_is_not_rejection(self):
        self.assert_case(404, {"error": {"code": "MESSAGE_REJECTED", "message": SECRET}}, "not_found")

    def test_access_denied(self):
        self.assert_case(403, b"authorization needed", "access_denied")

    def test_explicit_rejection_redaction(self):
        result = self.assert_case(200, {"result": None, "error": {"code": "MESSAGE_REJECTED",
                                                                    "message": SECRET}}, "rejected", 3)
        self.assertEqual(result["observations"][0]["node_error_code"], "MESSAGE_REJECTED")

    def test_wrong_producer_no_failover(self):
        self.assert_case(400, {"result": None, "error": {"code": "WRONG_PRODUCER",
                         "data": {"producers": ["http://127.0.0.1:1010/" + SECRET]}}}, "wrong_producer")

    def test_unknown_node_error_is_redacted_and_not_rejection(self):
        self.assert_case(200, {"error": {"code": SECRET}}, "node_error")

    def test_redirect_not_followed(self):
        with mock_node([(302, b"", {"Location": "/redirect"})]) as (origin, calls):
            p = cli(origin, "--polls", "5")
        self.assertEqual(json.loads(p.stdout)["outcome"], "node_error")
        self.assertEqual(calls, [("GET", PATH, None, None)])

    def test_mismatch_and_absent_hash_fail_closed(self):
        for body in (envelope("consumed", "cd"*32), {"result": {"status": "consumed"}}):
            with self.subTest(body=body):
                self.assert_case(200, body, "invalid_response")

    def test_malformed_and_duplicate_json(self):
        for body in (b"<b>proxy</b>", b'{"result":null,"result":{}}', b"\xff"):
            with self.subTest(body=body):
                self.assert_case(200, body, "invalid_response")

    def test_oversize_response(self):
        self.assert_case(200, b" " * 65537, "invalid_response")

    def test_conflicting_envelope(self):
        self.assert_case(200, {"result": envelope("consumed")["result"],
                               "error": {"code": "MESSAGE_REJECTED"}}, "invalid_response")

    def test_retry_after_503(self):
        with mock_node([(503, b"", {}), (200, envelope("consumed"), {})]) as (origin, calls):
            p = cli(origin, "--polls", "3", "--interval", "0.1")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(calls, [("GET", PATH, None, None)] * 2)

    def test_wall_deadline(self):
        with mock_node([(200, envelope("consumed"), {})], delay=4) as (origin, _):
            begun = time.monotonic()
            p = cli(origin, "--polls", "5", "--interval", "0.1", "--timeout", "0.4")
            self.assertLess(time.monotonic() - begun, 2)
        report = json.loads(p.stdout)
        self.assertEqual(report["outcome"], "timeout")
        self.assertEqual(report["stop_reason"], "time_limit")

    def test_include_identifiers_is_opt_in(self):
        with mock_node([(200, envelope("consumed"), {})]) as (origin, _):
            p = cli(origin, "--include-identifiers")
        report = json.loads(p.stdout)
        self.assertEqual(report["message_hash"], HASH)
        self.assertEqual(report["origin"], origin)

    def test_input_rejection_never_leaves_computer(self):
        for origin, h in (
            ("http://example.test", HASH), ("ftp://localhost", HASH),
            ("https://" + SECRET + ":test@example.test", HASH),
            ("https://localhost/v2/avm/messages", HASH),
            ("https://localhost?api=" + SECRET, HASH), ("https://localhost", "abc"),
        ):
            with self.subTest(origin=origin):
                p = cli(origin, message_hash=h)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(SECRET, p.stderr)

    def test_nonfinite_number_rejected(self):
        p = cli("https://localhost", "--timeout", "NaN")
        self.assertEqual(p.returncode, 2)



def cli_batch(origin, contents, *options):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "hashes.txt"
        f.write_bytes(contents if isinstance(contents, bytes) else contents.encode())
        return cli_file(origin, f, *options)


def cli_file(origin, f, *options):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), "--endpoint", origin, "--hash-file", str(f), *options],
        capture_output=True, timeout=8, text=True,
    )


class BatchTests(unittest.TestCase):
    H2 = "c3"*32
    H3 = "34"*32

    def test_normalized_dedup_and_distinct_outcomes(self):
        with mock_node([(200, envelope("consumed"), {}), (404, b"missing", {}),
                        (200, {"error": {"code": "MESSAGE_REJECTED", "message": SECRET}}, {})]) as (origin, calls):
            p = cli_batch(origin, f"\n# test\r\n{HASH}\n{self.H2}\n0X{HASH.upper()}\n{self.H3}\n")
        d = json.loads(p.stdout)
        self.assertEqual(p.returncode, 4)
        self.assertEqual(d["tool_version"], "5.0.0")
        self.assertEqual(d["schema"], "avm-message-watch/batch-v1")
        self.assertEqual(d["input_count"], 4)
        self.assertEqual(d["unique_hashes"], 3)
        self.assertEqual(d["duplicate_count"], 1)
        self.assertEqual(d["outcome_counts"], {"consumed": 1, "not_found": 1, "rejected": 1})
        self.assertEqual(d["requests"], 3)
        self.assertFalse(d["finality_verified"])
        self.assertFalse(d["transaction_submitted"])
        self.assertEqual(calls, [("GET", "/v2/avm/messages/" + h, None, None)
                                 for h in [HASH, self.H2, self.H3]])
        for s in [HASH, self.H2, self.H3, origin, SECRET]:
            self.assertNotIn(s, p.stdout)

    def test_round_robin_and_reveal(self):
        with mock_node([(200, envelope("queued", HASH), {}), (200, envelope("queued", self.H2), {}),
                        (200, envelope("consumed", HASH), {}), (200, envelope("consumed", self.H2), {})]) as (origin, calls):
            p = cli_batch(origin, f"{HASH}\n{self.H2}", "--polls", "4", "--interval", "0.1",
                          "--include-identifiers")
        d = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(d["origin"], origin)
        self.assertEqual([x["message_hash"] for x in d["results"]], [HASH, self.H2])
        self.assertEqual([o["attempt"] for o in d["results"][0]["observations"]], [1, 2])
        self.assertEqual([q[1] for q in calls], ["/v2/avm/messages/" + h
                                                for h in [HASH, self.H2, HASH, self.H2]])

    def test_rejected_batch_exit_code(self):
        bad = {"result": None, "error": {"code": "MESSAGE_REJECTED"}}
        with mock_node([(200, bad, {}), (200, bad, {})]) as (origin, _):
            p = cli_batch(origin, f"{HASH}\n{self.H2}")
        self.assertEqual(p.returncode, 3)
        self.assertEqual(json.loads(p.stdout)["outcome_counts"], {"rejected": 2})

    def test_batch_timeout_retains_unchecked_hash(self):
        with mock_node([(200, envelope("consumed"), {})], delay=4) as (origin, _):
            p = cli_batch(origin, f"{HASH}\n{self.H2}", "--timeout", "0.4", "--polls", "3")
        d = json.loads(p.stdout)
        self.assertEqual(p.returncode, 4)
        self.assertEqual(d["stop_reason"], "time_limit")
        self.assertEqual(d["outcome_counts"], {"timeout": 1, "not_checked": 1})
        self.assertEqual(d["results"][1]["observations"], [])

    def test_validate_entire_batch_before_request(self):
        chunks = [f"{HASH}\n{SECRET}", b"\xff", b" " * 16385,
                  "\n".join(f"{i:064x}" for i in range(21)),
                  (HASH + "\n") * 65, "\n# empty\n"]
        for chunk in chunks:
            with self.subTest(sample=type(chunk).__name__), mock_node([]) as (origin, calls):
                p = cli_batch(origin, chunk)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertNotIn(SECRET, p.stderr)
                self.assertFalse(calls)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special file")
    def test_reject_fifo_directory_and_symlink_without_hang(self):
        with tempfile.TemporaryDirectory() as tmp, mock_node([]) as (origin, calls):
            f = Path(tmp) / "fifo"
            os.mkfifo(f)
            link = Path(tmp) / "link"
            link.symlink_to(f)
            for path in [tmp, f, link]:
                p = cli_file(origin, path)
                self.assertEqual(p.returncode, 2)
            self.assertFalse(calls)


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = Path(self.tmp.name) / "before.json"
        self.new = Path(self.tmp.name) / "after.json"
        self.ref = hashlib.sha256(bytes.fromhex(HASH)).hexdigest()[:16]
        self.base = dict(schema="avm-message-watch/v1",
                         sdk_protocol_commit="54ec233286adc07a53f33545bb41cd3f2a5305f2",
                         scope="single_node_ingress_only", finality_verified=False,
                         transaction_submitted=False, observed_at="2026-12-17T14:00:00+00:00")
        self.save(self.old, self.single("queued"))
        self.save(self.new, self.single("consumed"))

    def single(self, outcome, revealed=False, **fields):
        d = dict(self.base, outcome=outcome, stop_reason="poll_limit",
                 observations=[dict(attempt=1, elapsed_ms=10, outcome=outcome)])
        if revealed:
            d.update(message_hash=HASH, origin="https://example.invalid")
        else:
            d["message_ref"] = self.ref
        d.update(fields)
        return d

    def save(self, path, payload):
        path.write_text(json.dumps(payload), encoding="utf-8")

    def cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL), "compare", "--before",
                               str(self.old), "--after", str(self.new), *args],
                              text=True, capture_output=True, timeout=4)

    def valid(self, *args):
        p = self.cli(*args)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def invalid(self, *args):
        p = self.cli(*args)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertNotIn(str(self.old), p.stderr)

    def test_redacted_compare_does_not_infer_finality(self):
        result = self.valid()
        self.assertEqual(result["summary"], {"different_outcome": 1})
        self.assertEqual(result["results"][0]["match_basis"], "redacted_ref")
        self.assertEqual(result["results"][0]["after_outcome"], "consumed")
        self.assertEqual(result["node_scope_relation"], "unknown")
        self.assertFalse(result["network_contacted"])
        self.assertFalse(result["finality_verified"])

    def test_full_hash_and_same_node_still_redacted(self):
        self.save(self.old, self.single("queued", True))
        self.save(self.new, self.single("consumed", True))
        result = self.valid()
        self.assertEqual(result["results"][0]["match_basis"], "full_hash")
        self.assertEqual(result["node_scope_relation"], "same_reported_origin")
        self.assertNotIn("example.invalid", json.dumps(result))
        self.assertNotIn(HASH, json.dumps(result))

    def test_different_node_and_reversed_timestamp_identified(self):
        self.save(self.old, self.single("queued", True))
        self.save(self.new, self.single("not_found", True, origin="https://other.invalid",
                                       observed_at="2026-12-17T13:59:00+00:00"))
        result = self.valid()
        self.assertEqual(result["node_scope_relation"], "different_reported_origins")
        self.assertEqual(result["timestamp_order"], "reversed")

    def test_batch_includes_unchecked_separately_and_cross_format_match(self):
        hash_file = Path(self.tmp.name) / "hashes"
        hash_file.write_text(HASH + "\n" + "ef" * 32, encoding="ascii")
        with mock_node([(200, envelope("consumed"), {})], delay=1.4) as (origin, calls):
            p = cli_file(origin, hash_file, "--timeout", "1.0")
        self.assertEqual(p.returncode, 4)
        self.assertEqual(len(calls), 1)
        self.new.write_text(p.stdout, encoding="utf-8")
        result = self.valid()
        self.assertEqual(result["summary"], {"different_outcome": 1, "after_only": 1})
        self.assertEqual(next(row for row in result["results"] if row["relation"] == "after_only")["after_outcome"], "not_checked")

    def test_pin_exact_bytes(self):
        pin = hashlib.sha256(self.old.read_bytes()).hexdigest()
        self.assertTrue(self.valid("--before-sha256", pin)["before_pin_checked"])
        self.old.write_bytes(self.old.read_bytes() + b" ")
        self.invalid("--before-sha256", pin)

    def test_duplicate_json_and_oversize_rejected(self):
        self.old.write_text('{"scope": "x", "scope": "y"}', encoding="utf-8")
        self.invalid()
        self.old.write_bytes(b" " * (128 * 1024 + 1))
        self.invalid()

    def test_forged_finality_and_inconsistent_history_refused(self):
        self.save(self.new, self.single("consumed", finality_verified=True))
        self.invalid()
        self.save(self.new, self.single("consumed", observations=[
            dict(attempt=1, elapsed_ms=2, outcome="queued")]))
        self.invalid()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unavailable")
    def test_compare_refuses_symlink_and_fifo_without_hanging(self):
        self.new.unlink()
        self.new.symlink_to(self.old)
        self.invalid()
        self.new.unlink()
        os.mkfifo(self.new)
        self.invalid()


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.watch = Path(self.tmp.name) / "watch.json"
        self.receipt = Path(self.tmp.name) / "receipt.json"
        self.ref = hashlib.sha256(bytes.fromhex(HASH)).hexdigest()[:16]
        self.sdk = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
        self.capture = {
            "schema": "avm-message-watch/v1", "sdk_protocol_commit": self.sdk,
            "scope": "single_node_ingress_only", "finality_verified": False,
            "transaction_submitted": False, "observed_at": "2026-12-17T14:00:00+00:00",
            "message_hash": HASH, "origin": "https://example.invalid", "outcome": "queued",
            "observations": [{"attempt": 1, "elapsed_ms": 1, "outcome": "queued"}],
        }
        self.block = {
            "schema": "avm.block-receipt.v1", "sdk_commit": self.sdk,
            "scope": "wire_only", "bls_signatures": "not_verified", "finality": "not_verified",
            "avm_commitment_matches": True, "exact_config_matched": None,
            "decision": {"status": "accepted"}, "block_id": "private-block",
            "input_sha256": "aa" * 32, "avm_commitment": "bb" * 32,
            "consumed_message_hashes": [HASH], "same_block_local_message_hashes": [],
        }

    def save(self, data=None, watch=None):
        self.watch.write_text(json.dumps(self.capture if watch is None else watch), encoding="utf-8")
        self.receipt.write_text(json.dumps(self.block if data is None else data), encoding="utf-8")

    def batch(self, accepted):
        rows = [{"id": "reject-row", "status": "rejected", "reason": "capture_digest_mismatch"}]
        if accepted:
            rows.append({"id": "accept-row", "status": "accepted",
                         "block_id": self.block["block_id"], "input_sha256": self.block["input_sha256"],
                         "avm_commitment": self.block["avm_commitment"], "consumed_messages": 1,
                         "receipt": self.block})
        return {"schema": "avm.block-receipt-batch.v1", "sdk_commit": self.sdk,
                "scope": self.block["scope"], "bls_signatures": "not_verified", "finality": "not_verified",
                "accepted": int(accepted), "rejected": 1, "rows": rows}

    def cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL), "reconcile", "--watch", str(self.watch),
                               "--receipt", str(self.receipt), *args],
                              text=True, capture_output=True, timeout=4)

    def valid(self, *args):
        p = self.cli(*args)
        self.assertEqual(p.returncode, 0, p.stderr)
        for private in (HASH, "private-block", "example.invalid", str(self.watch)):
            self.assertNotIn(private, p.stdout)
        return json.loads(p.stdout)

    def invalid(self, *args):
        p = self.cli(*args)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertNotIn(str(self.receipt), p.stderr)

    def test_exact_hash_wire_only_correlates_without_finality_or_state_transition(self):
        self.save()
        d = self.valid()
        self.assertEqual(d["summary"], {"observed_in_accepted_receipt": 1})
        self.assertEqual(d["results"], [{"message_ref": self.ref, "watch_outcome": "queued",
                                        "watch_attempts": 1, "receipt_relation": "observed_in_accepted_receipt",
                                        "matched_receipt_scopes": ["wire_only"]}])
        for key in ("finality_verified", "network_contacted", "transaction_submitted", "receipt_authenticity_verified"):
            self.assertFalse(d[key])

    def test_redacted_reference_never_promoted_to_match(self):
        self.capture.pop("message_hash")
        self.capture.pop("origin")
        self.capture["message_ref"] = self.ref
        self.save()
        self.assertEqual(self.valid()["summary"], {"redacted_hash_unknown": 1})

    def test_same_block_local_hash_not_consumed_evidence(self):
        self.block.update(consumed_message_hashes=[], same_block_local_message_hashes=[HASH])
        self.save()
        self.assertEqual(self.valid()["summary"], {"not_observed_in_supplied_receipts": 1})

    def test_mixed_batch_uses_accepted_exact_config_receipt_only(self):
        self.block.update(scope="exact_config", exact_config_matched=True)
        self.save(self.batch(True))
        d = self.valid()
        self.assertEqual((d["accepted_receipts"], d["rejected_receipts"]), (1, 1))
        self.assertEqual(d["results"][0]["matched_receipt_scopes"], ["exact_config"])

    def test_all_rejected_and_smuggled_receipt(self):
        d = self.batch(False)
        self.save(d)
        self.assertEqual(self.valid()["summary"], {"no_accepted_receipt": 1})
        d["rows"][0]["receipt"] = self.block
        self.save(d)
        self.invalid()

    def test_batch_inconsistent_count_and_invalid_item_abort_entire_report(self):
        d = self.batch(True)
        d["accepted"] = 2
        self.save(d)
        self.invalid()
        d["accepted"] = 1
        self.block["consumed_message_hashes"].append("garbage")
        self.save(d)
        self.invalid()

    def test_pins_check_exact_bytes_for_both_inputs(self):
        self.save()
        watch_pin = hashlib.sha256(self.watch.read_bytes()).hexdigest()
        block_pin = hashlib.sha256(self.receipt.read_bytes()).hexdigest()
        d = self.valid("--watch-sha256", watch_pin, "--receipt-sha256", block_pin)
        self.assertTrue(d["watch_pin_checked"] and d["receipt_pin_checked"])
        self.receipt.write_bytes(self.receipt.read_bytes() + b" ")
        self.invalid("--receipt-sha256", block_pin)
        self.watch.write_bytes(self.watch.read_bytes() + b" ")
        self.invalid("--watch-sha256", watch_pin)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unavailable")
    def test_receipt_symlink_and_fifo_rejected(self):
        self.save()
        self.receipt.unlink()
        self.receipt.symlink_to(self.watch)
        self.invalid()
        self.receipt.unlink()
        os.mkfifo(self.receipt)
        self.invalid()


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = [Path(self.tmp.name) / f"{n}.json" for n in range(1, 10)]
        self.ref = hashlib.sha256(bytes.fromhex(HASH)).hexdigest()[:16]
        self.sdk = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
        self.origin = "https://example.invalid"
        self.save(1, "queued")
        self.save(2, "consumed")

    def save(self, pos, outcome, *, redacted=False, origin=None, minute=None, attempts=1):
        minute = pos if minute is None else minute
        row = dict(schema="avm-message-watch/v1", sdk_protocol_commit=self.sdk,
                   scope="single_node_ingress_only", finality_verified=False,
                   transaction_submitted=False, observed_at=f"2026-12-17T14:{minute:02}:00+00:00",
                   outcome=outcome, observations=[dict(attempt=1, elapsed_ms=1, outcome=outcome)] if attempts else [])
        if redacted:
            row["message_ref"] = self.ref
        else:
            row.update(message_hash=HASH, origin=self.origin if origin is None else origin)
        self.paths[pos - 1].write_text(json.dumps(row), encoding="utf-8")

    def cli(self, count=2, *args):
        reports = [part for path in self.paths[:count] for part in ("--report", str(path))]
        return subprocess.run([sys.executable, str(TOOL), "timeline", *reports, *args],
                              text=True, capture_output=True, timeout=4)

    def valid(self, count=2, *args):
        p = self.cli(count, *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        for private in (HASH, "example.invalid", str(self.paths[0])):
            self.assertNotIn(private, p.stdout)
        return json.loads(p.stdout)

    def invalid(self, count=2, *args):
        p = self.cli(count, *args)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertFalse(p.stdout)
        self.assertNotIn(str(self.paths[0]), p.stderr)

    def test_exact_hash_differences_not_chain_transitions(self):
        self.save(3, "not_found")
        d = self.valid(3)
        self.assertEqual(d["summary"]["outcome_differences"], 2)
        self.assertEqual(d["summary"]["consumed_followed_by_other_outcome"], 1)
        self.assertFalse(d["finality_verified"])
        self.assertFalse(d["transaction_submitted"])
        self.assertFalse(d["network_contacted"])
        last = d["results"][0]["samples"][-1]
        self.assertIn("other_outcome_after_consumed_in_input_order", last["comparison_to_previous"]["flags"])

    def test_redacted_bucket_never_joined_into_full_hash_track(self):
        self.save(2, "consumed", redacted=True)
        self.save(3, "not_found", redacted=True)
        results = self.valid(3)["results"]
        self.assertEqual(len(results), 2)
        full, redacted = results
        self.assertEqual(full["message_ref"], redacted["message_ref"])
        self.assertTrue(full["identity_confirmed_by_exact_hash"])
        self.assertFalse(redacted["identity_confirmed_by_exact_hash"])
        self.assertEqual([x["report_position"] for x in redacted["samples"]], [2, 3])
        self.assertIn("identity_not_established", redacted["samples"][1]["comparison_to_previous"]["flags"])

    def test_reversed_timestamps_and_other_reported_origin(self):
        self.save(2, "consumed", origin="https://other.invalid", minute=0)
        comparison = self.valid()["results"][0]["samples"][1]["comparison_to_previous"]
        self.assertEqual(comparison["timestamp_order"], "reversed")
        self.assertEqual(comparison["node_scope_relation"], "different_reported_origins")
        self.assertIn("same_origin_not_established", comparison["flags"])

    def test_exact_repeated_digest_is_not_new_outcome_observation(self):
        self.paths[1].write_bytes(self.paths[0].read_bytes())
        d = self.valid()
        self.assertTrue(d["reports"][1]["repeat_capture_digest"])
        self.assertEqual(d["summary"]["repeat_capture_digests"], 1)
        self.assertEqual(d["summary"]["outcome_differences"], 0)

    def test_unobserved_slot_not_counted_as_other_after_consumed(self):
        self.save(1, "consumed")
        self.save(2, "timeout", attempts=0)
        d = self.valid()
        self.assertEqual(d["summary"]["consumed_followed_by_other_outcome"], 0)
        self.assertIn("comparison_includes_unobserved_slot",
                      d["results"][0]["samples"][1]["comparison_to_previous"]["flags"])

    def test_pin_requirements_and_exact_bytes(self):
        pins = [f"{i}=" + hashlib.sha256(path.read_bytes()).hexdigest()
                for i, path in enumerate(self.paths[:2], 1)]
        self.invalid(2, "--require-pins", "--pin", pins[0])
        self.invalid(2, "--pin", pins[0], "--pin", pins[0])
        self.assertTrue(all(r["pin_checked"] for r in self.valid(
            2, "--require-pins", "--pin", pins[0], "--pin", pins[1])["reports"]))
        self.paths[1].write_bytes(self.paths[1].read_bytes() + b" ")
        self.invalid(2, "--pin", pins[1])

    def test_file_count_and_malformed_last_report_reject_before_output(self):
        self.invalid(1)
        self.invalid(9)
        self.paths[2].write_text('{"scope": "x", "scope": "x"}', encoding="utf-8")
        self.invalid(3)

    def test_mix_real_loopback_batch_capture_with_single_report(self):
        hash_file = Path(self.tmp.name) / "hashes"
        hash_file.write_text(HASH + "\n", encoding="ascii")
        with mock_node([(200, envelope("consumed"), {})]) as (origin, calls):
            p = cli_file(origin, hash_file, "--include-identifiers")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(calls), 1)
        self.paths[1].write_text(p.stdout, encoding="utf-8")
        d = self.valid()
        self.assertEqual(d["summary"]["full_hash_tracks"], 1)
        self.assertEqual([x["outcome"] for x in d["results"][0]["samples"]], ["queued", "consumed"])


class TriageTests(unittest.TestCase):
    save = TimelineTests.save
    cli_timeline = TimelineTests.cli

    def setUp(self):
        TimelineTests.setUp(self)
        self.timeline = Path(self.tmp.name) / "timeline.json"

    def capture(self, n=2):
        p = self.cli_timeline(n)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.timeline.write_text(p.stdout, encoding="utf-8")
        return json.loads(p.stdout)

    def cli(self, pin="auto"):
        args = [sys.executable, str(TOOL), "triage", "--timeline", str(self.timeline)]
        if pin == "auto":
            pin = hashlib.sha256(self.timeline.read_bytes()).hexdigest()
        if pin is not None:
            args.extend(["--timeline-sha256", pin])
        return subprocess.run(args, text=True, capture_output=True, timeout=4)

    def result(self, code, pin="auto"):
        p = self.cli(pin)
        self.assertEqual(p.returncode, code, p.stderr)
        for private in (self.ref, HASH, self.origin, str(self.timeline)):
            self.assertNotIn(private, p.stdout + p.stderr)
        if code == 2:
            self.assertFalse(p.stdout)
            return None
        return json.loads(p.stdout)

    def test_clean_consumed_returns_zero_not_finality(self):
        self.save(1, "consumed")
        self.capture()
        d = self.result(0)
        self.assertEqual(d["status"], "no_review_groups")
        self.assertEqual(d["groups"], [])
        self.assertFalse(d["finality_verified"])
        self.assertFalse(d["source_reports_reverified"])

    def test_groups_clock_origin_outcome_and_inconclusive(self):
        self.save(1, "consumed")
        self.save(2, "not_found", origin="https://other.invalid", minute=0)
        self.capture()
        d = self.result(3)
        reasons = {row["reason"]: row for row in d["groups"]}
        self.assertEqual(set(reasons), {"clock_order_uncertain", "different_reported_origins",
            "latest_outcome_inconclusive", "other_label_after_consumed", "outcome_labels_differ"})
        self.assertEqual(reasons["other_label_after_consumed"]["report_positions"], [1, 2])
        self.assertEqual(reasons["other_label_after_consumed"]["affected_track_count"], 1)
        self.assertIn("do not resubmit", reasons["other_label_after_consumed"]["next_step"])

    def test_redacted_repeated_and_unknown_origin(self):
        self.save(1, "consumed", redacted=True)
        self.paths[1].write_bytes(self.paths[0].read_bytes())
        self.capture()
        d = self.result(3)
        reasons = {row["reason"]: row for row in d["groups"]}
        self.assertEqual(set(reasons), {"redacted_identity", "repeat_capture", "origin_unknown",
                                       "clock_order_uncertain"})
        self.assertEqual(reasons["repeat_capture"]["report_positions"], [2])

    def test_missing_pin_mismatch_exact_bytes_and_private_path(self):
        self.capture()
        self.result(2, pin=None)
        pin = hashlib.sha256(self.timeline.read_bytes()).hexdigest()
        self.timeline.write_bytes(self.timeline.read_bytes() + b" ")
        self.result(2, pin=pin)

    def test_bad_summary_and_cross_check_fail_even_when_digest_matches(self):
        d = self.capture()
        d["summary"]["outcome_differences"] = 0
        self.timeline.write_text(json.dumps(d), encoding="utf-8")
        self.result(2)
        d["summary"]["outcome_differences"] = 1
        d["results"][0]["samples"][1]["comparison_to_previous"]["flags"] = []
        self.timeline.write_text(json.dumps(d), encoding="utf-8")
        self.result(2)

    def test_unobserved_and_explicit_refusal_not_chain_failure(self):
        self.save(1, "timeout", attempts=0)
        self.save(2, "wrong_producer")
        self.capture()
        d = self.result(3)
        self.assertEqual({row["reason"] for row in d["groups"]},
                         {"unchecked_slot", "explicit_node_refusal", "outcome_labels_differ"})
        self.assertFalse(d["transaction_submitted"])

    def test_previous_v4_report_and_new_strict_timeline_compatible(self):
        d = self.capture()
        d["tool_version"] = "4.0.0"
        self.timeline.write_text(json.dumps(d), encoding="utf-8")
        self.assertEqual(self.result(3)["status"], "review_suggested")
        pins = [f"{i}=" + hashlib.sha256(path.read_bytes()).hexdigest()
                for i, path in enumerate(self.paths[:2], 1)]
        p = self.cli_timeline(2, "--require-pins", "--pin", pins[0], "--pin", pins[1])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.timeline.write_text(p.stdout, encoding="utf-8")
        self.assertEqual(self.result(3)["report_pins_declared_count"], 2)


if __name__ == "__main__":
    unittest.main()
