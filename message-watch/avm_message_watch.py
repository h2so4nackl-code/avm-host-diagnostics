#!/usr/bin/env python3
"""Read-only ingress observations for Acki Nacki AVM SDK 0.7.4."""
import argparse
import hashlib
import http.client
import json
import math
import re
import os
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

SDK_COMMIT = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
VERSION = "5.0.0"
BODY_LIMIT = 65536
HASH_FILE_LIMIT = 16384
MAX_BATCH_HASHES = 20
MAX_HASH_LINES = 64
MAX_TOTAL_REQUESTS = 100
OUTCOMES = {"consumed", "queued", "not_found", "rejected", "wrong_producer",
            "access_denied", "unavailable", "node_error", "invalid_response", "timeout"}
KNOWN_CODES = {"MESSAGE_REJECTED", "WRONG_PRODUCER", "NOT_BLOCK_PRODUCER", "THREAD_MISMATCH"}
RETRYABLE = {"queued", "unavailable", "timeout"}


def normalize_hash(value):
    clean = value.removeprefix("0x").removeprefix("0X")
    if len(value) not in (64, 66) or not re.fullmatch(r"[a-fA-F0-9]{64}", clean):
        raise ValueError("message hash must be 64 hexadecimal characters, optionally prefixed 0x")
    return clean.lower()


def normalize_origin(value, allow_http=False):
    if not value.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("endpoint must be a plain HTTP(S) origin")
    u = urlsplit(value)
    if (u.scheme not in {"https", "http"} or not u.hostname or u.username is not None
            or u.password is not None or u.path not in ("", "/") or "?" in value or "#" in value):
        raise ValueError("provide only the node origin, without credentials, path, query or fragment")
    if u.scheme == "http" and u.hostname not in {"127.0.0.1", "::1", "localhost"} and not allow_http:
        raise ValueError("non-local HTTP requires --allow-http (the query is unencrypted)")
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError("invalid TCP port")
    return f"{u.scheme}://{u.netloc.lower()}"


def no_duplicate_members(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate JSON keys")
        seen[key] = value
    return seen


def bad_number(_):
    raise ValueError("invalid JSON number")


def classify(status, body, expected_hash):
    if status == 404:
        return {"outcome": "not_found", "http_status": status}
    if status in {401, 403}:
        return {"outcome": "access_denied", "http_status": status}
    if status == 429 or status >= 500:
        return {"outcome": "unavailable", "http_status": status}
    if 300 <= status <= 399:
        return {"outcome": "node_error", "http_status": status}
    invalid = {"outcome": "invalid_response", "http_status": status}
    if len(body) > BODY_LIMIT:
        return invalid
    try:
        payload = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicate_members,
                             parse_constant=bad_number)
    except (ValueError, RecursionError):
        return invalid
    if not isinstance(payload, dict):
        return invalid
    error, result = payload.get("error"), payload.get("result")
    if error is not None:
        if not isinstance(error, dict) or result is not None:
            return invalid
        key = error.get("code")
        code = key if isinstance(key, str) and key in KNOWN_CODES else None
        if status in {200, 400, 409, 422} and code == "MESSAGE_REJECTED":
            outcome = "rejected"
        elif code in {"WRONG_PRODUCER", "NOT_BLOCK_PRODUCER", "THREAD_MISMATCH"}:
            outcome = "wrong_producer"
        else:
            outcome = "node_error"
        obs = {"outcome": outcome, "http_status": status}
        if code:
            obs["node_error_code"] = code
        return obs
    if status != 200 or not isinstance(result, dict):
        return invalid
    if result.get("message_hash") != expected_hash:
        return invalid
    observed = result.get("status")
    if observed not in ("queued", "consumed"):
        return invalid
    return {"outcome": observed, "http_status": status, "node_status": observed}


def read(origin, message_hash, timeout):
    u = urlsplit(origin)
    kind = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = kind(u.hostname, u.port, timeout=timeout)
    try:
        # No proxy, redirects, authorization, retries on another origin, payload or POST.
        conn.request("GET", f"/v2/avm/messages/{message_hash}", headers={
            "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"
        })
        with conn.getresponse() as response:
            status = response.status
            body = response.read(BODY_LIMIT + 1) if status == 200 or status in {400, 409, 422} else b""
            return classify(status, body, message_hash)
    except TimeoutError:
        return {"outcome": "timeout"}
    except (OSError, http.client.HTTPException, ValueError):
        return {"outcome": "unavailable"}
    finally:
        conn.close()


def isolated_read(origin, message_hash, timeout):
    # The subprocess gives a finite wall-time bound even for slow DNS/HTTP trickle.
    # No shell, no TLS fallback; only parsed summary ever crosses stdout.
    args = [sys.executable, "-I", __file__, "_read", origin, message_hash, str(timeout)]
    try:
        p = subprocess.run(args, timeout=timeout, capture_output=True, check=True, text=True)
        return json.loads(p.stdout)
    except subprocess.TimeoutExpired:
        return {"outcome": "timeout"}
    except (subprocess.CalledProcessError, OSError, ValueError):
        return {"outcome": "unavailable"}


def run(origin, message_hash, max_polls, timeout, interval, request_timeout, reveal):
    start = time.monotonic()
    deadline = start + timeout
    observations = []
    end_reason = "poll_limit"
    for attempt in range(1, max_polls + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            end_reason = "time_limit"
            break
        obs = isolated_read(origin, message_hash, min(remaining, request_timeout))
        obs.update({"attempt": attempt, "elapsed_ms": round((time.monotonic() - start) * 1000)})
        observations.append(obs)
        if obs["outcome"] not in RETRYABLE:
            end_reason = "terminal_observation"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            end_reason = "time_limit"
            break
        if attempt < max_polls and remaining > interval:
            time.sleep(interval)
        elif attempt < max_polls:
            end_reason = "time_limit"
            break
    outcome = observations[-1]["outcome"] if observations else "timeout"
    report = {
        "schema": "avm-message-watch/v1",
        "sdk_protocol_commit": SDK_COMMIT,
        "scope": "single_node_ingress_only",
        "finality_verified": False,
        "transaction_submitted": False,
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "outcome": outcome,
        "stop_reason": end_reason,
        "observations": observations,
    }
    if reveal:
        report["message_hash"] = message_hash
        report["origin"] = origin
    else:
        report["message_ref"] = hashlib.sha256(bytes.fromhex(message_hash)).hexdigest()[:16]
    return report


def numeric(bounds, cast):
    def parse(value):
        try:
            n = cast(value)
        except (ValueError, OverflowError) as e:
            raise argparse.ArgumentTypeError("invalid number") from e
        if not math.isfinite(n) or not bounds[0] <= n <= bounds[1]:
            raise argparse.ArgumentTypeError(f"number must be in range {bounds}")
        return n
    return parse



def read_hash_file(path):
    """Validate all inputs before the first network request."""
    try:
        # lstat rejects common non-regular paths before open; fstat and flags
        # defend against a swap between the checks where the OS supports them.
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError("hash file must be a regular file, not a symlink")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as file:
            st = os.fstat(file.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("hash file must be a regular file")
            if st.st_size > HASH_FILE_LIMIT:
                raise ValueError("hash file exceeds 16 KiB")
            raw = file.read(HASH_FILE_LIMIT + 1)
    except OSError as e:
        raise ValueError("cannot read hash file") from e
    if len(raw) > HASH_FILE_LIMIT:
        raise ValueError("hash file exceeds 16 KiB")
    try:
        content = raw.decode("ascii")
    except UnicodeError as e:
        raise ValueError("hash file must be ASCII") from e
    seen = {}
    count = 0
    for line_no, line in enumerate(content.split("\n"), 1):
        clean = line.strip(" \t\r")
        if not clean or clean.startswith("#"):
            continue
        count += 1
        if count > MAX_HASH_LINES:
            raise ValueError(f"hash file exceeds {MAX_HASH_LINES} entries")
        try:
            seen[normalize_hash(clean)] = None
        except ValueError as e:
            raise ValueError(f"invalid message hash at line {line_no}") from e
        if len(seen) > MAX_BATCH_HASHES:
            raise ValueError(f"hash file exceeds {MAX_BATCH_HASHES} unique hashes")
    if not seen:
        raise ValueError("hash file contains no message hashes")
    return list(seen), count


def batch_run(origin, hashes, input_count, max_polls, timeout, interval, request_timeout, reveal):
    start = time.monotonic()
    deadline = start + timeout
    by_hash = {h: [] for h in hashes}
    stop = {}
    total = 0
    batch_stop = "all_hashes_observed"
    while True:
        candidates = [h for h in hashes if h not in stop]
        if not candidates:
            break
        for message_hash in candidates:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or total >= MAX_TOTAL_REQUESTS:
                batch_stop = "time_limit" if remaining <= 0 else "request_limit"
                break
            observations = by_hash[message_hash]
            obs = isolated_read(origin, message_hash, min(remaining, request_timeout))
            total += 1
            obs.update({"attempt": len(observations) + 1,
                        "elapsed_ms": round((time.monotonic() - start) * 1000)})
            observations.append(obs)
            if obs["outcome"] not in RETRYABLE:
                stop[message_hash] = "terminal_observation"
            elif len(observations) >= max_polls:
                stop[message_hash] = "poll_limit"
        if batch_stop != "all_hashes_observed" or len(stop) == len(hashes):
            break
        if total >= MAX_TOTAL_REQUESTS:
            batch_stop = "request_limit"
            break
        if (deadline - time.monotonic()) <= interval:
            batch_stop = "time_limit"
            break
        time.sleep(interval)

    counts = {}
    results = []
    for h in hashes:
        observations = by_hash[h]
        outcome = observations[-1]["outcome"] if observations else "not_checked"
        counts[outcome] = 1 + counts.get(outcome, 0)
        identifier = {"message_hash": h} if reveal else {
            "message_ref": hashlib.sha256(bytes.fromhex(h)).hexdigest()[:16]
        }
        results.append({**identifier, "outcome": outcome,
                        "stop_reason": stop.get(h, batch_stop), "observations": observations})
    result = {
        "schema": "avm-message-watch/batch-v1",
        "tool_version": VERSION,
        "sdk_protocol_commit": SDK_COMMIT,
        "scope": "single_node_ingress_only",
        "finality_verified": False,
        "transaction_submitted": False,
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input_count": input_count,
        "unique_hashes": len(hashes),
        "duplicate_count": input_count - len(hashes),
        "requests": total,
        "stop_reason": batch_stop,
        "outcome_counts": dict(sorted(counts.items())),
        "results": results,
    }
    if reveal:
        result["origin"] = origin
    return result


REPORT_LIMIT = 128 * 1024


def load_json_evidence(path, pin, limit):
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("report must be a regular file, not a symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("report must be a regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("evidence file exceeds the byte limit")
    digest = hashlib.sha256(raw).hexdigest()
    if pin is not None and digest != pin:
        raise ValueError("report SHA-256 does not match pin")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_members,
                     parse_constant=bad_number)
    if not isinstance(doc, dict):
        raise ValueError("expected report object")
    return digest, doc


def load_report(path, pin):
    digest, doc = load_json_evidence(path, pin, REPORT_LIMIT)
    if (doc.get("sdk_protocol_commit") != SDK_COMMIT
            or doc.get("scope") != "single_node_ingress_only"
            or doc.get("finality_verified") is not False
            or doc.get("transaction_submitted") is not False):
        raise ValueError("report protocol or scope mismatch")
    schema = doc.get("schema")
    batch = schema == "avm-message-watch/batch-v1"
    if schema not in ("avm-message-watch/v1", "avm-message-watch/batch-v1"):
        raise ValueError("unsupported report schema")
    origin = doc.get("origin")
    if origin is not None:
        if not isinstance(origin, str) or normalize_origin(origin, True) != origin:
            raise ValueError("invalid report origin")
    date = doc.get("observed_at")
    if not isinstance(date, str):
        raise ValueError("missing report timestamp")
    timestamp = datetime.fromisoformat(date)
    if timestamp.utcoffset() is None:
        raise ValueError("report timestamp must include timezone")
    timestamp = timestamp.astimezone(timezone.utc)
    rows = doc.get("results") if batch else [doc]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_BATCH_HASHES:
        raise ValueError("invalid report row count")
    result, counts = {}, {}
    total = 0
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid report row")
        if "message_hash" in row and "message_ref" not in row:
            full = row["message_hash"]
            if not isinstance(full, str) or normalize_hash(full) != full:
                raise ValueError("invalid full message hash")
            ref = hashlib.sha256(bytes.fromhex(full)).hexdigest()[:16]
        elif "message_ref" in row and "message_hash" not in row:
            full = None
            ref = row["message_ref"]
            if not isinstance(ref, str) or not re.fullmatch(r"[a-f0-9]{16}", ref):
                raise ValueError("invalid redacted message reference")
        else:
            raise ValueError("expected exactly one message identifier")
        if ref in result:
            raise ValueError("duplicate or ambiguous message reference")
        history = row.get("observations")
        if not isinstance(history, list) or len(history) > 60:
            raise ValueError("invalid observation list")
        prior_ms = -1
        for expected, obs in enumerate(history, 1):
            if (not isinstance(obs, dict) or type(obs.get("attempt")) is not int
                    or obs["attempt"] != expected or type(obs.get("elapsed_ms")) is not int
                    or obs["elapsed_ms"] < max(0, prior_ms)
                    or not isinstance(obs.get("outcome"), str) or obs["outcome"] not in OUTCOMES
                    or (expected < len(history) and obs["outcome"] not in RETRYABLE)):
                raise ValueError("invalid observation sequence")
            prior_ms = obs["elapsed_ms"]
        expected_outcome = history[-1]["outcome"] if history else ("not_checked" if batch else "timeout")
        if row.get("outcome") != expected_outcome:
            raise ValueError("report outcome does not match last observation")
        result[ref] = (full, expected_outcome, len(history))
        counts[expected_outcome] = 1 + counts.get(expected_outcome, 0)
        total += len(history)
    if batch:
        inputs, unique, duplicates = (doc.get(k) for k in ("input_count", "unique_hashes", "duplicate_count"))
        if (any(type(x) is not int for x in (inputs, unique, duplicates, doc.get("requests")))
                or unique != len(rows) or not unique <= inputs <= MAX_HASH_LINES
                or duplicates != inputs - unique or doc["requests"] != total
                or total > MAX_TOTAL_REQUESTS or counts != doc.get("outcome_counts")
                or any(type(x) is not int for x in doc["outcome_counts"].values())):
            raise ValueError("batch counts are inconsistent")
    return digest, origin, timestamp, result


def compare_main(args):
    p = argparse.ArgumentParser(description="Compare two previously saved status reports offline.",
                                prog="avm_message_watch.py compare", allow_abbrev=False)
    p.add_argument("--before", required=True, help="first local JSON report")
    p.add_argument("--after", required=True, help="second local JSON report")
    for option in ("--before-sha256", "--after-sha256"):
        p.add_argument(option, help="optional SHA-256 pin for the exact saved bytes")
    a = p.parse_args(args)
    for pin in (a.before_sha256, a.after_sha256):
        if pin is not None and not re.fullmatch(r"[a-f0-9]{64}", pin):
            p.error("SHA-256 pin must use 64 lowercase hexadecimal characters")
    for label, path, pin in (("before", a.before, a.before_sha256), ("after", a.after, a.after_sha256)):
        try:
            loaded = load_report(path, pin)
        except (OSError, ValueError, RecursionError, OverflowError):
            p.error(f"{label} report is unreadable, malformed, or does not match its pin")
        if label == "before":
            old_digest, old_origin, old_date, before = loaded
        else:
            new_digest, new_origin, new_date, after = loaded
    scopes = ("unknown" if old_origin is None or new_origin is None
              else "same_reported_origin" if old_origin == new_origin else "different_reported_origins")
    counts = {}
    rows = []
    for ref in sorted(before.keys() | after.keys()):
        old, new = before.get(ref), after.get(ref)
        if old is not None and new is not None and old[0] and new[0] and old[0] != new[0]:
            p.error("full hashes conflict for the same redacted reference")
        if old is None:
            relation = "after_only"
        elif new is None:
            relation = "before_only"
        elif old[1] == new[1]:
            relation = "same_outcome"
        else:
            relation = "different_outcome"
        counts[relation] = 1 + counts.get(relation, 0)
        rows.append({"message_ref": ref, "relation": relation,
                     "match_basis": ("full_hash" if old is not None and new is not None and old[0] and new[0]
                                     else "redacted_ref" if old is not None and new is not None else None),
                     "before_outcome": old[1] if old else None, "after_outcome": new[1] if new else None,
                     "before_attempts": old[2] if old else None, "after_attempts": new[2] if new else None})
    print(json.dumps({"schema": "avm-message-watch/compare-v1", "tool_version": VERSION,
                      "scope": "offline_saved_report_difference_only",
                      "node_scope_relation": scopes,
                      "timestamp_order": "forward" if new_date > old_date else "equal" if new_date == old_date else "reversed",
                      "before_sha256": old_digest, "after_sha256": new_digest,
                      "before_pin_checked": a.before_sha256 is not None,
                      "after_pin_checked": a.after_sha256 is not None,
                      "finality_verified": False, "transaction_submitted": False,
                      "network_contacted": False, "summary": counts, "results": rows}, indent=2))
    return 0


BLOCK_EVIDENCE_LIMIT = 40 * 1024 * 1024
BLOCK_RECEIPT_SCHEMA = "avm.block-receipt.v1"
BLOCK_BATCH_SCHEMA = "avm.block-receipt-batch.v1"


def load_block_matches(path, pin, targets):
    digest, doc = load_json_evidence(path, pin, BLOCK_EVIDENCE_LIMIT)

    def check_scope(receipt):
        if (receipt.get("sdk_commit") != SDK_COMMIT
                or receipt.get("scope") not in ("wire_only", "exact_config")
                or receipt.get("bls_signatures") != "not_verified"
                or receipt.get("finality") != "not_verified"):
            raise ValueError("unsupported receipt protocol or verification scope")

    check_scope(doc)
    matches = {h: set() for h in targets}
    accepted = rejected = 0

    def read_receipt(receipt):
        if not isinstance(receipt, dict) or receipt.get("schema") != BLOCK_RECEIPT_SCHEMA:
            raise ValueError("missing accepted single receipt")
        check_scope(receipt)
        decision = receipt.get("decision")
        if (not isinstance(decision, dict) or decision.get("status") != "accepted"
                or receipt.get("avm_commitment_matches") is not True):
            raise ValueError("receipt decision is not accepted")
        scope = receipt["scope"]
        expected = True if scope == "exact_config" else None
        if "exact_config_matched" not in receipt or receipt["exact_config_matched"] is not expected:
            raise ValueError("receipt configuration verdict is inconsistent")
        captured = receipt.get("consumed_message_hashes")
        if not isinstance(captured, list):
            raise ValueError("missing consumed hashes")
        for value in captured:
            if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
                raise ValueError("invalid consumed message hash")
            if value in targets:
                matches[value].add(scope)
        return len(captured)

    if doc.get("schema") == BLOCK_RECEIPT_SCHEMA:
        read_receipt(doc)
        accepted = 1
    elif doc.get("schema") == BLOCK_BATCH_SCHEMA:
        rows = doc.get("rows")
        if not isinstance(rows, list) or not 1 <= len(rows) <= 16:
            raise ValueError("invalid block receipt batch size")
        ids = set()
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("invalid block receipt row")
            identity = row.get("id")
            if not isinstance(identity, str) or not identity or identity in ids:
                raise ValueError("invalid or duplicate block receipt row id")
            ids.add(identity)
            if row.get("status") == "accepted":
                receipt = row.get("receipt")
                consumed = read_receipt(receipt)
                if (receipt["scope"] != doc["scope"]
                        or any(row.get(k) != receipt.get(k) for k in ("block_id", "input_sha256", "avm_commitment"))
                        or type(row.get("consumed_messages")) is not int
                        or row["consumed_messages"] != consumed):
                    raise ValueError("accepted row disagrees with inline receipt")
                accepted += 1
            elif row.get("status") == "rejected" and "receipt" not in row:
                rejected += 1
            else:
                raise ValueError("invalid block receipt status")
        for key, count in (("accepted", accepted), ("rejected", rejected)):
            if type(doc.get(key)) is not int or doc[key] != count:
                raise ValueError("batch accepted or rejected count mismatch")
    else:
        raise ValueError("unsupported block receipt schema")
    return digest, accepted, rejected, matches


def reconcile_main(args):
    p = argparse.ArgumentParser(description="Correlate saved AVM observations with saved receipts offline.",
                                prog="avm_message_watch.py reconcile", allow_abbrev=False)
    p.add_argument("--watch", required=True, help="saved single or batch Message Status Watch JSON")
    p.add_argument("--receipt", required=True, help="saved single or batch Block Receipt JSON")
    for option in ("--watch-sha256", "--receipt-sha256"):
        p.add_argument(option, help="optional SHA-256 pin for exact saved bytes")
    a = p.parse_args(args)
    for pin in (a.watch_sha256, a.receipt_sha256):
        if pin is not None and not re.fullmatch(r"[a-f0-9]{64}", pin):
            p.error("SHA-256 pin must use 64 lowercase hexadecimal characters")
    try:
        watch_digest, _, _, observed = load_report(a.watch, a.watch_sha256)
    except (OSError, ValueError, RecursionError, OverflowError):
        p.error("watch report is unreadable, malformed, or does not match its pin")
    targets = {full for full, _, _ in observed.values() if full is not None}
    try:
        receipt_digest, accepted, rejected, matches = load_block_matches(a.receipt, a.receipt_sha256, targets)
    except (OSError, ValueError, RecursionError, OverflowError):
        p.error("block receipt is unreadable, malformed, or does not match its pin")
    counts = {}
    results = []
    for ref, (full, outcome, attempts) in sorted(observed.items()):
        scopes = sorted(matches.get(full, ()))
        if full is None:
            relation = "redacted_hash_unknown"
        elif scopes:
            relation = "observed_in_accepted_receipt"
        elif not accepted:
            relation = "no_accepted_receipt"
        else:
            relation = "not_observed_in_supplied_receipts"
        counts[relation] = 1 + counts.get(relation, 0)
        results.append({"message_ref": ref, "watch_outcome": outcome, "watch_attempts": attempts,
                        "receipt_relation": relation, "matched_receipt_scopes": scopes})
    print(json.dumps({"schema": "avm-message-watch/reconcile-v1", "tool_version": VERSION,
                      "scope": "offline_saved_evidence_correlation_only",
                      "watch_sha256": watch_digest, "receipt_sha256": receipt_digest,
                      "watch_pin_checked": a.watch_sha256 is not None,
                      "receipt_pin_checked": a.receipt_sha256 is not None,
                      "accepted_receipts": accepted, "rejected_receipts": rejected,
                      "receipt_authenticity_verified": False, "network_contacted": False,
                      "finality_verified": False, "transaction_submitted": False,
                      "summary": counts, "results": results}, indent=2))
    return 0


def node_relation(left, right):
    if left is None or right is None:
        return "unknown"
    if left == right:
        return "same_reported_origin"
    return "different_reported_origins"


def time_relation(left, right):
    return "forward" if right > left else "equal" if right == left else "reversed"


def timeline_main(args):
    p = argparse.ArgumentParser(description="Review multiple saved status captures offline.",
                                prog="avm_message_watch.py timeline", allow_abbrev=False)
    p.add_argument("--report", required=True, action="append", help="repeat for 2–8 local JSON files, earliest first")
    p.add_argument("--pin", action="append", default=[], metavar="POSITION=SHA256",
                   help="optional SHA-256 pin for the exact saved bytes at a 1-based report position")
    p.add_argument("--require-pins", action="store_true", help="refuse to read any report unless all positions are pinned")
    a = p.parse_args(args)
    if not 2 <= len(a.report) <= 8:
        p.error("timeline requires 2 to 8 reports")
    pins = {}
    for value in a.pin:
        match = re.fullmatch(r"([1-8])=([a-f0-9]{64})", value)
        if not match:
            p.error("expected --pin POSITION=SHA256 with a position from 1 to 8 and lowercase hex")
        position = int(match[1])
        if position > len(a.report) or position in pins:
            p.error("pin position is duplicate or outside the supplied reports")
        pins[position] = match[2]
    if a.require_pins and len(pins) != len(a.report):
        p.error("strict timeline requires a pin for every report")

    reports, tracks = [], {}
    summary = {"full_hash_tracks": 0, "redacted_ref_buckets": 0, "outcome_differences": 0,
               "consumed_followed_by_other_outcome": 0, "repeat_capture_digests": 0}
    seen_digests = set()
    for pos, path in enumerate(a.report, 1):
        try:
            digest, origin, observed_at, rows = load_report(path, pins.get(pos))
        except (OSError, ValueError, RecursionError, OverflowError):
            p.error(f"report {pos} is unreadable, malformed, or does not match its pin")
        repeated = digest in seen_digests
        summary["repeat_capture_digests"] += int(repeated)
        seen_digests.add(digest)
        reports.append({"position": pos, "sha256": digest, "pin_checked": pos in pins,
                        "timestamp_utc": observed_at.astimezone(timezone.utc).isoformat(),
                        "origin_reported": origin is not None, "repeat_capture_digest": repeated})
        for ref, (full, outcome, attempts) in rows.items():
            key = ("full_hash", full) if full is not None else ("redacted_ref_bucket", ref)
            tracks.setdefault(key, []).append((ref, pos, origin, observed_at, outcome, attempts))

    results = []
    order = sorted(tracks, key=lambda key: (tracks[key][0][0], tracks[key][0][1], key[0]))
    for key in order:
        records = tracks[key]
        is_full = key[0] == "full_hash"
        summary["full_hash_tracks" if is_full else "redacted_ref_buckets"] += 1
        samples = []
        previous = None
        for ref, pos, origin, observed_at, outcome, attempts in records:
            sample = {"report_position": pos, "outcome": outcome, "attempts": attempts}
            if previous is not None:
                _, prev_pos, prev_origin, prev_at, prev_outcome, prev_attempts = previous
                node = node_relation(prev_origin, origin)
                timing = time_relation(prev_at, observed_at)
                flags = []
                if timing != "forward":
                    flags.append("timestamps_not_strictly_increasing")
                if node != "same_reported_origin":
                    flags.append("same_origin_not_established")
                if not is_full:
                    flags.append("identity_not_established")
                # An unchecked slot (or timeout before any attempt) is not a
                # reported node outcome, even when the previous slot had one.
                if attempts == 0 or prev_attempts == 0:
                    flags.append("comparison_includes_unobserved_slot")
                if outcome != prev_outcome:
                    summary["outcome_differences"] += 1
                    flags.append("outcome_labels_differ")
                if is_full and prev_outcome == "consumed" and outcome != "consumed" and attempts:
                    summary["consumed_followed_by_other_outcome"] += 1
                    flags.append("other_outcome_after_consumed_in_input_order")
                sample["comparison_to_previous"] = {"report_position": prev_pos,
                    "node_scope_relation": node, "timestamp_order": timing, "flags": flags}
            samples.append(sample)
            previous = (ref, pos, origin, observed_at, outcome, attempts)
        results.append({"message_ref": records[0][0], "match_basis": key[0],
                        "identity_confirmed_by_exact_hash": is_full, "samples": samples})
    print(json.dumps({"schema": "avm-message-watch/timeline-v1", "tool_version": VERSION,
                      "scope": "offline_saved_capture_sequence_only",
                      "sequence_order": "user_supplied_not_chain_order",
                      "network_contacted": False, "finality_verified": False, "transaction_submitted": False,
                      "reports": reports, "summary": summary, "results": results}, indent=2))
    return 0


TIMELINE_LIMIT = 256 * 1024
TRIAGE_STEPS = {
    "clock_order_uncertain": "Compare capture clocks and UTC timestamps; keep input order separate from chain order.",
    "different_reported_origins": "Compare fresh captures from the original queuing node before interpreting different labels.",
    "origin_unknown": "Confirm the original queuing node privately; the saved timeline does not establish a shared origin.",
    "redacted_identity": "Recover the full hashes privately from trusted captures before correlating these observations.",
    "repeat_capture": "Use a fresh capture instead of treating a repeated digest as independent evidence.",
    "outcome_labels_differ": "Review the original reports and any node response codes; label changes are not chain transitions.",
    "other_label_after_consumed": "Check the original queuing node and gather separate block evidence; do not resubmit from this report.",
    "latest_outcome_inconclusive": "Check the latest capture scope or request a fresh bounded status read from the original node.",
    "unchecked_slot": "Check the polling budget and original report; an unchecked slot is not a node observation.",
    "explicit_node_refusal": "Review the refusal reason in the original capture; it is not evidence of chain failure.",
}


def triage_timeline(path, pin):
    digest, doc = load_json_evidence(path, pin, TIMELINE_LIMIT)
    if (doc.get("schema") != "avm-message-watch/timeline-v1"
            or doc.get("scope") != "offline_saved_capture_sequence_only"
            or doc.get("sequence_order") != "user_supplied_not_chain_order"
            or any(doc.get(field) is not False for field in
                   ("network_contacted", "finality_verified", "transaction_submitted"))):
        raise ValueError("unexpected timeline schema or scope")
    reports = doc.get("reports")
    tracks = doc.get("results")
    if (not isinstance(reports, list) or not 2 <= len(reports) <= 8
            or not isinstance(tracks, list) or not 1 <= len(tracks) <= len(reports) * MAX_BATCH_HASHES):
        raise ValueError("invalid timeline size")
    stats = {"full_hash_tracks": 0, "redacted_ref_buckets": 0, "outcome_differences": 0,
             "consumed_followed_by_other_outcome": 0, "repeat_capture_digests": 0}
    groups = {}
    seen = set()
    meta = {}
    row_positions = set()
    sample_counts = dict.fromkeys(range(1, len(reports) + 1), 0)

    def ishex(value, size):
        return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{%s}" % size, value) is not None

    def flag(reason, *positions, track=None):
        data = groups.setdefault(reason, {"positions": set(), "tracks": set()})
        data["positions"].update(positions)
        if track is not None:
            data["tracks"].add(track)

    for pos, report in enumerate(reports, 1):
        if (not isinstance(report, dict) or type(report.get("position")) is not int
                or report["position"] != pos or not ishex(report.get("sha256"), 64)
                or type(report.get("pin_checked")) is not bool
                or type(report.get("origin_reported")) is not bool
                or not isinstance(report.get("timestamp_utc"), str)):
            raise ValueError("invalid report row")
        timestamp = datetime.fromisoformat(report["timestamp_utc"])
        if timestamp.utcoffset() is None or timestamp.astimezone(timezone.utc).isoformat() != report["timestamp_utc"]:
            raise ValueError("invalid UTC timestamp")
        repeated = report["sha256"] in seen
        if report.get("repeat_capture_digest") is not repeated:
            raise ValueError("invalid repeat digest label")
        if repeated:
            stats["repeat_capture_digests"] += 1
            flag("repeat_capture", pos)
        seen.add(report["sha256"])
        meta[pos] = (report["origin_reported"], timestamp)

    redacted_refs = set()
    for track_no, track in enumerate(tracks, 1):
        if not isinstance(track, dict) or not ishex(track.get("message_ref"), 16):
            raise ValueError("invalid message track")
        ref = track["message_ref"]
        basis = track.get("match_basis")
        if basis not in ("full_hash", "redacted_ref_bucket"):
            raise ValueError("unsupported identity basis")
        full = basis == "full_hash"
        if track.get("identity_confirmed_by_exact_hash") is not full:
            raise ValueError("inconsistent identity basis")
        if not full:
            if ref in redacted_refs:
                raise ValueError("duplicate redacted bucket")
            redacted_refs.add(ref)
        stats["full_hash_tracks" if full else "redacted_ref_buckets"] += 1
        samples = track.get("samples")
        if not isinstance(samples, list) or not 1 <= len(samples) <= len(reports):
            raise ValueError("invalid timeline sample count")
        previous = None
        for data in samples:
            if not isinstance(data, dict):
                raise ValueError("invalid timeline sample")
            pos, outcome, attempts = (data.get(key) for key in ("report_position", "outcome", "attempts"))
            if (type(pos) is not int or pos not in meta or (ref, pos) in row_positions
                    or type(attempts) is not int or not 0 <= attempts <= 60
                    or not isinstance(outcome, str) or outcome not in OUTCOMES | {"not_checked"}
                    or (attempts == 0 and outcome not in {"not_checked", "timeout"})
                    or (attempts != 0 and outcome == "not_checked")):
                raise ValueError("invalid or duplicate observation")
            row_positions.add((ref, pos))
            sample_counts[pos] += 1
            if not full:
                flag("redacted_identity", pos, track=track_no)
            if attempts == 0:
                flag("unchecked_slot", pos, track=track_no)
            if outcome in {"rejected", "wrong_producer", "access_denied"}:
                flag("explicit_node_refusal", pos, track=track_no)
            if previous is None:
                if "comparison_to_previous" in data:
                    raise ValueError("first sample has a predecessor")
            else:
                last, last_outcome, last_attempts = previous
                comp = data.get("comparison_to_previous")
                if (pos <= last or not isinstance(comp, dict)
                        or type(comp.get("report_position")) is not int or comp["report_position"] != last):
                    raise ValueError("invalid sample order or predecessor")
                timing = time_relation(meta[last][1], meta[pos][1])
                node = comp.get("node_scope_relation")
                if (comp.get("timestamp_order") != timing
                        or node not in ("unknown", "same_reported_origin", "different_reported_origins")
                        or (node == "unknown") == (meta[last][0] and meta[pos][0])):
                    raise ValueError("invalid clock or origin relation")
                flags = []
                if timing != "forward":
                    flags.append("timestamps_not_strictly_increasing")
                    flag("clock_order_uncertain", last, pos, track=track_no)
                if node != "same_reported_origin":
                    flags.append("same_origin_not_established")
                    flag("origin_unknown" if node == "unknown" else node, last, pos, track=track_no)
                if not full:
                    flags.append("identity_not_established")
                if attempts == 0 or last_attempts == 0:
                    flags.append("comparison_includes_unobserved_slot")
                if outcome != last_outcome:
                    stats["outcome_differences"] += 1
                    flags.append("outcome_labels_differ")
                    flag("outcome_labels_differ", last, pos, track=track_no)
                if full and last_outcome == "consumed" and outcome != "consumed" and attempts:
                    stats["consumed_followed_by_other_outcome"] += 1
                    flags.append("other_outcome_after_consumed_in_input_order")
                    flag("other_label_after_consumed", last, pos, track=track_no)
                if comp.get("flags") != flags:
                    raise ValueError("incorrect comparison labels")
            previous = (pos, outcome, attempts)
        pos, outcome, _ = previous
        if outcome not in {"consumed", "rejected", "access_denied", "wrong_producer"}:
            flag("latest_outcome_inconclusive", pos, track=track_no)
    reported = doc.get("summary")
    if (any(not 1 <= count <= MAX_BATCH_HASHES for count in sample_counts.values())
            or not isinstance(reported, dict) or any(type(x) is not int for x in reported.values())
            or reported != stats):
        raise ValueError("timeline summary or sample count is inconsistent")
    results = [{"reason": reason, "report_positions": sorted(groups[reason]["positions"]),
                "affected_track_count": len(groups[reason]["tracks"]), "next_step": TRIAGE_STEPS[reason]}
               for reason in sorted(groups)]
    return {"schema": "avm-message-watch/triage-v1", "tool_version": VERSION,
            "scope": "offline_saved_timeline_review_only", "timeline_sha256": digest,
            "report_count": len(reports), "report_pins_declared_count": sum(r["pin_checked"] for r in reports),
            "group_count": len(results), "status": "review_suggested" if results else "no_review_groups",
            "source_reports_reverified": False, "network_contacted": False, "finality_verified": False,
            "transaction_submitted": False, "groups": results}


def triage_main(args):
    p = argparse.ArgumentParser(description="Review an exact saved timeline offline.",
                                prog="avm_message_watch.py triage", allow_abbrev=False)
    p.add_argument("--timeline", required=True, help="saved Message Watch timeline JSON")
    p.add_argument("--timeline-sha256", required=True, help="expected SHA-256 of exact timeline bytes")
    a = p.parse_args(args)
    if not re.fullmatch(r"[a-f0-9]{64}", a.timeline_sha256):
        p.error("timeline SHA-256 must use 64 lowercase hexadecimal characters")
    try:
        report = triage_timeline(a.timeline, a.timeline_sha256)
    except (OSError, ValueError, RecursionError, OverflowError):
        p.error("timeline is unreadable, malformed, or does not match its pin")
    print(json.dumps(report, indent=2))
    return 3 if report["groups"] else 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "triage":
        return triage_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "timeline":
        return timeline_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "reconcile":
        return reconcile_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "compare":
        return compare_main(sys.argv[2:])
    if len(sys.argv) == 5 and sys.argv[1] == "_read":
        # Internal invocation uses the same validation; still always and only sends GET.
        try:
            origin = normalize_origin(sys.argv[2], allow_http=True)
            message_hash = normalize_hash(sys.argv[3])
            timeout = float(sys.argv[4])
            if not math.isfinite(timeout) or not 0 < timeout <= 20:
                return 64
        except ValueError:
            return 64
        print(json.dumps(read(origin, message_hash, timeout)))
        return 0
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--endpoint", required=True, help="origin of the node that queued the message")
    parser.add_argument("--version", action="version", version=VERSION)
    hash_source = parser.add_mutually_exclusive_group(required=True)
    hash_source.add_argument("--hash", help="existing AVM message hash")
    hash_source.add_argument("--hash-file", help="local file of existing AVM message hashes")
    parser.add_argument("--allow-http", action="store_true", help="permit unencrypted non-local HTTP")
    parser.add_argument("--polls", type=numeric((1, 60), int), default=1)
    parser.add_argument("--timeout", type=numeric((0.2, 120), float), default=15)
    parser.add_argument("--request-timeout", type=numeric((0.2, 20), float), default=5)
    parser.add_argument("--interval", type=numeric((0.1, 30), float), default=1)
    parser.add_argument("--include-identifiers", action="store_true",
                        help="include the full hash and endpoint in output")
    a = parser.parse_args()
    try:
        origin = normalize_origin(a.endpoint, a.allow_http)
        if a.hash_file is None:
            message_hash = normalize_hash(a.hash)
        else:
            hashes, input_count = read_hash_file(a.hash_file)
    except ValueError as e:
        # urlsplit()/invalid port exceptions can include user-supplied values.
        if str(e).startswith(("endpoint", "provide only", "non-local", "message hash", "hash file", "cannot read hash file", "invalid message hash at")):
            parser.error(str(e))
        parser.error("invalid node origin")
    if a.hash_file is not None:
        report = batch_run(origin, hashes, input_count, a.polls, a.timeout, a.interval,
                           a.request_timeout, a.include_identifiers)
        print(json.dumps(report, indent=2))
        if report["outcome_counts"] == {"consumed": len(hashes)}:
            return 0
        if report["outcome_counts"] == {"rejected": len(hashes)}:
            return 3
        return 4
    report = run(origin, message_hash, a.polls, a.timeout, a.interval,
                 a.request_timeout, a.include_identifiers)
    print(json.dumps(report, indent=2))
    if report["outcome"] == "consumed":
        return 0
    if report["outcome"] == "rejected":
        return 3
    return 4


if __name__ == "__main__":
    sys.exit(main())
