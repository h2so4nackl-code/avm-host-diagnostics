#!/usr/bin/env python3
"""Offline index for Acki Nacki Block Manager AVM event observations."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

VERSION = "5.0.0"
SDK_COMMIT = "54ec233286adc07a53f33545bb41cd3f2a5305f2"
SCOPE = "indexer_observation_only"
APP_ID = 0x41564D45  # AVME
MAX_BYTES = 16 * 1024 * 1024
MAX_EDGES = 5000
HEX64 = re.compile(r"[0-9a-f]{64}")
SAFE_NETWORK = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}")
CHAIN_ORDER = re.compile(r"[0-9a-f]{1,256}")
MAX_U64 = (1 << 64) - 1
MAX_I63 = (1 << 63) - 1

SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE events (
 network TEXT NOT NULL, chain_order TEXT NOT NULL, block_id TEXT NOT NULL,
 tx_hash TEXT NOT NULL, event_name TEXT NOT NULL, src_dapp_id TEXT NOT NULL,
 src_account TEXT NOT NULL, event_time INTEGER NOT NULL, body TEXT NOT NULL,
 PRIMARY KEY (network, chain_order)
) WITHOUT ROWID;
CREATE INDEX events_by_name ON events (network, event_name, chain_order);
CREATE INDEX events_by_block ON events (network, block_id, chain_order);
CREATE INDEX events_by_tx ON events (network, tx_hash, chain_order);
CREATE INDEX events_by_address ON events (network, src_dapp_id, src_account, chain_order);
CREATE TABLE sources (
 network TEXT NOT NULL, sha256 TEXT NOT NULL, byte_count INTEGER NOT NULL,
 PRIMARY KEY (network, sha256)
) WITHOUT ROWID;
CREATE TABLE observations (
 network TEXT NOT NULL, chain_order TEXT NOT NULL, sha256 TEXT NOT NULL,
 PRIMARY KEY (network, chain_order, sha256),
 FOREIGN KEY (network, chain_order) REFERENCES events (network, chain_order),
 FOREIGN KEY (network, sha256) REFERENCES sources (network, sha256)
) WITHOUT ROWID;
PRAGMA application_id=1096174917;
PRAGMA user_version=1;
COMMIT;
"""

class IndexError(ValueError):
    """An input or index integrity error."""


def must(cond, message):
    if not cond:
        raise IndexError(message)


def string(v, name, max_len=256, empty=False):
    must(type(v) is str and (empty or len(v) > 0) and len(v) <= max_len, "invalid " + name)
    try:
        v.encode("utf-8")
    except UnicodeError as e:
        raise IndexError("invalid Unicode in " + name) from e
    return v


def matches(v, regex, name):
    must(type(v) is str and regex.fullmatch(v) is not None, "invalid " + name)
    return v


def bounded_int(v, limit, name):
    must(type(v) is int and 0 <= v <= limit, "invalid " + name)
    return v


def u64_string(v, name):
    matches(v, DECIMAL, name)
    must(int(v) <= MAX_U64, name + " exceeds u64")
    return v


def dup_pairs(items):
    result = {}
    for key, value in items:
        must(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def no_constants(_):
    raise IndexError("nonfinite JSON constant")


def read_source(path, limit=MAX_BYTES):
    info = path.lstat()
    must(stat.S_ISREG(info.st_mode), "snapshot must be a regular non-symlink file")
    must(info.st_size <= limit, f"input exceeds {limit // (1024*1024)} MiB")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        must(stat.S_ISREG(opened.st_mode) and os.path.samestat(info, opened), "snapshot changed before reading")
        data = stream.read(limit + 1)
        ended = os.fstat(stream.fileno())
    must(len(data) <= limit, f"input exceeds {limit // (1024*1024)} MiB")
    must((opened.st_mtime_ns, opened.st_size) == (ended.st_mtime_ns, ended.st_size) and len(data) == ended.st_size,
         "snapshot changed while reading")
    return data


def node_row(row):
    must(type(row) is dict, "GraphQL edge node is not an object")
    out = {}
    out["chain_order"] = matches(row.get("chain_order"), CHAIN_ORDER, "chain_order")
    for key in ("block_id", "tx_hash", "src_dapp_id", "src_account"):
        out[key] = matches(row.get(key), HEX64, key)
    for key in ("lt", "event_class"):
        out[key] = u64_string(row.get(key), key)
    out["time"] = bounded_int(row.get("time"), MAX_I63, "time")
    out["seq"] = bounded_int(row.get("seq"), (1 << 32) - 1, "seq")
    for key in ("kind", "event_name"):
        out[key] = string(row.get(key), key)
    topics = row.get("topics")
    must(type(topics) is list and len(topics) <= 256, "invalid topics")
    out["topics"] = [string(t, "topic", 1024) for t in topics]
    fields = row.get("fields")
    must(type(fields) is list and len(fields) <= 1024, "invalid fields")
    out["fields"] = []
    for field in fields:
        must(type(field) is dict, "invalid field object")
        out["fields"].append({
            "name": string(field.get("name"), "field name"),
            "type": string(field.get("type"), "field type"),
            "value": string(field.get("value"), "field value", 262144, empty=True),
        })
    return out


def parse(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=dup_pairs, parse_constant=no_constants)
    must(type(value) is dict and ("errors" not in value or value["errors"] == []), "GraphQL response has errors or is not an object")
    try:
        edges = value["data"]["blockchain"]["avm_events"]["edges"]
    except (KeyError, TypeError) as e:
        raise IndexError("missing data.blockchain.avm_events.edges") from e
    must(type(edges) is list and len(edges) <= MAX_EDGES, "invalid or oversized edges")
    rows = []
    for i, edge in enumerate(edges):
        try:
            must(type(edge) is dict, "edge is not an object")
            rows.append(node_row(edge.get("node")))
        except IndexError as e:
            raise IndexError(f"edge {i}: {e}") from e
    return rows


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def connect(path, write=False, create=False):
    resolved = path.resolve()
    mode = "rwc" if create else "rw" if write else "ro"
    db = sqlite3.connect(resolved.as_uri() + "?mode=" + mode, uri=True, timeout=5)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        db.row_factory = sqlite3.Row
        return db
    except Exception:
        db.close()
        raise


def check_db(db):
    app_id = db.execute("PRAGMA application_id").fetchone()[0]
    version = db.execute("PRAGMA user_version").fetchone()[0]
    must(app_id == APP_ID and version == 1, "not an AVM Event Index database (schema v1)")


def init(args):
    with closing(connect(args.db, write=True, create=True)) as db:
        app_id = db.execute("PRAGMA application_id").fetchone()[0]
        version = db.execute("PRAGMA user_version").fetchone()[0]
        has_schema = db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is not None
        must(app_id == 0 and version == 0 and not has_schema, "database already exists or is unrelated")
        db.executescript(SCHEMA)
        check_db(db)
    return {"schema": 1, "scope": SCOPE}


def ingest(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    data = read_source(args.snapshot)
    sha = hashlib.sha256(data).hexdigest()
    if args.expect_sha256 is not None:
        must(matches(args.expect_sha256, HEX64, "expected SHA-256") == sha, "snapshot SHA-256 mismatch")
    rows = parse(data)
    inserted = 0
    links = 0
    # Ingest never creates an index implicitly and never writes to the source file.
    must(args.db.is_file(), "index does not exist: run init first")
    with closing(connect(args.db, write=True)) as db:
        check_db(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO sources VALUES (?,?,?)", (network, sha, len(data)))
            for row in rows:
                key = (network, row["chain_order"])
                body = encode(row)
                cur = db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?)", (*key,
                    row["block_id"], row["tx_hash"], row["event_name"], row["src_dapp_id"], row["src_account"], row["time"], body))
                if not cur.rowcount:
                    stored = db.execute("SELECT body FROM events WHERE network=? AND chain_order=?", key).fetchone()
                    must(stored is not None and stored["body"] == body, "conflicting event at chain_order " + row["chain_order"])
                inserted += cur.rowcount
                links += db.execute("INSERT OR IGNORE INTO observations VALUES (?,?,?)", (*key, sha)).rowcount
    return {"network_label": network, "snapshot_sha256": sha, "seen": len(rows),
            "inserted": inserted, "duplicate_rows": len(rows) - inserted, "observation_links_added": links,
            "sdk_reference_commit": SDK_COMMIT, "scope": SCOPE}


def query(args):
    clauses, p = ["e.network=?"], [matches(args.network, SAFE_NETWORK, "network label")]
    for col, value in (("block_id", args.block), ("tx_hash", args.tx), ("event_name", args.event)):
        if value is not None:
            clauses.append("e." + col + "=?")
            p.append(string(value, "event name") if col == "event_name" else matches(value, HEX64, col))
    if args.address:
        parts = re.split("::?", args.address)
        must(len(parts) == 2, "address must be dapp_id::account_id or dapp_id:account_id")
        clauses.extend(("e.src_dapp_id=?", "e.src_account=?"))
        p.extend(matches(i, HEX64, "address half") for i in parts)
    if args.after is not None:
        clauses.append("e.chain_order>?")
        p.append(matches(args.after, CHAIN_ORDER, "cursor chain_order"))
    limit = bounded_int(args.limit, 1000, "limit")
    must(limit > 0, "limit must be positive")
    with closing(connect(args.db)) as db:
        check_db(db)
        # One read transaction pins both this page and its provenance.
        db.execute("BEGIN")
        hits = db.execute("SELECT e.chain_order, e.body FROM events e WHERE " + " AND ".join(clauses)
                          + " ORDER BY e.chain_order LIMIT ?", [*p, limit + 1]).fetchall()
        results = []
        for hit in hits[:limit]:
            hashes = db.execute("SELECT sha256 FROM observations WHERE network=? AND chain_order=? ORDER BY sha256",
                                (args.network, hit["chain_order"])).fetchall()
            results.append({"event": json.loads(hit["body"]), "source_sha256": [h["sha256"] for h in hashes],
                            "network_label": args.network, "scope": SCOPE})
    if args.jsonl:
        for record in results:
            print(encode(record))
        return None
    return {"events": results, "next_after": hits[limit - 1]["chain_order"] if len(hits) > limit else None,
            "network_label": args.network, "scope": SCOPE}


def comparable(row):
    must(type(row) is dict, "receipt event is not an object")
    return (matches(row.get("tx_hash"), HEX64, "tx_hash"), u64_string(row.get("lt"), "lt"),
            matches(row.get("src_dapp_id"), HEX64, "src_dapp_id"),
            matches(row.get("src_account"), HEX64, "src_account"), string(row.get("event_name"), "event_name"))


def receipt_input(report):
    must(type(report) is dict and report.get("schema") == "avm.block-receipt.v1",
         "expected an avm.block-receipt.v1 JSON report")
    must(report.get("sdk_commit") == SDK_COMMIT, "receipt SDK pin does not match")
    must(report.get("scope") in ("wire_only", "exact_config") and
         report.get("merkle_root_matches") is True and report.get("root_anchor") in ("caller_supplied", "unanchored"),
         "receipt is not a successful block comparison input")
    must(report.get("bls_signatures") == "not_verified" and report.get("finality") == "not_verified",
         "receipt claims unsupported assurance")
    block_id = matches(report.get("block_id"), HEX64, "receipt block_id")
    rows = report.get("events")
    must(type(rows) is list and len(rows) <= MAX_EDGES, "invalid or oversized receipt events")
    actual, indexes = Counter(), set()
    for row in rows:
        key = comparable(row)
        index = bounded_int(row.get("event_index"), max(0, len(rows) - 1), "receipt event index")
        must(index not in indexes, "duplicate receipt event index")
        indexes.add(index)
        actual[key] += 1
    return block_id, len(rows), actual


def observed_identities(db, network, block_id):
    observed = db.execute("SELECT body FROM events WHERE network=? AND block_id=? LIMIT ?",
                          (network, block_id, MAX_EDGES + 1)).fetchall()
    must(len(observed) <= MAX_EDGES, "indexed block exceeds the audit row limit")
    return Counter(comparable(json.loads(row["body"])) for row in observed)


def audit_observations(db, network, report, receipt, expect_complete):
    block_id, row_count, actual = receipt
    snapshot = observed_identities(db, network, block_id)
    missing = snapshot - actual
    extra = actual - snapshot
    names = ("tx_hash", "lt", "src_dapp_id", "src_account", "event_name")
    def entries(counts):
        return [dict(zip(names, key), count=n) for key, n in sorted(counts.items())]
    status = ("no_observations" if not snapshot else "identity_mismatch" if missing or (extra and expect_complete)
              else "observed_identities_match")
    return {"result": status, "network_label": network, "block_id": block_id,
            "observed_count": sum(snapshot.values()), "receipt_count": row_count,
            "matched_count": sum((snapshot & actual).values()),
            "observed_but_not_in_receipt": entries(missing), "receipt_only": entries(extra),
            "collection_assumed_complete": expect_complete,
            "scope": "identity_comparison_of_saved_inputs_only", "receipt_reported_scope": report["scope"],
            "receipt_reported_root_anchor": report["root_anchor"],
            "finality": "not_verified", "bls_signatures": "not_verified"}


def audit(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    data = read_source(args.receipt)
    report = json.loads(data.decode("utf-8"), object_pairs_hook=dup_pairs, parse_constant=no_constants)
    receipt = receipt_input(report)
    with closing(connect(args.db)) as db:
        check_db(db)
        combined = audit_observations(db, network, report, receipt, args.expect_complete)
    return dict(combined, receipt_sha256=hashlib.sha256(data).hexdigest())


BATCH_SCHEMA = "avm.block-receipt-batch.v1"
MAX_BATCH_BYTES = 64 * 1024 * 1024
MAX_BATCH_ROWS = 16
BATCH_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
BATCH_REASONS = {"receipt_output_limit", "configuration_input_digest_mismatch",
                 "capture_digest_mismatch", "caller_root_mismatch", "configuration_mismatch",
                 "receipt_check_failed"}


def batch_input(report):
    must(type(report) is dict and report.get("schema") == BATCH_SCHEMA, "unexpected batch schema")
    must(report.get("sdk_commit") == SDK_COMMIT, "receipt SDK pin does not match")
    must(all(report.get(k) == "not_verified" for k in ("bls_signatures", "finality"))
         and report.get("root_provenance") == "caller_supplied", "batch claims unsupported assurance")
    policy, scope = report.get("policy"), report.get("scope")
    must((policy, scope) in (("pinned-input", "wire_only"), ("anchored-exact", "exact_config")),
         "unsupported batch policy or scope")
    for key in ("profile_sha256", "minters_sha256", "manifest_sha256"):
        matches(report.get(key), HEX64, key)
    rows = report.get("rows")
    must(type(rows) is list and 1 <= len(rows) <= MAX_BATCH_ROWS, "batch must contain 1 to 16 rows")
    parsed = []
    ids = set()
    for row in rows:
        must(type(row) is dict, "batch row is not an object")
        label = matches(row.get("id"), BATCH_ID, "batch row id")
        must(label not in ids, "duplicate batch row id")
        ids.add(label)
        if row.get("status") == "rejected":
            reason = string(row.get("reason"), "batch rejection reason", 64)
            must("receipt" not in row and reason in BATCH_REASONS, "invalid rejected row")
            parsed.append((label, reason, None, None))
            continue
        must(row.get("status") == "accepted", "unexpected batch row status")
        receipt = row.get("receipt")
        normalized = receipt_input(receipt)
        decision = receipt.get("decision")
        must(type(decision) is dict and decision.get("policy") == policy and decision.get("status") == "accepted"
             and receipt.get("scope") == scope and receipt.get("root_anchor") == "caller_supplied",
             "embedded receipt does not match batch policy")
        for key in ("profile_sha256", "minters_sha256"):
            must(receipt.get(key) == report[key], "embedded receipt does not match batch " + key)
        for key in ("block_id", "input_sha256", "avm_commitment"):
            must(matches(row.get(key), HEX64, key) == receipt.get(key), "batch row disagrees on " + key)
        messages = receipt.get("consumed_message_hashes")
        must(bounded_int(row.get("events"), MAX_EDGES, "event count") == normalized[1]
             and type(messages) is list
             and bounded_int(row.get("consumed_messages"), MAX_I63, "consumed message count") == len(messages),
             "batch row counts disagree with embedded receipt")
        parsed.append((label, None, receipt, normalized))
    accepted = sum(r[2] is not None for r in parsed)
    must(bounded_int(report.get("accepted"), MAX_BATCH_ROWS, "accepted count") == accepted
         and bounded_int(report.get("rejected"), MAX_BATCH_ROWS, "rejected count") == len(parsed) - accepted,
         "batch summary counts do not match rows")
    return parsed


def audit_batch(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    pin = None if args.expect_sha256 is None else matches(args.expect_sha256, HEX64, "expected SHA-256")
    data = read_source(args.report, MAX_BATCH_BYTES)
    sha = hashlib.sha256(data).hexdigest()
    info = {"schema": "avm.event-batch-audit.v1", "tool_version": VERSION, "network_label": network,
            "report_sha256": sha, "expected_hash_matches": None if pin is None else pin == sha,
            "scope": "identity_comparison_of_saved_inputs_only", "origin": "not_verified",
            "finality": "not_verified", "bls_signatures": "not_verified", "block_completeness": "unknown",
            "collection_assumed_complete": args.expect_complete}
    if info["expected_hash_matches"] is False:
        return dict(info, result="expected_hash_mismatch", rows=[], counts=None)
    rows = batch_input(json.loads(data.decode("utf-8"), object_pairs_hook=dup_pairs, parse_constant=no_constants))
    out = []
    with closing(connect(args.db)) as db:
        db.execute("BEGIN")
        check_db(db)
        for label, rejected, receipt, normalized in rows:
            if rejected is not None:
                out.append({"id": label, "result": "source_receipt_rejected", "source_reason": rejected})
            else:
                row = audit_observations(db, network, receipt, normalized, args.expect_complete)
                row["id"] = label
                out.append(row)
    states = ("source_receipt_rejected", "no_observations", "identity_mismatch", "observed_identities_match")
    counts = dict.fromkeys(states, 0)
    for row in out:
        counts[row["result"]] += 1
    result = "observed_identities_match" if counts["observed_identities_match"] == len(out) else "batch_has_findings"
    return dict(info, result=result, rows=out, counts=counts)


def replica_files(args):
    left, right = args.left_db.resolve(strict=True), args.right_db.resolve(strict=True)
    left_stat, right_stat = left.stat(), right.stat()
    must(stat.S_ISREG(left_stat.st_mode) and stat.S_ISREG(right_stat.st_mode),
         "replica indexes must be regular files")
    must(left != right and not os.path.samestat(left_stat, right_stat),
         "replica indexes refer to the same database file")
    return left, right, left_stat, right_stat


def replica_side(observed, expected, expect_complete):
    observed_only = sum((observed - expected).values())
    receipt_only = sum((expected - observed).values())
    state = ("no_observations" if not observed else
             "identity_mismatch" if observed_only or (expect_complete and receipt_only) else
             "observed_identities_match")
    return {"result": state, "observed_count": sum(observed.values()), "receipt_only_count": receipt_only,
            "observed_only_count": observed_only, "matched_count": sum((observed & expected).values())}


def audit_replicas(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    pin = None if args.expect_sha256 is None else matches(args.expect_sha256, HEX64, "expected SHA-256")
    data = read_source(args.report, MAX_BATCH_BYTES)
    sha = hashlib.sha256(data).hexdigest()
    info = {"schema": "avm.event-replica-audit.v1", "tool_version": VERSION, "network_label": network,
            "report_sha256": sha, "expected_hash_matches": None if pin is None else pin == sha,
            "scope": "identity_comparison_of_saved_inputs_only", "origin": "not_verified",
            "finality": "not_verified", "bls_signatures": "not_verified", "block_completeness": "unknown",
            "independent_provenance": "not_verified", "snapshot_synchronization": "not_verified",
            "distinct_file_check": "not_run", "collection_assumed_complete": args.expect_complete}
    if info["expected_hash_matches"] is False:
        return dict(info, result="expected_hash_mismatch", rows=[], counts=None)
    rows = batch_input(json.loads(data.decode("utf-8"), object_pairs_hook=dup_pairs, parse_constant=no_constants))
    out = []
    left, right, left_stat, right_stat = replica_files(args)
    with closing(connect(left)) as left_db, closing(connect(right)) as right_db:
        for db in (left_db, right_db):
            db.execute("BEGIN")
            check_db(db)
            db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()
        for label, rejected, _receipt, normalized in rows:
            if rejected is not None:
                out.append({"id": label, "result": "source_receipt_rejected", "source_reason": rejected})
                continue
            block, receipt_count, expected = normalized
            a = observed_identities(left_db, network, block)
            b = observed_identities(right_db, network, block)
            left_result, right_result = [replica_side(o, expected, args.expect_complete) for o in (a, b)]
            agree = a == b if a and b else None
            if agree is None:
                result = "missing_observations"
            elif not agree:
                result = "replica_disagreement"
            elif left_result["result"] != "observed_identities_match":
                result = "identity_mismatch"
            else:
                result = "dual_observed_identities_match"
            out.append({"id": label, "block_id": block, "result": result, "receipt_count": receipt_count,
                        "replicas_agree": agree, "left": left_result, "right": right_result,
                        "left_only_count": sum((a - b).values()), "right_only_count": sum((b - a).values())})
        must(os.path.samestat(left_stat, left.stat()) and os.path.samestat(right_stat, right.stat()),
             "replica database file changed during audit")
    states = ("source_receipt_rejected", "missing_observations", "replica_disagreement",
              "identity_mismatch", "dual_observed_identities_match")
    counts = dict.fromkeys(states, 0)
    for row in out:
        counts[row["result"]] += 1
    result = ("dual_observed_identities_match" if counts["dual_observed_identities_match"] == len(out)
              else "replica_audit_has_findings")
    return dict(info, result=result, rows=out, counts=counts, distinct_file_check="passed")


REPLICA_SCOPE = "identity_comparison_of_saved_inputs_only"
TRIAGE_STATES = (
    ("identity_mismatch", "recheck_receipt_against_saved_captures",
     "Recheck the saved receipt and compare capture filters with its event identity list."),
    ("replica_disagreement", "align_replica_capture_requests",
     "Compare capture sources, query filters and page ranges; reacquire matching captures."),
    ("source_receipt_rejected", "check_block_receipt_inputs",
     "Check the source batch rejection, capture digest, caller root and execution profile."),
    ("missing_observations", "recover_missing_capture",
     "Locate and ingest the missing saved captures for the same index label and block."),
)
MATCH = "dual_observed_identities_match"
ALL_REPLICA_STATES = tuple(s[0] for s in TRIAGE_STATES) + (MATCH,)


def exact_keys(obj, names, context):
    must(type(obj) is dict and obj.keys() == set(names.split()), "invalid " + context + " shape")


def triage_side(side, expected, assume_complete):
    exact_keys(side, "result observed_count receipt_only_count observed_only_count matched_count", "replica side")
    observed, receipt_only, observed_only, matched = [
        bounded_int(side.get(key), MAX_EDGES, key)
        for key in ("observed_count", "receipt_only_count", "observed_only_count", "matched_count")
    ]
    must(observed == observed_only + matched and expected == receipt_only + matched,
         "inconsistent replica side totals")
    status = ("no_observations" if not observed else
              "identity_mismatch" if observed_only or (assume_complete and receipt_only) else
              "observed_identities_match")
    must(side["result"] == status, "replica side result disagrees with totals")
    return observed, matched


def replica_triage_inputs(report):
    exact_keys(report, "schema tool_version network_label report_sha256 expected_hash_matches scope origin "
               "finality bls_signatures block_completeness independent_provenance snapshot_synchronization "
               "distinct_file_check collection_assumed_complete result rows counts", "saved replica audit")
    must(report["schema"] == "avm.event-replica-audit.v1", "unexpected saved replica audit schema")
    matches(report["tool_version"], re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"), "report tool version")
    matches(report["network_label"], SAFE_NETWORK, "network label")
    matches(report["report_sha256"], HEX64, "source batch digest")
    must(report["scope"] == REPLICA_SCOPE and report["block_completeness"] == "unknown"
         and all(report[key] == "not_verified" for key in ("origin", "finality", "bls_signatures",
                                                           "independent_provenance", "snapshot_synchronization")),
         "unsupported saved audit assurance")
    pin, assume_complete = report["expected_hash_matches"], report["collection_assumed_complete"]
    must((pin is None or type(pin) is bool) and type(assume_complete) is bool, "invalid saved audit flags")
    if report["result"] == "expected_hash_mismatch":
        must(pin is False and report["distinct_file_check"] == "not_run"
             and report["counts"] is None and report["rows"] == [], "invalid saved audit pin failure")
        return None
    must(pin is not False and report["distinct_file_check"] == "passed", "saved replica audit did not finish")
    rows = report["rows"]
    must(type(rows) is list and 1 <= len(rows) <= MAX_BATCH_ROWS, "invalid saved replica audit row count")
    ids = set()
    groups = {k: [] for k in ALL_REPLICA_STATES}
    for position, row in enumerate(rows, start=1):
        must(type(row) is dict, "invalid saved replica row")
        label = matches(row.get("id"), BATCH_ID, "saved replica row label")
        must(label not in ids, "duplicate saved replica row label")
        ids.add(label)
        result = row.get("result")
        must(type(result) is str and result in ALL_REPLICA_STATES, "unexpected saved replica row result")
        if result == "source_receipt_rejected":
            exact_keys(row, "id result source_reason", "source rejection")
            reason = string(row["source_reason"], "source rejection reason", 64)
            must(reason in BATCH_REASONS, "unexpected source rejection reason")
        else:
            exact_keys(row, "id block_id result receipt_count replicas_agree left right left_only_count "
                       "right_only_count", "audited replica row")
            matches(row["block_id"], HEX64, "saved audit block ID")
            expected = bounded_int(row["receipt_count"], MAX_EDGES, "saved receipt count")
            a, am = triage_side(row["left"], expected, assume_complete)
            b, bm = triage_side(row["right"], expected, assume_complete)
            left_only = bounded_int(row["left_only_count"], a, "left-only count")
            right_only = bounded_int(row["right_only_count"], b, "right-only count")
            common = a - left_only
            min_shared_matches = max(0, am - left_only, bm - right_only, am + bm - expected)
            max_shared_matches = min(common, am, bm)
            must(common == b - right_only and min_shared_matches <= max_shared_matches,
                 "inconsistent overlap totals")
            agree = None if not a or not b else (left_only == right_only == 0)
            must(row["replicas_agree"] is agree, "inconsistent replica agreement")
            if agree is True:
                must(row["left"] == row["right"], "matching replicas disagree on receipt counts")
            derived = ("missing_observations" if agree is None else "replica_disagreement" if not agree
                       else "identity_mismatch" if row["left"]["result"] == "identity_mismatch" else MATCH)
            must(result == derived, "inconsistent saved replica row result")
        groups[result].append(position)
    exact_keys(report["counts"], " ".join(ALL_REPLICA_STATES), "saved audit counts")
    for result, positions in groups.items():
        must(bounded_int(report["counts"][result], MAX_BATCH_ROWS, "saved group count") == len(positions),
             "saved audit counts disagree with rows")
    derived = MATCH if len(groups[MATCH]) == len(rows) else "replica_audit_has_findings"
    must(report["result"] == derived, "saved audit summary disagrees with rows")
    return groups


def triage_replicas(args):
    raw = read_source(args.report, 1024 * 1024)
    pin = None if args.expect_sha256 is None else matches(args.expect_sha256, HEX64, "expected SHA-256")
    pin_ok = None if pin is None else hashlib.sha256(raw).hexdigest() == pin
    info = {"schema": "avm.event-replica-triage.v1", "tool_version": VERSION,
            "scope": "saved_replica_report_triage_only", "expected_hash_matches": pin_ok,
            "origin": "not_verified", "independent_provenance": "not_verified", "finality": "not_verified",
            "block_completeness": "unknown", "redacted": True}
    if pin_ok is False:
        return dict(info, result="expected_hash_mismatch", groups=[], reviewed_rows=None, matched_rows=None)
    groups = replica_triage_inputs(json.loads(raw.decode("utf-8"), object_pairs_hook=dup_pairs, parse_constant=no_constants))
    if groups is None:
        return dict(info, result="saved_audit_inconclusive", groups=[{
            "priority": 1, "category": "source_batch_digest_mismatch", "count": None,
            "action_code": "recover_pinned_batch_report",
            "next_step": "Recover the correct batch report and rerun the replica audit.",
        }], reviewed_rows=None, matched_rows=None)
    out = []
    for priority, (state, code, step) in enumerate(TRIAGE_STATES, start=1):
        positions = groups[state]
        if positions:
            group = {"priority": priority, "category": state, "count": len(positions),
                     "action_code": code, "next_step": step}
            if args.include_row_numbers:
                group["row_numbers"] = positions
            out.append(group)
    return dict(info, result="findings_need_follow_up" if out else "no_follow_up", groups=out,
                reviewed_rows=sum(map(len, groups.values())), matched_rows=len(groups[MATCH]))


def coverage(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    limit = bounded_int(args.limit, 1000, "limit")
    must(limit > 0, "limit must be positive")
    after = "" if args.after_block is None else matches(args.after_block, HEX64, "after-block")
    with closing(connect(args.db)) as db:
        check_db(db)
        db.execute("BEGIN")
        total = db.execute(
            "SELECT count(*) AS event_rows, count(DISTINCT block_id) AS observed_blocks, "
            "min(event_time) AS min_event_time, max(event_time) AS max_event_time "
            "FROM events WHERE network=?", (network,)).fetchone()
        source_count = db.execute("SELECT count(*) FROM sources WHERE network=?", (network,)).fetchone()[0]
        observation_count = db.execute("SELECT count(*) FROM observations WHERE network=?", (network,)).fetchone()[0]
        blocks = db.execute(
            "SELECT block_id, count(*) AS event_rows, min(chain_order) AS first_chain_order, "
            "max(chain_order) AS last_chain_order, min(event_time) AS min_event_time, max(event_time) AS max_event_time "
            "FROM events WHERE network=? AND block_id>? GROUP BY block_id ORDER BY block_id LIMIT ?",
            (network, after, limit + 1)).fetchall()
        details = []
        for block in blocks[:limit]:
            evidence = db.execute(
                "SELECT count(DISTINCT o.sha256) AS source_count, count(o.sha256) AS observation_links "
                "FROM events e LEFT JOIN observations o ON e.network=o.network AND e.chain_order=o.chain_order "
                "WHERE e.network=? AND e.block_id=?", (network, block["block_id"])).fetchone()
            details.append(dict(block) | dict(evidence))
    return {"network_label": network, "scope": SCOPE,
            "network_coverage": "unknown", "block_completeness": "unknown",
            "source_count": source_count, "observation_links": observation_count, **dict(total),
            "blocks": details, "next_after_block": blocks[limit - 1]["block_id"] if len(blocks) > limit else None}


def check_snapshot(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    data = read_source(args.snapshot)
    sha = hashlib.sha256(data).hexdigest()
    pin_matches = None
    if args.expect_sha256 is not None:
        pin_matches = matches(args.expect_sha256, HEX64, "expected SHA-256") == sha
    paths = {}
    rows = parse(data)
    for row in rows:
        encoded = encode(row)
        key = row["chain_order"]
        must(key not in paths or paths[key] == encoded, "conflicting event at chain_order " + key)
        paths[key] = encoded
    with closing(connect(args.db)) as db:
        check_db(db)
        db.execute("BEGIN")
        source = db.execute("SELECT byte_count FROM sources WHERE network=? AND sha256=?", (network, sha)).fetchone()
        linked = db.execute(
            "SELECT o.chain_order, e.body FROM observations o LEFT JOIN events e "
            "ON o.network=e.network AND o.chain_order=e.chain_order WHERE o.network=? AND o.sha256=? "
            "ORDER BY o.chain_order LIMIT ?", (network, sha, MAX_EDGES + 1)).fetchall()
    must(len(linked) <= MAX_EDGES, "index snapshot exceeds the observation limit")
    stored = {r["chain_order"]: r["body"] for r in linked}
    missing = sorted(paths.keys() - stored.keys())
    extra = sorted(stored.keys() - paths.keys())
    changed = sorted(k for k in paths.keys() & stored.keys() if paths[k] != stored[k])
    if pin_matches is False:
        status = "expected_hash_mismatch"
    elif source is None and not stored:
        status = "snapshot_not_indexed"
    elif source is None or source["byte_count"] != len(data) or missing or extra or changed:
        status = "index_mismatch"
    else:
        status = "snapshot_matches_index"
    return {"result": status, "network_label": network, "snapshot_sha256": sha,
            "expected_hash_matches": pin_matches, "snapshot_bytes": len(data),
            "indexed_snapshot_bytes": source["byte_count"] if source is not None else None,
            "snapshot_rows": len(rows), "snapshot_unique_rows": len(paths), "index_linked_rows": len(stored),
            "missing_index_rows": missing, "unexpected_index_rows": extra, "different_index_rows": changed,
            "scope": "local_snapshot_index_consistency_only", "origin": "not_verified",
            "finality": "not_verified"}


def snapshot_view(path, pin, side):
    data = read_source(path)
    sha = hashlib.sha256(data).hexdigest()
    pin_matches = None if pin is None else sha == matches(pin, HEX64, side + " expected SHA-256")
    rows = parse(data)
    by_order = {}
    for row in rows:
        key = row["chain_order"]
        must(key not in by_order or by_order[key] == row, side + ": conflicting event at chain_order " + key)
        by_order[key] = row
    return by_order, {"sha256": sha, "bytes": len(data), "rows": len(rows),
                      "unique_rows": len(by_order), "expected_hash_matches": pin_matches}


def compare_snapshots(args):
    network = matches(args.network, SAFE_NETWORK, "network label")
    left, before = snapshot_view(args.baseline, args.baseline_sha256, "baseline")
    right, after = snapshot_view(args.candidate, args.candidate_sha256, "candidate")
    left_only = sorted(left.keys() - right.keys())
    right_only = sorted(right.keys() - left.keys())
    overlap = left.keys() & right.keys()
    changes = []
    for key in sorted(overlap):
        fields = sorted(field for field in left[key] if left[key][field] != right[key][field])
        if fields:
            changes.append({"chain_order": key, "changed_fields": fields})
    if before["expected_hash_matches"] is False or after["expected_hash_matches"] is False:
        result = "expected_hash_mismatch"
    elif args.policy == "exact" and (left_only or right_only or changes):
        result = "snapshot_difference"
    elif args.policy == "preserve-baseline" and (left_only or changes):
        result = "snapshot_difference"
    else:
        result = "snapshot_policy_satisfied"
    return {"schema": "avm.event-snapshot-comparison.v1", "result": result,
            "policy": args.policy, "tool_version": VERSION, "network_label": network,
            "baseline": before, "candidate": after, "same_bytes": before["sha256"] == after["sha256"],
            "counts": {"unchanged": len(overlap) - len(changes), "baseline_only": len(left_only),
                       "candidate_only": len(right_only), "changed": len(changes)},
            "baseline_only": left_only, "candidate_only": right_only, "changed": changes,
            "scope": "local_snapshot_comparison_only", "origin": "not_verified",
            "finality": "not_verified", "network_coverage": "unknown", "block_completeness": "unknown"}


def cli(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="action", required=True)
    i = sub.add_parser("init", help="create a fresh SQLite index")
    i.add_argument("--db", type=Path, required=True)
    a = sub.add_parser("ingest", help="ingest a saved official-shape GraphQL response")
    a.add_argument("--db", type=Path, required=True)
    a.add_argument("--network", required=True, help="operator-supplied label, not inferred")
    a.add_argument("--expect-sha256", help="reject a snapshot that does not match this hash")
    a.add_argument("snapshot", type=Path)
    q = sub.add_parser("query", help="filter or export event observations")
    q.add_argument("--db", type=Path, required=True)
    q.add_argument("--network", required=True)
    q.add_argument("--event")
    q.add_argument("--block")
    q.add_argument("--tx")
    q.add_argument("--address")
    q.add_argument("--after")
    q.add_argument("--limit", type=int, default=100)
    q.add_argument("--jsonl", action="store_true", help="print one event per line (use last chain_order as cursor)")
    b = sub.add_parser("audit", help="compare saved observations to a Block Receipt report")
    b.add_argument("--db", type=Path, required=True)
    b.add_argument("--network", required=True)
    b.add_argument("--expect-complete", action="store_true", help="treat receipt-only events as a mismatch")
    b.add_argument("receipt", type=Path)
    c = sub.add_parser("coverage", help="summarize the observations actually indexed")
    c.add_argument("--db", type=Path, required=True)
    c.add_argument("--network", required=True)
    c.add_argument("--limit", type=int, default=100)
    c.add_argument("--after-block", help="resume after this exact block ID")
    pcheck = sub.add_parser("check-snapshot", help="compare source bytes and their recorded index rows")
    pcheck.add_argument("--db", type=Path, required=True)
    pcheck.add_argument("--network", required=True)
    pcheck.add_argument("--expect-sha256", help="optionally compare bytes to an independently obtained hash")
    pcheck.add_argument("snapshot", type=Path)
    compare = sub.add_parser("compare-snapshots", help="compare two saved GraphQL snapshots without a database")
    compare.add_argument("--network", required=True, help="operator-supplied label, not inferred")
    compare.add_argument("--baseline-sha256", help="independently obtained hash of the baseline file")
    compare.add_argument("--candidate-sha256", help="independently obtained hash of the candidate file")
    compare.add_argument("--policy", choices=("exact", "preserve-baseline"), default="exact")
    compare.add_argument("baseline", type=Path)
    compare.add_argument("candidate", type=Path)
    batch = sub.add_parser("audit-batch", help="compare embedded batch receipts against one index snapshot")
    batch.add_argument("--db", type=Path, required=True)
    batch.add_argument("--network", required=True)
    batch.add_argument("--expect-complete", action="store_true", help="treat receipt-only events as a mismatch")
    batch.add_argument("--expect-sha256", help="compare original batch bytes to an independently obtained hash")
    batch.add_argument("report", type=Path)
    replicas = sub.add_parser("audit-replicas", help="compare batch receipts and two local index snapshots")
    replicas.add_argument("--left-db", type=Path, required=True)
    replicas.add_argument("--right-db", type=Path, required=True)
    replicas.add_argument("--network", required=True)
    replicas.add_argument("--expect-complete", action="store_true", help="treat receipt-only events as a mismatch")
    replicas.add_argument("--expect-sha256", help="compare original batch bytes to an independently obtained hash")
    replicas.add_argument("report", type=Path)
    triage = sub.add_parser("triage-replicas", help="prioritize follow-ups from a saved replica audit")
    triage.add_argument("--expect-sha256", help="compare saved replica audit bytes to an independently obtained hash")
    triage.add_argument("--include-row-numbers", action="store_true", help="include one-based report row positions")
    triage.add_argument("report", type=Path)
    args = p.parse_args(argv)
    try:
        result = {"init": init, "ingest": ingest, "query": query, "audit": audit, "coverage": coverage,
                  "check-snapshot": check_snapshot, "compare-snapshots": compare_snapshots, "audit-batch": audit_batch, "audit-replicas": audit_replicas, "triage-replicas": triage_replicas}[args.action](args)
        if result is not None:
            print(encode(result))
        if args.action in ("audit", "audit-batch") and result["result"] != "observed_identities_match":
            return 3
        if args.action == "audit-replicas" and result["result"] != "dual_observed_identities_match":
            return 3
        if args.action == "triage-replicas" and result["result"] != "no_follow_up":
            return 3
        if args.action == "check-snapshot" and result["result"] != "snapshot_matches_index":
            return 3
        if args.action == "compare-snapshots" and result["result"] != "snapshot_policy_satisfied":
            return 3
        return 0
    except (OSError, sqlite3.Error, ValueError, RecursionError) as e:
        print("avm-event-index: " + str(e), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(cli())
