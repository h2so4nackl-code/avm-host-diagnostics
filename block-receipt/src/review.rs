use super::{
    canonical_hash, pinned_bytes, print_json, supported_version, Res, StrictValue, BATCH_SCHEMA,
    MAX_BATCH, RECEIPT_SCHEMA, SDK, VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

const MAX_REPORT: usize = 128 * 1024 * 1024;

fn exact_fields(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k)))
}

fn canonical_digest(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| canonical_hash(s).is_ok_and(|hash| hash == s))
}

fn check_receipt(report: &Value, row: &Value) -> Res<()> {
    let r = &row["receipt"];
    let valid_checks = exact_fields(&r["decision"], &["policy", "status", "checks"])
        && r["decision"]["policy"] == report["policy"]
        && r["decision"]["status"] == "accepted"
        && exact_fields(
            &r["decision"]["checks"],
            &[
                "caller_input_sha256",
                "caller_merkle_root",
                "avm_merkle_leaf",
                "avm_part_commitment",
                "network_config",
                "bls_signatures",
                "finality",
            ],
        );
    let checks = &r["decision"]["checks"];
    if !valid_checks
        || ![
            "caller_input_sha256",
            "caller_merkle_root",
            "avm_merkle_leaf",
            "avm_part_commitment",
        ]
        .iter()
        .all(|k| checks[*k] == "matched")
        || checks["bls_signatures"] != "not_verified"
        || checks["finality"] != "not_verified"
        || !exact_fields(
            r,
            &[
                "schema",
                "tool_version",
                "decision",
                "sdk_commit",
                "scope",
                "input_sha256",
                "profile_sha256",
                "minters_sha256",
                "block_id",
                "merkle_root_matches",
                "root_anchor",
                "avm_commitment",
                "avm_commitment_matches",
                "derived_config_hash",
                "embedded_config_hash",
                "exact_config_matched",
                "bls_signatures",
                "finality",
                "events",
                "consumed_message_hashes",
                "same_block_local_message_hashes",
            ],
        )
        || r["schema"] != RECEIPT_SCHEMA
        || r["sdk_commit"] != SDK
        || r["tool_version"] != report["tool_version"]
        || r["scope"] != report["scope"]
        || r["profile_sha256"] != report["profile_sha256"]
        || r["minters_sha256"] != report["minters_sha256"]
        || r["root_anchor"] != "caller_supplied"
        || r["merkle_root_matches"] != true
        || r["avm_commitment_matches"] != true
        || r["bls_signatures"] != "not_verified"
        || r["finality"] != "not_verified"
        || !["derived_config_hash", "embedded_config_hash"]
            .iter()
            .all(|k| canonical_digest(&r[*k]))
        || !["block_id", "input_sha256", "avm_commitment"]
            .iter()
            .all(|k| canonical_digest(&r[*k]) && r[*k] == row[*k])
    {
        return Err("accepted row contains an inconsistent receipt".into());
    }
    let exact = report["scope"] == "exact_config";
    if (exact
        && (r["exact_config_matched"] != true
            || checks["network_config"] != "matched"
            || r["derived_config_hash"] != r["embedded_config_hash"]))
        || (!exact
            && (!r["exact_config_matched"].is_null() || checks["network_config"] != "wire_only"))
    {
        return Err("receipt scope is inconsistent".into());
    }
    let events = r["events"].as_array().ok_or("invalid receipt events")?;
    let consumed = r["consumed_message_hashes"]
        .as_array()
        .ok_or("invalid receipt message hashes")?;
    let same_block = r["same_block_local_message_hashes"]
        .as_array()
        .ok_or("invalid local message hashes")?;
    if row["events"] != events.len()
        || row["consumed_messages"] != consumed.len()
        || !consumed.iter().chain(same_block).all(canonical_digest)
        || !events.iter().enumerate().all(|(index, event)| {
            exact_fields(
                event,
                &[
                    "event_index",
                    "event_name",
                    "tx_hash",
                    "lt",
                    "src_dapp_id",
                    "src_account",
                ],
            ) && event["event_index"] == index
                && event["event_name"].is_string()
                && event["lt"]
                    .as_str()
                    .is_some_and(|s| s.parse::<u64>().is_ok_and(|n| n.to_string() == s))
                && ["tx_hash", "src_dapp_id", "src_account"]
                    .iter()
                    .all(|k| canonical_digest(&event[*k]))
        })
    {
        return Err("receipt event or message summary is inconsistent".into());
    }
    Ok(())
}

fn rows(report: &Value) -> Res<BTreeMap<&str, &Value>> {
    if !exact_fields(
        report,
        &[
            "schema",
            "tool_version",
            "sdk_commit",
            "policy",
            "scope",
            "manifest_sha256",
            "profile_sha256",
            "minters_sha256",
            "accepted",
            "rejected",
            "rows",
            "root_provenance",
            "bls_signatures",
            "finality",
        ],
    ) || report["schema"] != BATCH_SCHEMA
        || !report["tool_version"]
            .as_str()
            .is_some_and(supported_version)
        || report["sdk_commit"] != SDK
        || report["root_provenance"] != "caller_supplied"
        || report["bls_signatures"] != "not_verified"
        || report["finality"] != "not_verified"
        || !["manifest_sha256", "profile_sha256", "minters_sha256"]
            .iter()
            .all(|k| canonical_digest(&report[*k]))
        || !matches!(
            (report["policy"].as_str(), report["scope"].as_str()),
            (Some("anchored-exact"), Some("exact_config"))
                | (Some("pinned-input"), Some("wire_only"))
        )
    {
        return Err("unsupported or inconsistent batch report envelope".into());
    }
    let records = report["rows"].as_array().ok_or("missing batch rows")?;
    if records.is_empty() || records.len() > MAX_BATCH {
        return Err("expected 1 to 16 batch rows".into());
    }
    let mut ids = BTreeMap::new();
    let mut blocks = BTreeSet::new();
    let mut accepted = 0;
    for row in records {
        let id = row["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .ok_or("invalid batch row ID")?;
        if ids.insert(id, row).is_some() {
            return Err("duplicate batch row ID".into());
        }
        match row["status"].as_str() {
            Some("accepted")
                if exact_fields(
                    row,
                    &[
                        "id",
                        "status",
                        "block_id",
                        "input_sha256",
                        "avm_commitment",
                        "events",
                        "consumed_messages",
                        "receipt",
                    ],
                ) =>
            {
                check_receipt(report, row)?;
                if !blocks.insert(row["block_id"].as_str().ok_or("invalid block ID")?) {
                    return Err("duplicate accepted block ID".into());
                }
                accepted += 1;
            }
            Some("rejected")
                if exact_fields(row, &["id", "status", "reason"])
                    && matches!(
                        row["reason"].as_str(),
                        Some(
                            "receipt_output_limit"
                                | "configuration_input_digest_mismatch"
                                | "capture_digest_mismatch"
                                | "caller_root_mismatch"
                                | "configuration_mismatch"
                                | "receipt_check_failed"
                        )
                    ) => {}
            _ => return Err("invalid batch row status or shape".into()),
        }
    }
    if report["accepted"] != accepted || report["rejected"] != records.len() - accepted {
        return Err("batch counts do not match rows".into());
    }
    Ok(ids)
}

fn row_diff(a: &Value, b: &Value) -> Vec<&'static str> {
    let mut changed = Vec::new();
    for field in [
        "block_id",
        "input_sha256",
        "avm_commitment",
        "events",
        "consumed_messages",
    ] {
        if a[field] != b[field] {
            changed.push(field);
        }
    }
    // Normalize only the outer receipt version label, not a modified payload.
    let ar = a["receipt"].as_object().expect("checked receipt");
    let br = b["receipt"].as_object().expect("checked receipt");
    if ar
        .iter()
        .any(|(k, v)| k != "tool_version" && br.get(k) != Some(v))
    {
        changed.push("receipt");
    }
    changed
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Res<bool> {
    let mut args = args;
    let mut opts = BTreeMap::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid review flag")?;
        if !matches!(
            flag.as_str(),
            "--baseline" | "--baseline-sha256" | "--candidate" | "--candidate-sha256"
        ) {
            return Err("unknown review option".into());
        }
        let value = args.next().ok_or("missing review value")?;
        if opts.insert(flag, value).is_some() {
            return Err("duplicate review option".into());
        }
    }
    let get = |flag| {
        opts.get(flag).ok_or(
            "review requires --baseline, --baseline-sha256, --candidate and --candidate-sha256",
        )
    };
    let read = |file, pin, label| -> Res<(String, Value)> {
        let expected = canonical_hash(get(pin)?.to_str().ok_or("invalid review pin")?)?;
        let raw = pinned_bytes(Path::new(get(file)?), &expected, MAX_REPORT, label)?;
        let StrictValue(value) = serde_json::from_slice(&raw).map_err(|e| {
            format!(
                "invalid {label} JSON at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
        Ok((expected, value))
    };
    let (a_pin, a) = read("--baseline", "--baseline-sha256", "baseline")?;
    let (b_pin, b) = read("--candidate", "--candidate-sha256", "candidate")?;
    let a_rows = rows(&a).map_err(|e| format!("invalid baseline: {e}"))?;
    let b_rows = rows(&b).map_err(|e| format!("invalid candidate: {e}"))?;
    let labels: BTreeSet<_> = a_rows.keys().chain(b_rows.keys()).copied().collect();
    let mut results = Vec::with_capacity(labels.len());
    let mut counts = BTreeMap::from([
        ("added", 0),
        ("missing", 0),
        ("rejected", 0),
        ("recovered", 0),
        ("changed", 0),
        ("unchanged", 0),
    ]);
    for id in labels {
        let left = a_rows.get(id).copied();
        let right = b_rows.get(id).copied();
        let left_status = left.and_then(|v| v["status"].as_str());
        let right_status = right.and_then(|v| v["status"].as_str());
        let mut changed_fields = Vec::new();
        let class = match (left, right) {
            (Some(_), None) => "missing",
            // Explicit rejection takes precedence over 'added'; statuses preserve both facts.
            (_, Some(new)) if right_status == Some("rejected") => {
                if left.is_some_and(|old| old["reason"] != new["reason"]) {
                    changed_fields.push("reason");
                }
                "rejected"
            }
            (None, Some(_)) => "added",
            (Some(_), Some(_)) if left_status == Some("rejected") => "recovered",
            (Some(old), Some(new)) => {
                changed_fields = row_diff(old, new);
                if changed_fields.is_empty() {
                    "unchanged"
                } else {
                    "changed"
                }
            }
            (None, None) => unreachable!("label union"),
        };
        *counts.get_mut(class).expect("known class") += 1;
        results.push(
            json!({"id": id, "classification": class, "baseline_status": left_status,
            "candidate_status": right_status, "changed_fields": changed_fields}),
        );
    }
    let context_changes: Vec<_> = [
        "manifest_sha256",
        "profile_sha256",
        "minters_sha256",
        "policy",
        "scope",
    ]
    .into_iter()
    .filter(|k| a[k] != b[k])
    .collect();
    let downgrade = a["scope"] == "exact_config" && b["scope"] == "wire_only";
    let pass = context_changes.is_empty() && counts["unchanged"] == results.len();
    print_json(&json!({
        "schema": "avm.block-receipt-review.v1", "tool_version": VERSION, "sdk_commit": SDK,
        "decision": if pass { "equivalent" } else { "review_required" },
        "baseline_sha256": a_pin, "candidate_sha256": b_pin,
        "baseline_scope": a["scope"], "candidate_scope": b["scope"], "scope_downgrade": downgrade,
        "context_changes": context_changes, "counts": counts, "rows": results,
        "captures_replayed": false, "root_provenance": "caller_supplied",
        "bls_signatures": "not_verified", "finality": "not_verified"
    }))?;
    Ok(pass)
}
