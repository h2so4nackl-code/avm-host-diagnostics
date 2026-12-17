use super::{canonical_hash, pinned_bytes, print_json, Res, StrictValue, MAX_BATCH, SDK, VERSION};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

const REVIEW_SCHEMA: &str = "avm.block-receipt-review.v1";
const TRIAGE_SCHEMA: &str = "avm.block-receipt-triage.v1";
const MAX_REVIEW: usize = 64 * 1024;
const CLASSES: [&str; 6] = [
    "added",
    "missing",
    "rejected",
    "recovered",
    "changed",
    "unchanged",
];
const CONTEXT_FIELDS: &[&str] = &[
    "manifest_sha256",
    "profile_sha256",
    "minters_sha256",
    "policy",
    "scope",
];
const CHANGED_FIELDS: &[&str] = &[
    "block_id",
    "input_sha256",
    "avm_commitment",
    "events",
    "consumed_messages",
    "receipt",
];

fn shape(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k)))
}

fn ordered_subset(value: &Value, permitted: &[&str]) -> bool {
    let Some(list) = value.as_array() else {
        return false;
    };
    let mut keys = permitted.iter();
    list.iter().all(|v| keys.any(|key| v == *key))
}

fn hash(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| canonical_hash(s).is_ok_and(|normalized| normalized == s))
}

fn status(v: &Value) -> Res<&str> {
    if v.is_null() {
        return Ok("absent");
    }
    v.as_str()
        .filter(|s| matches!(*s, "accepted" | "rejected"))
        .ok_or_else(|| "invalid review row status".into())
}

fn validate(report: &Value) -> Res<(BTreeMap<&'static str, usize>, bool, bool)> {
    if !shape(
        report,
        &[
            "schema",
            "tool_version",
            "sdk_commit",
            "decision",
            "baseline_sha256",
            "candidate_sha256",
            "baseline_scope",
            "candidate_scope",
            "scope_downgrade",
            "context_changes",
            "counts",
            "rows",
            "captures_replayed",
            "root_provenance",
            "bls_signatures",
            "finality",
        ],
    ) || report["schema"] != REVIEW_SCHEMA
        || !matches!(report["tool_version"].as_str(), Some("4.0.0" | VERSION))
        || report["sdk_commit"] != SDK
        || report["captures_replayed"] != false
        || report["root_provenance"] != "caller_supplied"
        || report["bls_signatures"] != "not_verified"
        || report["finality"] != "not_verified"
        || !hash(&report["baseline_sha256"])
        || !hash(&report["candidate_sha256"])
        || !["baseline_scope", "candidate_scope"]
            .iter()
            .all(|k| matches!(report[*k].as_str(), Some("wire_only" | "exact_config")))
        || !ordered_subset(&report["context_changes"], CONTEXT_FIELDS)
        || !shape(&report["counts"], &CLASSES)
    {
        return Err("unsupported or inconsistent review envelope".into());
    }
    let changes = report["context_changes"]
        .as_array()
        .ok_or("invalid context changes")?;
    let scope_changed = report["baseline_scope"] != report["candidate_scope"];
    let downgrade = scope_changed && report["candidate_scope"] == "wire_only";
    if report["scope_downgrade"] != downgrade
        || changes.iter().any(|v| v == "scope") != scope_changed
        || changes.iter().any(|v| v == "policy") != scope_changed
    {
        return Err("scope transition does not match the review context".into());
    }

    let rows = report["rows"].as_array().ok_or("invalid review rows")?;
    if rows.is_empty() || rows.len() > MAX_BATCH * 2 {
        return Err("expected 1 to 32 review rows".into());
    }
    let mut counts = CLASSES
        .into_iter()
        .map(|k| (k, 0usize))
        .collect::<BTreeMap<_, _>>();
    let mut ids = BTreeSet::new();
    let mut baseline_count = 0;
    let mut candidate_count = 0;
    for row in rows {
        if !shape(
            row,
            &[
                "id",
                "classification",
                "baseline_status",
                "candidate_status",
                "changed_fields",
            ],
        ) {
            return Err("invalid review row shape".into());
        }
        let id = row["id"].as_str().ok_or("invalid review row identity")?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !ids.insert(id)
        {
            return Err("invalid or duplicate review row identity".into());
        }
        let before = status(&row["baseline_status"])?;
        let after = status(&row["candidate_status"])?;
        let fields = row["changed_fields"]
            .as_array()
            .ok_or("invalid changed fields")?;
        baseline_count += usize::from(before != "absent");
        candidate_count += usize::from(after != "absent");
        let classification = match (before, after) {
            ("absent", "absent") => return Err("review row missing both sides".into()),
            ("absent", "accepted") if fields.is_empty() => "added",
            (_, "absent") if fields.is_empty() => "missing",
            ("absent", "rejected") if fields.is_empty() => "rejected",
            ("accepted", "rejected") if *fields == [json!("reason")] => "rejected",
            ("rejected", "rejected") if fields.is_empty() || *fields == [json!("reason")] => {
                "rejected"
            }
            ("rejected", "accepted") if fields.is_empty() => "recovered",
            ("accepted", "accepted") if ordered_subset(&row["changed_fields"], CHANGED_FIELDS) => {
                if fields.is_empty() {
                    "unchanged"
                } else {
                    "changed"
                }
            }
            _ => return Err("invalid changed fields for review row transition".into()),
        };
        if row["classification"] != classification {
            return Err("review row classification does not match its transition".into());
        }
        *counts.get_mut(classification).expect("known review class") += 1;
    }
    if !(1..=MAX_BATCH).contains(&baseline_count)
        || !(1..=MAX_BATCH).contains(&candidate_count)
        || counts
            .iter()
            .any(|(class, count)| report["counts"][*class] != *count)
    {
        return Err("review counts disagree with its rows".into());
    }
    let clear = changes.is_empty() && counts["unchanged"] == rows.len();
    if report["decision"]
        != (if clear {
            "equivalent"
        } else {
            "review_required"
        })
    {
        return Err("review decision does not match its rows and context".into());
    }
    Ok((counts, downgrade, clear))
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Res<u8> {
    let mut args = args;
    let mut options = BTreeMap::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid triage flag")?;
        if !matches!(flag.as_str(), "--review" | "--review-sha256") {
            return Err("unknown triage option".into());
        }
        let value = args.next().ok_or("missing triage option value")?;
        if options.insert(flag, value).is_some() {
            return Err("duplicate triage option".into());
        }
    }
    let show_usage = "use triage --review REVIEW.json --review-sha256 HASH";
    let review = options.get("--review").ok_or(show_usage)?;
    let pin = options
        .get("--review-sha256")
        .and_then(|v| v.to_str())
        .ok_or(show_usage)?;
    let raw = pinned_bytes(Path::new(review), pin, MAX_REVIEW, "review")?;
    let StrictValue(report) = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "invalid review JSON at line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    let (counts, downgrade, clear) = validate(&report)?;
    let mut critical = Vec::new();
    let mut drift = Vec::new();
    if downgrade {
        critical.push(json!({"code": "scope_downgrade", "count": 1,
            "next_step": "restore_exact_config_and_reverify"}));
    }
    if counts["rejected"] > 0 {
        critical.push(
            json!({"code": "candidate_rejections", "count": counts["rejected"],
            "next_step": "repair_rejected_captures_and_reverify"}),
        );
    }
    for (field, action) in [
        ("added", "confirm_new_evidence"),
        ("missing", "restore_or_explain_missing_evidence"),
        ("changed", "compare_changed_receipts"),
        ("recovered", "confirm_recovered_evidence"),
    ] {
        if counts[field] > 0 {
            drift.push(json!({"code": field, "count": counts[field], "next_step": action}));
        }
    }
    let context_count = report["context_changes"]
        .as_array()
        .expect("checked context")
        .len();
    if context_count > 0 {
        drift.push(json!({"code": "context_changes", "count": context_count,
            "next_step": "check_manifest_and_configuration_pins"}));
    }
    let (decision, code) = if !critical.is_empty() {
        ("critical", 3)
    } else if clear {
        ("clear", 0)
    } else {
        ("evidence_drift", 1)
    };
    print_json(&json!({
        "schema": TRIAGE_SCHEMA, "tool_version": VERSION, "source_review_version": report["tool_version"],
        "decision": decision, "counts": counts, "critical": critical, "drift": drift,
        "review_sha256": "matched", "captures_replayed": false, "block_authentication": "not_verified",
        "bls_signatures": "not_verified", "finality": "not_verified",
    }))?;
    Ok(code)
}
