#![forbid(unsafe_code)]
mod review;
mod triage;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{symlink_metadata, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use avm_block::AvmBlockCommitment;
use avm_config::{ConfigSnapshot, SystemMinter};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SDK: &str = "54ec233286adc07a53f33545bb41cd3f2a5305f2";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const RECEIPT_SCHEMA: &str = "avm.block-receipt.v1";
const FILE_MAX: usize = 32 * 1024 * 1024;
const EXPANDED_MAX: usize = 64 * 1024 * 1024;
const CONFIG_MAX: usize = 256 * 1024;

type Res<T> = Result<T, String>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hash(s: &str) -> Res<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected exactly 64 hexadecimal characters".into());
    }
    let mut out = [0; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn read_up_to(reader: impl Read, max: usize) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > max {
        return Err(format!("input exceeds {max} bytes"));
    }
    Ok(out)
}

fn input_file(path: &Path, max: usize) -> Res<Vec<u8>> {
    let stat = symlink_metadata(path).map_err(|e| e.to_string())?;
    if !stat.file_type().is_file() || stat.len() > max as u64 {
        return Err("input must be a bounded regular file (not a symlink)".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("opened input is not a regular file".into());
    }
    read_up_to(file, max)
}

fn take<'a>(rest: &mut &'a [u8], len: usize) -> Res<&'a [u8]> {
    let (a, b) = rest
        .split_at_checked(len)
        .ok_or("truncated block envelope")?;
    *rest = b;
    Ok(a)
}

fn u64_b(rest: &mut &[u8]) -> Res<u64> {
    Ok(u64::from_be_bytes(take(rest, 8)?.try_into().unwrap()))
}

fn u64_l(rest: &mut &[u8]) -> Res<u64> {
    Ok(u64::from_le_bytes(take(rest, 8)?.try_into().unwrap()))
}

fn usize_len(n: u64) -> Res<usize> {
    usize::try_from(n).map_err(|_| "envelope length overflow".into())
}

fn skip_var(rest: &mut &[u8]) -> Res<()> {
    let len = usize_len(u64_b(rest)?)?;
    take(rest, len)?;
    Ok(())
}

fn part_of(image: &[u8]) -> Res<(AvmBlockCommitment, &[u8])> {
    let mut rest = image;
    skip_var(&mut rest)?;
    match u64_b(&mut rest)? {
        n if n == u64::MAX - 1 => skip_var(&mut rest)?,
        u64::MAX => {
            let count = u32::from_be_bytes(take(&mut rest, 4)?.try_into().unwrap());
            if usize::try_from(count).unwrap_or(usize::MAX) > rest.len() / 40 {
                return Err("truncated multi-DApp section".into());
            }
            for _ in 0..count {
                take(&mut rest, 32)?;
                skip_var(&mut rest)?;
            }
        }
        n => {
            take(&mut rest, usize_len(n)?)?;
        }
    }
    take(&mut rest, 8)?;
    skip_var(&mut rest)?;
    if take(&mut rest, 4)? != b"AVMP" {
        return Err("missing AVM part marker".into());
    }
    let commitment = AvmBlockCommitment(take(&mut rest, 32)?.try_into().unwrap());
    let len = usize_len(u64_b(&mut rest)?)?;
    let part = take(&mut rest, len)?;
    if rest.len() != 32 {
        return Err("unexpected trailing data after AVM part".into());
    }
    Ok((commitment, part))
}

// RFC 8878 §3.1.1.4: bound the window before the first decoder allocation.
fn check_zstd_window(frame: &[u8]) -> Res<()> {
    let descriptor = *frame.get(4).ok_or("short zstd frame")?;
    let window = if descriptor & 0x20 == 0 {
        let w = *frame.get(5).ok_or("missing zstd window descriptor")?;
        let base = 1u64 << (10 + (w >> 3));
        base + (base / 8) * u64::from(w & 7)
    } else {
        let dict_bytes = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size_bytes = [1, 2, 4, 8][usize::from(descriptor >> 6)];
        let start = 5 + dict_bytes;
        let mut size = [0; 8];
        size[..size_bytes].copy_from_slice(
            frame
                .get(start..start + size_bytes)
                .ok_or("missing zstd frame content size")?,
        );
        u64::from_le_bytes(size).saturating_add(if size_bytes == 2 { 256 } else { 0 })
    };
    if window > EXPANDED_MAX as u64 {
        return Err("zstd frame requests an oversized window".into());
    }
    Ok(())
}

fn read_image_base64(data: &str) -> Res<Vec<u8>> {
    let served = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "invalid base64 block data")?;
    let encoded = if served.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        check_zstd_window(&served)?;
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(served.as_slice())
            .map_err(|e| format!("invalid zstd frame: {e:?}"))?;
        let decoded = read_up_to(&mut decoder, EXPANDED_MAX)?;
        if !decoder.get_ref().is_empty() {
            return Err("unexpected bytes after zstd frame".into());
        }
        decoded
    } else {
        served
    };
    let mut rest = encoded.as_slice();
    let len = usize_len(u64_l(&mut rest)?)?;
    if len != rest.len() {
        return Err("wrong image length prefix".into());
    }
    Ok(rest.to_vec())
}

fn read_stored_image(mut rest: &[u8]) -> Res<&[u8]> {
    let sig = usize_len(u64_l(&mut rest)?)?;
    take(&mut rest, sig)?;
    let count = usize_len(u64_l(&mut rest)?)?;
    take(
        &mut rest,
        count.checked_mul(4).ok_or("signer list overflow")?,
    )?;
    let len = usize_len(u64_l(&mut rest)?)?;
    if len != rest.len() {
        return Err("wrong stored image length prefix".into());
    }
    Ok(rest)
}

fn snapshot(profile: &[u8], minters: &[u8]) -> Res<ConfigSnapshot> {
    let hash = avm_canonical::hash_domain(avm_canonical::HashDomain::WasmtimeProfile, profile);
    let mut config = avm_config::network_execution_config(hash);
    let mut canonical_minters = BTreeSet::new();
    config.system.system_minters = std::str::from_utf8(minters)
        .map_err(|_| "minter list must be UTF-8")?
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let (d, a) = fields
                .next()
                .and_then(|s| s.split_once(':'))
                .ok_or("missing minter address")?;
            let address = (parse_hash(d)?, parse_hash(a)?);
            let selected_code_id = parse_hash(fields.next().ok_or("missing minter code id")?)?;
            let currency_id = fields
                .next()
                .ok_or("missing minter currency id")?
                .parse()
                .map_err(|_| "invalid minter currency id")?;
            if !canonical_minters.insert((address, selected_code_id, currency_id))
                || fields.next().is_some()
            {
                return Err("duplicate minter or unexpected field".into());
            }
            Ok(SystemMinter {
                address,
                selected_code_id,
                currency_id,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    let schema = avm_config::fixtures::active_event_schema_profile();
    avm_config::snapshot(config, schema.clone(), schema.schema_hash)
        .map_err(|e| format!("invalid network configuration: {e:?}"))
}

fn field<'a>(value: &'a Value, name: &str) -> Res<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing block field {name}"))
}

fn block_envelope(bytes: &[u8]) -> Res<Value> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("GraphQL JSON: {e}"))?;
    if value
        .get("errors")
        .is_some_and(|e| !e.is_null() && e.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err("GraphQL response reports errors".into());
    }
    value
        .pointer("/data/blockchain/block")
        .filter(|b| b.is_object())
        .cloned()
        .ok_or_else(|| "missing data.blockchain.block".into())
}

fn message_hash(bytes: &[u8], config: &ConfigSnapshot) -> Res<String> {
    let view = avm_message_codec::parse_message_view(bytes, &config.config)
        .map_err(|e| format!("invalid queued message: {e:?}"))?;
    Ok(hex(&avm_message_codec::message_hash(&view)))
}

fn range(blob: &[u8], offset: usize, len: usize) -> Res<&[u8]> {
    offset
        .checked_add(len)
        .and_then(|end| blob.get(offset..end))
        .ok_or_else(|| "out-of-bounds message".into())
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Policy {
    Diagnostic,
    PinnedInput,
    AnchoredExact,
}

impl Policy {
    fn parse(value: Option<&String>) -> Res<Self> {
        match value.map(String::as_str).unwrap_or("diagnostic") {
            "diagnostic" => Ok(Self::Diagnostic),
            "pinned-input" => Ok(Self::PinnedInput),
            "anchored-exact" => Ok(Self::AnchoredExact),
            _ => Err("unknown policy; use diagnostic, pinned-input, or anchored-exact".into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Diagnostic => "diagnostic",
            Self::PinnedInput => "pinned-input",
            Self::AnchoredExact => "anchored-exact",
        }
    }

    fn setup(self, flags: &BTreeMap<String, String>, wire_only: bool) -> Res<()> {
        if self != Self::Diagnostic && !flags.contains_key("input-sha256") {
            return Err("this policy requires --input-sha256 from a trusted source".into());
        }
        if self == Self::AnchoredExact {
            if wire_only {
                return Err("anchored-exact policy forbids --wire-only".into());
            }
            if !flags.contains_key("graphql") || !flags.contains_key("root") {
                return Err("anchored-exact policy requires --graphql and --root".into());
            }
        }
        Ok(())
    }
}

fn accept_input_hash(bytes: &[u8], expected: Option<&String>) -> Res<([u8; 32], bool)> {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    if let Some(expected) = expected {
        if parse_hash(expected).map_err(|error| format!("invalid input SHA-256: {error}"))?
            != digest
        {
            return Err("input SHA-256 differs from the caller-supplied digest".into());
        }
        return Ok((digest, true));
    }
    Ok((digest, false))
}

fn report(flags: &BTreeMap<String, String>, wire_only: bool) -> Res<Value> {
    let val = |key| {
        flags
            .get(key)
            .map(|v| v.as_str())
            .ok_or_else(|| format!("missing --{key}"))
    };
    let policy = Policy::parse(flags.get("policy"))?;
    policy.setup(flags, wire_only)?;
    let input_expected = flags.get("input-sha256");
    let profile = input_file(Path::new(val("profile")?), CONFIG_MAX)?;
    let minters = input_file(Path::new(val("minters")?), CONFIG_MAX)?;
    let mut network = snapshot(&profile, &minters)?;
    let input_digest;
    let input_digest_checked;
    let image;
    let block_id;
    let expected_commitment;
    let root_anchor;

    if let Some(path) = flags.get("graphql") {
        if flags.contains_key("stored") {
            return Err("choose --graphql or --stored, not both".into());
        }
        let block_bytes = input_file(Path::new(path), FILE_MAX)?;
        (input_digest, input_digest_checked) = accept_input_hash(&block_bytes, input_expected)?;
        let block = block_envelope(&block_bytes)?;
        let reported = parse_hash(field(&block, "block_id")?)?;
        let leaves = block["block_merkle_tree_leaves"]
            .as_array()
            .ok_or("missing Merkle leaves")?;
        if leaves.len() != 16 {
            return Err("expected exactly 16 Merkle leaves".into());
        }
        let leaves = leaves
            .iter()
            .map(|leaf| parse_hash(leaf.as_str().ok_or("invalid leaf")?))
            .collect::<Res<Vec<_>>>()?;
        if proof_data::merkle::merkle_root(&leaves) != reported {
            return Err("Merkle root differs from reported block id".into());
        }
        root_anchor = match flags.get("root") {
            Some(trusted) if parse_hash(trusted)? == reported => "caller_supplied",
            Some(_) => return Err("Merkle root differs from the caller-supplied anchor".into()),
            None => "unanchored",
        };
        block_id = Some(hex(&reported));
        expected_commitment = Some(AvmBlockCommitment(leaves[9]));
        image = read_image_base64(field(&block, "data")?)?;
    } else {
        if flags.contains_key("root") {
            return Err("--root requires --graphql and its 16 Merkle leaves".into());
        }
        let block_bytes = input_file(Path::new(val("stored")?), FILE_MAX)?;
        (input_digest, input_digest_checked) = accept_input_hash(&block_bytes, input_expected)?;
        image = read_stored_image(&block_bytes)?.to_vec();
        block_id = None;
        expected_commitment = None;
        root_anchor = "unanchored";
    }

    let (carried, part) = part_of(&image)?;
    if expected_commitment.is_some_and(|c| c != carried) {
        return Err("AVM commitment differs from block Merkle leaf 9".into());
    }
    avm_block::verify_avm_block_commitment(part, carried)
        .map_err(|e| format!("AVM commitment rejected: {e:?}"))?;
    let embedded_config: [u8; 32] = part
        .get(8..40)
        .ok_or("short AVM header")?
        .try_into()
        .unwrap();
    let derived_config = network.config_hash;
    let scope = if wire_only {
        network.config_hash = embedded_config;
        "wire_only"
    } else {
        if derived_config != embedded_config {
            return Err("configuration mismatch: supply the exact network profile and minters; --wire-only is explicitly weaker".into());
        }
        "exact_config"
    };

    let parsed = avm_block::parse_avm_block_part(part, &network)
        .map_err(|e| format!("AVM part rejected: {e:?}"))?;
    let segment = &parsed.apply_segment;
    let records = segment.event_records().ok_or("invalid event records")?;
    let mut events = Vec::new();
    for (event_index, record) in records.iter().enumerate() {
        let event = avm_event_capnp_codec::decode_capnp_event(
            record,
            &network.event_schema_profile,
            &network.config,
        )
        .map_err(|e| format!("event decoding failed at {event_index}: {e:?}"))?;
        events.push(json!({
            "event_index": event_index,
            "event_name": event.event.event_name,
            "tx_hash": hex(&event.event.tx_hash),
            "lt": event.event.lt.to_string(),
            "src_dapp_id": hex(&event.src.dapp_id),
            "src_account": hex(&event.src.account_id),
        }));
    }
    let queue = segment.message_queue_delta();
    let mut consumed = Vec::new();
    let mut same_block = Vec::new();
    for range_data in &queue.consumed_ranges {
        for record in &range_data.payload.records {
            let bytes = range(
                range_data.payload.message_bytes_blob,
                record.byte_offset as usize,
                record.byte_len as usize,
            )?;
            consumed.push(message_hash(bytes, &network)?);
        }
    }
    for record in &queue.same_block_local_messages.records {
        let bytes = range(
            queue.same_block_local_messages.message_bytes_blob,
            record.byte_offset as usize,
            record.byte_len as usize,
        )?;
        same_block.push(message_hash(bytes, &network)?);
    }

    Ok(json!({
        "schema": RECEIPT_SCHEMA,
        "tool_version": VERSION,
        "decision": {
            "policy": policy.name(),
            "status": "accepted",
            "checks": {
                "caller_input_sha256": if input_digest_checked { "matched" } else { "not_requested" },
                "caller_merkle_root": if root_anchor == "caller_supplied" { "matched" } else { "not_requested" },
                "avm_merkle_leaf": if expected_commitment.is_some() { "matched" } else { "not_available" },
                "avm_part_commitment": "matched",
                "network_config": if wire_only { "wire_only" } else { "matched" },
                "bls_signatures": "not_verified",
                "finality": "not_verified",
            },
        },
        "sdk_commit": SDK,
        "scope": scope,
        "input_sha256": hex(&input_digest),
        "profile_sha256": hex(&Sha256::digest(&profile)),
        "minters_sha256": hex(&Sha256::digest(&minters)),
        "block_id": block_id,
        "merkle_root_matches": if expected_commitment.is_some() { Some(true) } else { None },
        "root_anchor": root_anchor,
        "avm_commitment": hex(&carried.0),
        "avm_commitment_matches": true,
        "derived_config_hash": hex(&derived_config),
        "embedded_config_hash": hex(&embedded_config),
        "exact_config_matched": if wire_only { None } else { Some(true) },
        "bls_signatures": "not_verified",
        "finality": "not_verified",
        "events": events,
        "consumed_message_hashes": consumed,
        "same_block_local_message_hashes": same_block,
    }))
}

const USAGE: &str = "AVM Block Receipt (SDK 0.7.4)

  avm-block-receipt --version [--json]\n  avm-block-receipt batch --manifest MANIFEST.json\n  avm-block-receipt reverify --manifest MANIFEST.json --manifest-sha256 HASH --report REPORT.json --report-sha256 HASH
  avm-block-receipt check --graphql BLOCK.json --profile PROFILE --minters MINTERS [options]
  avm-block-receipt check --stored STAND_BLOCK --profile PROFILE --minters MINTERS [options]

  --root HASH             Require a caller-trusted GraphQL Merkle root
  --input-sha256 HASH     Require an exact SHA-256 for the input file
  --wire-only             Decode using the block-carried config hash; not an exact check
  --policy MODE           diagnostic (default), pinned-input, anchored-exact

  Single checks write JSON only on success. Batch reports also include rejected rows. Exact config is the default.
  BLS signatures and network finality are never verified.";

const BATCH_SCHEMA: &str = "avm.block-receipt-batch.v1";
const MANIFEST_SCHEMA: &str = "avm.block-receipt-manifest.v1";
const MAX_BATCH: usize = 16;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchManifest {
    schema: String,
    profile: String,
    profile_sha256: String,
    minters: String,
    minters_sha256: String,
    #[serde(default)]
    wire_only: bool,
    blocks: Vec<BatchBlock>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchBlock {
    id: String,
    graphql: String,
    input_sha256: String,
    root: String,
}

fn path_under(base: &Path, relative: &str) -> Res<String> {
    let path = Path::new(relative);
    if relative.is_empty()
        || relative.len() > 512
        || relative
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        || relative
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | ".."))
        || !path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err("manifest paths must be relative with no traversal".into());
    }
    let mut resolved = base.to_path_buf();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        resolved.push(part.as_os_str());
        // Missing files remain row-level failures. Symlinks and special files
        // are never used as inputs; the bundle directory must not be modified
        // by untrusted processes while verification is running.
        if let Ok(stat) = symlink_metadata(&resolved) {
            let ft = stat.file_type();
            if (parts.peek().is_some() && !ft.is_dir()) || (parts.peek().is_none() && !ft.is_file())
            {
                return Err("manifest paths cannot traverse symlinks or special files".into());
            }
        }
    }
    resolved
        .into_os_string()
        .into_string()
        .map_err(|_| "non-UTF-8 manifest path".into())
}

fn canonical_hash(value: &str) -> Res<String> {
    Ok(hex(&parse_hash(value)?))
}

fn batch_report(manifest_path: &Path, raw: &[u8]) -> Res<Value> {
    let spec: BatchManifest = serde_json::from_slice(raw).map_err(|e| {
        format!(
            "invalid manifest at line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    if spec.schema != MANIFEST_SCHEMA || spec.blocks.is_empty() || spec.blocks.len() > MAX_BATCH {
        return Err("expected manifest v1 with 1 to 16 blocks".into());
    }
    let base = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let profile = path_under(base, &spec.profile)?;
    let minters = path_under(base, &spec.minters)?;
    let psha = canonical_hash(&spec.profile_sha256)?;
    let msha = canonical_hash(&spec.minters_sha256)?;
    let policy = if spec.wire_only {
        "pinned-input"
    } else {
        "anchored-exact"
    };
    let mut ids = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut work = Vec::new();
    for row in spec.blocks {
        if row.id.is_empty()
            || row.id.len() > 64
            || !row
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !ids.insert(row.id.clone())
        {
            return Err("expected unique alphanumeric labels (allowing - and _)".into());
        }
        let root = canonical_hash(&row.root)?;
        let digest = canonical_hash(&row.input_sha256)?;
        let path = path_under(base, &row.graphql)?;
        if !roots.insert(root.clone()) || !paths.insert(path.clone()) {
            return Err("manifest repeats a root or a capture path".into());
        }
        let flags = BTreeMap::from([
            ("profile".into(), profile.clone()),
            ("minters".into(), minters.clone()),
            ("policy".into(), policy.into()),
            ("graphql".into(), path),
            ("root".into(), root),
            ("input-sha256".into(), digest),
        ]);
        work.push((row.id, flags));
    }

    let mut accepted = 0;
    let mut rows = Vec::new();
    for (id, flags) in work {
        let row = match report(&flags, spec.wire_only) {
            Ok(r) if r["profile_sha256"] == psha && r["minters_sha256"] == msha => {
                if serde_json::to_vec(&r).map_or(true, |v| v.len() > 2 * 1024 * 1024) {
                    rows.push(
                        json!({"id": id, "status": "rejected", "reason": "receipt_output_limit"}),
                    );
                    continue;
                }
                accepted += 1;
                json!({"id": id, "status": "accepted", "block_id": r["block_id"],
                    "input_sha256": r["input_sha256"], "avm_commitment": r["avm_commitment"],
                    "events": r["events"].as_array().map(Vec::len),
                    "consumed_messages": r["consumed_message_hashes"].as_array().map(Vec::len), "receipt": r})
            }
            Ok(_) => {
                json!({"id": id, "status": "rejected", "reason": "configuration_input_digest_mismatch"})
            }
            Err(e) => {
                let reason = if e.contains("input SHA-256 differs") {
                    "capture_digest_mismatch"
                } else if e.contains("caller-supplied anchor") {
                    "caller_root_mismatch"
                } else if e.contains("configuration mismatch") {
                    "configuration_mismatch"
                } else {
                    "receipt_check_failed"
                };
                json!({"id": id, "status": "rejected", "reason": reason})
            }
        };
        rows.push(row);
    }
    let rejected = rows.len() - accepted;
    Ok(json!({
        "schema": BATCH_SCHEMA, "tool_version": VERSION, "sdk_commit": SDK,
        "policy": policy, "scope": if spec.wire_only {"wire_only"} else {"exact_config"},
        "manifest_sha256": hex(&Sha256::digest(raw)),
        "profile_sha256": psha, "minters_sha256": msha,
        "accepted": accepted, "rejected": rejected, "rows": rows,
        "root_provenance": "caller_supplied", "bls_signatures": "not_verified", "finality": "not_verified",
    }))
}

fn batch(manifest_path: &Path) -> Res<bool> {
    let raw = input_file(manifest_path, 64 * 1024)?;
    let report = batch_report(manifest_path, &raw)?;
    print_json(&report)?;
    Ok(report["rejected"] == 0)
}

/// Saved reports are parsed with duplicate keys rejected at every depth.
struct StrictValue(Value);

impl<'de> serde::Deserialize<'de> for StrictValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON without duplicate keys or floating-point values")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::from(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::from(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::from(v)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictValue(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(StrictValue(Value::Array(out)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, StrictValue(value))) = a.next_entry()? {
                    if out.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        d.deserialize_any(Visitor)
    }
}

fn pinned_bytes(path: &Path, pin: &str, max: usize, label: &str) -> Res<Vec<u8>> {
    let expected = parse_hash(pin)?;
    let bytes = input_file(path, max)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if actual != expected {
        return Err(format!("{label} SHA-256 differs from caller-supplied pin"));
    }
    Ok(bytes)
}

fn supported_version(version: &str) -> bool {
    matches!(version, "2.0.0" | "3.0.0" | "4.0.0" | VERSION)
}

fn reverify(args: impl Iterator<Item = std::ffi::OsString>) -> Res<bool> {
    let mut args = args;
    let mut opts = BTreeMap::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid flag")?;
        if !matches!(
            flag.as_str(),
            "--manifest" | "--manifest-sha256" | "--report" | "--report-sha256"
        ) {
            return Err("unknown reverify option".into());
        }
        let value = args.next().ok_or("missing reverify option value")?;
        if opts.insert(flag, value).is_some() {
            return Err("duplicate reverify option".into());
        }
    }
    let get = |flag| {
        opts.get(flag)
            .ok_or("reverify requires --manifest, --manifest-sha256, --report and --report-sha256")
    };
    let manifest = Path::new(get("--manifest")?);
    let manifest_pin = get("--manifest-sha256")?
        .to_str()
        .ok_or("invalid manifest pin")?;
    let saved = Path::new(get("--report")?);
    let report_pin = get("--report-sha256")?
        .to_str()
        .ok_or("invalid report pin")?;
    let bytes = pinned_bytes(manifest, manifest_pin, 64 * 1024, "manifest")?;
    let saved_bytes = pinned_bytes(saved, report_pin, 128 * 1024 * 1024, "report")?;
    let StrictValue(saved_report) = serde_json::from_slice(&saved_bytes).map_err(|e| {
        format!(
            "invalid saved report at line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    if saved_report["schema"] != BATCH_SCHEMA {
        return Err("unsupported saved report schema".into());
    }
    let saved_version = saved_report["tool_version"]
        .as_str()
        .ok_or("missing saved tool version")?;
    if !supported_version(saved_version) {
        return Err("unsupported saved tool version".into());
    }
    let mut replayed = batch_report(manifest, &bytes)?;
    let accepted = replayed["accepted"].clone();
    let rejected = replayed["rejected"].clone();
    // Exactly one compatibility substitution: the replay's version label in
    // the report and its embedded receipts. Every other field must match.
    replayed["tool_version"] = json!(saved_version);
    if let Some(rows) = replayed["rows"].as_array_mut() {
        for row in rows {
            if let Some(receipt) = row.get_mut("receipt") {
                receipt["tool_version"] = json!(saved_version);
            }
        }
    }
    let matched = replayed == saved_report;
    print_json(&json!({
        "schema": "avm.block-receipt-reverification.v1", "tool_version": VERSION, "sdk_commit": SDK,
        "decision": if matched {"matched"} else {"mismatch"},
        "manifest_sha256": hex(&Sha256::digest(&bytes)), "report_sha256": hex(&Sha256::digest(&saved_bytes)),
        "saved_tool_version": saved_version, "replayed_accepted": accepted, "replayed_rejected": rejected,
        "root_provenance": "caller_supplied", "bls_signatures": "not_verified", "finality": "not_verified",
    }))?;
    Ok(matched && rejected == 0)
}

fn print_json(value: &Value) -> Res<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value).map_err(|e| e.to_string())?;
    writeln!(out).map_err(|e| e.to_string())
}

fn run() -> Res<()> {
    let mut args = env::args().skip(1);
    let sub = args.next();
    if sub
        .as_deref()
        .is_none_or(|s| matches!(s, "--help" | "-h" | "help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    if sub.as_deref() == Some("--version") {
        return match (args.next().as_deref(), args.next()) {
            (None, None) => {
                println!("avm-block-receipt {VERSION}");
                Ok(())
            }
            (Some("--json"), None) => print_json(&json!({
                "tool": "avm-block-receipt",
                "version": VERSION,
                "receipt_schema": RECEIPT_SCHEMA,
                "sdk_commit": SDK,
            })),
            _ => Err("use --version or --version --json".into()),
        };
    }
    if sub.as_deref() != Some("check") {
        return Err("expected check (see --help)".into());
    }
    let mut options = BTreeMap::new();
    let mut wire = false;
    while let Some(opt) = args.next() {
        if opt == "--wire-only" && !wire {
            wire = true;
            continue;
        }
        let name = opt
            .strip_prefix("--")
            .filter(|n| {
                matches!(
                    *n,
                    "graphql"
                        | "stored"
                        | "profile"
                        | "minters"
                        | "root"
                        | "policy"
                        | "input-sha256"
                )
            })
            .ok_or("unknown or repeated option (see --help)")?;
        let argument = args
            .next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {opt}"))?;
        if options.insert(name.to_string(), argument).is_some() {
            return Err(format!("repeated option {opt}"));
        }
    }
    print_json(&report(&options, wire)?)
}

fn gate(pass: bool) -> u8 {
    if pass {
        0
    } else {
        1
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let result = if command.as_deref().is_some_and(|a| a == "batch") {
        match (args.next(), args.next(), args.next()) {
            (Some(flag), Some(path), None) if flag == "--manifest" => {
                batch(Path::new(&path)).map(gate)
            }
            _ => Err("use batch --manifest MANIFEST.json".into()),
        }
    } else if command.as_deref().is_some_and(|a| a == "reverify") {
        reverify(args).map(gate)
    } else if command.as_deref().is_some_and(|a| a == "review") {
        review::run(args).map(gate)
    } else if command.as_deref().is_some_and(|a| a == "triage") {
        triage::run(args)
    } else {
        run().map(|()| 0)
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("avm-block-receipt: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes_require_canonical_byte_length() {
        assert_eq!(parse_hash(&"aA".repeat(32)).unwrap(), [0xaa; 32]);
        assert!(parse_hash(&"z".repeat(64)).is_err());
        assert!(parse_hash(&"é".repeat(32)).is_err());
    }
    #[test]
    fn reads_are_bounded() {
        assert_eq!(read_up_to(&[1, 2][..], 2).unwrap(), [1, 2]);
        assert!(read_up_to(&[1, 2, 3][..], 2).is_err());
    }
    #[test]
    fn excessive_zstd_window_is_refused_before_allocation() {
        assert!(check_zstd_window(&[
            0x28, 0xb5, 0x2f, 0xfd, 0xff, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
            255
        ])
        .is_err());
        assert!(check_zstd_window(&[0x28, 0xb5, 0x2f, 0xfd, 0, 255]).is_err());
        assert!(check_zstd_window(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0x58]).is_ok());
    }
    #[test]
    fn receipt_policy_names_are_explicit() {
        assert_eq!(Policy::parse(None).unwrap(), Policy::Diagnostic);
        assert!(Policy::parse(Some(&"verified".into())).is_err());
        let mut flags = BTreeMap::new();
        assert!(Policy::PinnedInput.setup(&flags, false).is_err());
        flags.insert("input-sha256".into(), "0".repeat(64));
        assert!(Policy::PinnedInput.setup(&flags, true).is_ok());
        flags.insert("graphql".into(), "block.json".into());
        flags.insert("root".into(), "0".repeat(64));
        assert!(Policy::AnchoredExact.setup(&flags, true).is_err());
        assert!(Policy::AnchoredExact.setup(&flags, false).is_ok());
    }
    #[test]
    fn input_digest_is_compared_to_exact_bytes() {
        let expected = hex(&Sha256::digest(b"abc"));
        let (_, compared) = accept_input_hash(b"abc", Some(&expected)).unwrap();
        assert!(compared);
        assert!(accept_input_hash(b"abcd", Some(&expected)).is_err());
        assert!(!accept_input_hash(b"abc", None).unwrap().1);
    }
    #[test]
    fn invalid_envelopes_fail_without_panicking() {
        for input in [&[][..], &[255; 8][..], &[0; 60][..]] {
            assert!(part_of(input).is_err());
        }
        assert!(read_stored_image(&[255; 8]).is_err());
        assert!(read_image_base64("!!!").is_err());
        assert!(read_image_base64("AAAAAAAAAAAB").is_err());
        assert!(block_envelope(br#"{"errors":[{"message":"upstream error"}]}"#).is_err());
    }
}
