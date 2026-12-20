//! Regression tests for 100,000-level JSON nesting in the library and the
//! `hivemind-receipts-verify` CLI binary.
//!
//! The library group and the CLI group each have 10 seconds to reject the 100k-deep inputs.
//! Neither may panic, overflow the stack or return `VERIFIED`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hivemind_receipts_verify::action_line::action_line_json;
use hivemind_receipts_verify::bilateral::parse_counterparty_confirmation_bytes;
use hivemind_receipts_verify::ojson::parse;
use hivemind_receipts_verify::replay::{cedar_check, cel_check};
use hivemind_receipts_verify::sdjwt::verify_sd_jwt;
use hivemind_receipts_verify::trust::{trust_from_json, TrustRoots};
use hivemind_receipts_verify::verify::{verify_bundle, BundleOptions};
use hivemind_receipts_verify::{
    verify_bilateral_json, verify_equivocation_json, verify_request_json, verify_statement_json,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const DEPTH: usize = 100_000;
const MAX_DURATION: Duration = Duration::from_secs(10);

fn deep_nested_object(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 7 + 1);
    for _ in 0..depth {
        s.push_str(r#"{"a":"#);
    }
    s.push('0');
    for _ in 0..depth {
        s.push('}');
    }
    s
}

fn deep_nested_array(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
        s.push('[');
    }
    s.push('0');
    for _ in 0..depth {
        s.push(']');
    }
    s
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let dir = base.join(format!("{}_{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).expect("create target tmpdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn minimal_trust_json() -> String {
    r#"{"issuers":[],"log_keys":[],"note_verifiers":[]}"#.to_string()
}

fn sample_checkpoint_pair() -> (String, String) {
    let suite_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/vectors.json");
    let raw = std::fs::read_to_string(suite_path).expect("read vectors.json");
    let v = parse(&raw).expect("parse vectors.json");
    let cp = v
        .get("cases")
        .and_then(|c| c.as_arr())
        .and_then(|a| a.first())
        .and_then(|c| c.get("checkpoint"))
        .and_then(|x| x.as_str())
        .expect("checkpoint in vectors.json")
        .to_string();
    (cp.clone(), cp)
}

#[test]
// The library rejects JSON nested 100,000 levels deep promptly, before verifying.
fn library_rejects_nested_json() {
    let obj = deep_nested_object(DEPTH);
    let arr = deep_nested_array(DEPTH);
    let trust_str = minimal_trust_json();
    let trust = trust_from_json(&trust_str, &[]).expect("minimal trust");

    let start = Instant::now();

    for (label, payload) in [("object", obj.as_str()), ("array", arr.as_str())] {
        let err = parse(payload).expect_err(&format!("ojson::parse should reject 100k {label}"));
        assert!(err.contains("deep"), "unexpected ojson error for {label}: {err}");

        assert!(
            trust_from_json(payload, &[]).is_err(),
            "trust_from_json should reject 100k {label}"
        );

        // verify_request_json receives the raw deep payload + embedded fields in separate cases.
        let req_out = verify_request_json(payload);
        assert!(req_out.contains(r#""error""#), "verify_request_json({label}) => {req_out}");
        assert!(!req_out.contains("VERIFIED"), "must never verify: {req_out}");

        let req_trust = format!(r#"{{"trust":{payload},"bundle":""}}"#);
        let req_trust_out = verify_request_json(&req_trust);
        assert!(req_trust_out.contains(r#""error""#), "verify_request_json(trust={label}) => {req_trust_out}");
        assert!(!req_trust_out.contains("VERIFIED"));

        let req_entry = format!(r#"{{"trust":{trust_str},"entry":{payload}}}"#);
        let req_entry_out = verify_request_json(&req_entry);
        assert!(req_entry_out.contains(r#""error""#), "verify_request_json(entry={label}) => {req_entry_out}");
        assert!(!req_entry_out.contains("VERIFIED"));

        // verify_statement_json must reject both deep trust and deep aux/disclosure values.
        let stmt_trust_out = verify_statement_json("", "", payload, "{}");
        assert!(stmt_trust_out.contains(r#""error""#), "verify_statement_json(trust={label}) => {stmt_trust_out}");
        assert!(!stmt_trust_out.contains("VERIFIED"));

        let stmt_aux_out = verify_statement_json("", "", &trust_str, payload);
        assert!(stmt_aux_out.contains(r#""error""#), "verify_statement_json(aux={label}) => {stmt_aux_out}");
        assert!(!stmt_aux_out.contains("VERIFIED"));

        let eq_out = verify_equivocation_json(payload);
        assert!(eq_out.contains(r#""INVALID_INPUT""#), "verify_equivocation_json({label}) => {eq_out}");
        assert!(!eq_out.contains("VERIFIED") && !eq_out.contains("CONSISTENT"));

        let bi_out = verify_bilateral_json(payload);
        assert!(bi_out.contains(r#""error""#), "verify_bilateral_json({label}) => {bi_out}");
        assert!(!bi_out.contains("VERIFIED") && !bi_out.contains(r#""valid":true"#));

        let al_out = action_line_json(payload);
        assert!(al_out.contains(r#""error""#), "action_line_json({label}) => {al_out}");

        assert!(
            parse_counterparty_confirmation_bytes(payload.as_bytes()).is_err(),
            "parse_counterparty_confirmation_bytes should reject 100k {label}"
        );

        // verify_bundle gets 100k-deep JSON bytes in place of a receipt file.
        let bundle_rep = verify_bundle(payload.as_bytes(), &trust, &BundleOptions::default())
            .expect("verify_bundle returns FAILED report on non-CBOR bytes");
        assert_eq!(bundle_rep.verdict, "FAILED");
        assert_ne!(bundle_rep.verdict, "VERIFIED");

        // verify_sd_jwt reads the JWT header with serde_json::from_slice.
        let b64_hdr = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let sd = format!("{b64_hdr}.e30.AA~");
        let sd_verdict = verify_sd_jwt(&sd, &[4u8; 65]);
        assert!(!sd_verdict.valid, "verify_sd_jwt should reject 100k {label}");

        // Cedar and CEL replay use serde_json::from_str when compiled with --features full.
        let c_chk = cedar_check(
            r#"permit (principal, action, resource);"#,
            ("User", "alice"),
            "read",
            ("Tool", "x"),
            payload,
            true,
        );
        assert_ne!(c_chk.status, "pass", "cedar_check must not pass on 100k {label}");
        let cel_chk = cel_check("true", payload, true);
        assert_ne!(cel_chk.status, "pass", "cel_check must not pass on 100k {label}");
    }

    // A failed envelope remains a failure with empty TrustRoots.
    assert!(verify_bundle(obj.as_bytes(), &TrustRoots::default(), &BundleOptions::default()).unwrap().verdict == "FAILED");

    let elapsed = start.elapsed();
    assert!(
        elapsed < MAX_DURATION,
        "100k library checks took {:?} (must be < {:?})",
        elapsed,
        MAX_DURATION
    );
}

#[test]
// The CLI rejects files with JSON nested 100,000 levels deep promptly, before verifying.
fn cli_rejects_nested_json_files() {
    let bin = env!("CARGO_BIN_EXE_hivemind-receipts-verify");
    let tmp = TempDirGuard::new("deep_json_cli");

    let deep_obj_path = tmp.path().join("deep_obj.json");
    let deep_arr_path = tmp.path().join("deep_arr.json");
    let deep_jsonl_path = tmp.path().join("deep.jsonl");
    let trust_path = tmp.path().join("trust.json");
    let cp_a_path = tmp.path().join("cp_a.txt");
    let cp_b_path = tmp.path().join("cp_b.txt");

    let obj = deep_nested_object(DEPTH);
    let arr = deep_nested_array(DEPTH);
    std::fs::write(&deep_obj_path, &obj).unwrap();
    std::fs::write(&deep_arr_path, &arr).unwrap();
    std::fs::write(&deep_jsonl_path, format!("{obj}\n{arr}\n")).unwrap();
    std::fs::write(&trust_path, minimal_trust_json()).unwrap();
    let (cp_a, cp_b) = sample_checkpoint_pair();
    std::fs::write(&cp_a_path, cp_a).unwrap();
    std::fs::write(&cp_b_path, cp_b).unwrap();

    let start = Instant::now();

    for deep_path in [&deep_obj_path, &deep_arr_path] {
        // hivemind-receipts-verify verify <deep.json> --trust <valid_trust.json> --json -> FAILED (exit 1)
        let out = Command::new(bin)
            .args(["verify", deep_path.to_str().unwrap(), "--trust", trust_path.to_str().unwrap(), "--json"])
            .output()
            .expect("run hv verify");
        assert_eq!(out.status.code(), Some(1), "hv verify on deep receipt: stderr={}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(r#""verdict": "FAILED""#), "stdout: {stdout}");
        assert!(!stdout.contains(r#""verdict": "VERIFIED""#));

        // hivemind-receipts-verify verify <deep.json> --trust <deep.json> -> exit 2 (input error)
        let out_trust = Command::new(bin)
            .args(["verify", deep_path.to_str().unwrap(), "--trust", deep_path.to_str().unwrap()])
            .output()
            .expect("run hv verify with deep trust");
        assert_eq!(out_trust.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out_trust.stderr).contains("JSON nesting too deep"));

        // hivemind-receipts-verify verify <deep.json> --trust <valid_trust.json> --disclosure <deep.json> -> exit 2
        let out_disc = Command::new(bin)
            .args([
                "verify",
                deep_path.to_str().unwrap(),
                "--trust",
                trust_path.to_str().unwrap(),
                "--disclosure",
                deep_path.to_str().unwrap(),
            ])
            .output()
            .expect("run hv verify with deep disclosure");
        assert_eq!(out_disc.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out_disc.stderr).contains("JSON nesting too deep"));

        // hivemind-receipts-verify verify-entry <deep.json> --trust <valid_trust.json> -> exit 2
        let out_entry = Command::new(bin)
            .args(["verify-entry", deep_path.to_str().unwrap(), "--trust", trust_path.to_str().unwrap()])
            .output()
            .expect("run hv verify-entry");
        assert_eq!(out_entry.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out_entry.stderr).contains("JSON nesting too deep"));

        // hivemind-receipts-verify equivocation <a> <b> --trust <deep.json> -> exit 2
        let out_eq_trust = Command::new(bin)
            .args([
                "equivocation",
                cp_a_path.to_str().unwrap(),
                cp_b_path.to_str().unwrap(),
                "--trust",
                deep_path.to_str().unwrap(),
            ])
            .output()
            .expect("run hv equivocation with deep trust");
        assert_eq!(out_eq_trust.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out_eq_trust.stderr).contains("JSON nesting too deep"));

        // hivemind-receipts-verify equivocation <a> <b> --trust <valid_trust.json> --proof <deep.json> -> exit 2
        let out_eq_proof = Command::new(bin)
            .args([
                "equivocation",
                cp_a_path.to_str().unwrap(),
                cp_b_path.to_str().unwrap(),
                "--trust",
                trust_path.to_str().unwrap(),
                "--proof",
                deep_path.to_str().unwrap(),
            ])
            .output()
            .expect("run hv equivocation with deep proof");
        assert_eq!(out_eq_proof.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out_eq_proof.stderr).contains("JSON nesting too deep"));

        // hivemind-receipts-verify action-line <deep.json> -> exit 0 with {"error":...}
        let out_al = Command::new(bin)
            .args(["action-line", deep_path.to_str().unwrap()])
            .output()
            .expect("run hv action-line");
        assert_eq!(out_al.status.code(), Some(0));
        let al_stdout = String::from_utf8_lossy(&out_al.stdout);
        assert!(al_stdout.contains(r#""error""#), "action-line stdout: {al_stdout}");
        assert!(al_stdout.contains("JSON nesting too deep"), "action-line stdout: {al_stdout}");
    }

    // hivemind-receipts-verify batch-jsonl <deep.jsonl> -> exit 0, two {"error":...} lines
    let out_batch = Command::new(bin)
        .args(["batch-jsonl", deep_jsonl_path.to_str().unwrap()])
        .output()
        .expect("run hv batch-jsonl");
    assert_eq!(out_batch.status.code(), Some(0));
    let batch_stdout = String::from_utf8_lossy(&out_batch.stdout);
    let lines: Vec<&str> = batch_stdout.lines().collect();
    assert_eq!(lines.len(), 2, "batch stdout: {batch_stdout}");
    for line in lines {
        assert!(line.contains(r#""error""#), "batch line: {line}");
        assert!(line.contains("JSON nesting too deep"), "batch line: {line}");
        assert!(!line.contains("VERIFIED"));
    }

    let elapsed = start.elapsed();
    assert!(
        elapsed < MAX_DURATION,
        "100k CLI checks took {:?} (must be < {:?})",
        elapsed,
        MAX_DURATION
    );
}
