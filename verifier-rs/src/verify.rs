//! The verifier, as in `cli/src/core/verify.ts` and `cli/src/core/checks.ts`: the same checks in the same order,
//! the same four statuses (pass, fail, skip, unavailable) with the same reasons, and the same rule for the three
//! verdicts (VERIFIED, FAILED, CANNOT_CHECK). Supports EdDSA, ES256, ES384 (P-384), and FIPS 204 ML-DSA-44/65/87,
//! RFC 3161 timestamps, cryptographic equivocation proofs, and bilateral W0-W3 confirmations.
use crate::bilateral::{
    capsule_digests_for_bilateral, compute_confirmation_level, parse_counterparty_confirmation_bytes,
    verify_counterparty_confirmation, CounterpartyConfirmation,
};
use crate::bundle::{decode_bundle_any_format, newer_bundle_version, AnchorStep};
use crate::capsule::{
    capsule_of_unknown_profile, parse_batch_payload, parse_capsule, plain_json, prop, verify_batch_inclusion,
    verify_disclosure, BatchPayload, BATCH_PROFILE_URI,
};
use crate::cbor::Value;
use crate::cose::{
    extract_receipts, parse_receipt, parse_sign1, statement_leaf_bytes, verify_countersignature, verify_receipt,
    verify_sign1, PubKey, Receipt, SigCheck, Sign1, CUSTOMER_ISSUER_ALLOWED_ALGS, HYPEREUM_OPERATED_ALLOWED_ALGS,
};
use crate::js::{cbor_string, cbor_truthy, is_js_space, is_safe_integer, js_trim, number_to_string, utc_text};
use crate::merkle::{leaf_hash, verify_consistency, verify_inclusion, ConsistencyProof, InclusionProof};
use crate::note::{
    note_key_id, parse_checkpoint, verify_checkpoint_signatures, Cosignature, NoteVerifier, NOTE_KEY_COSIGNATURE,
    NOTE_KEY_ED25519,
};
use crate::ojson::OJson;
use crate::rfc3161::verify_timestamp_token;
use crate::shard::{anchor_entry_from_shard_checkpoint, anchor_entry_leaf_hash, parse_log_origin, LogOrigin};
use crate::trust::{
    is_issuer_id, IssuerTrust, KeyRecord, LogRecord, SignatureStatus, TrustRoots, WitnessPolicy, CHECK_NAMES, V1_REQUIRED_CHECKS,
};
use serde::{Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

// The build ID bound into the run ID.

pub const VERIFIER_BUILD_ID: &[u8] = match option_env!("HV_SOURCE_DIGEST") {
    Some(d) if !d.is_empty() => d.as_bytes(),
    _ => concat!("hivemind-receipts-verify:", env!("CARGO_PKG_VERSION")).as_bytes(),
};

fn default_verifier_build_id() -> String {
    match option_env!("HV_SOURCE_DIGEST") {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => hex(&sha256(concat!("hivemind-receipts-verify:", env!("CARGO_PKG_VERSION")).as_bytes())),
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn build_id_slot() -> &'static Mutex<String> {
    static SLOT: OnceLock<Mutex<String>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(default_verifier_build_id()))
}

/// Bind the build id to the bytes of the running build (the WebAssembly module or the native binary).
pub fn set_verifier_build_id_from_bytes(wasm_bytes: &[u8]) -> String {
    let hex_id = hex(&sha256(wasm_bytes));
    if let Ok(mut guard) = build_id_slot().lock() {
        *guard = hex_id.clone();
    }
    hex_id
}

pub fn active_verifier_build_id() -> String {
    if let Ok(guard) = build_id_slot().lock() {
        return guard.clone();
    }
    default_verifier_build_id()
}

/// `computeDeterministicRunId`: `vrun_` and the SHA-256 of the build id, the statement's hash, the hash of the
/// checkpoint (trimmed, CRLF read as LF) and the hash of the trust file's canonical JSON.
pub fn compute_deterministic_run_id(statement: &[u8], checkpoint: &str, trust_canonical_json: &str) -> String {
    let build_id = active_verifier_build_id();
    let cp_norm = js_trim(checkpoint).replace("\r\n", "\n");
    let mut material = Vec::with_capacity(build_id.len() + 96);
    material.extend_from_slice(build_id.as_bytes());
    material.extend_from_slice(&sha256(statement));
    material.extend_from_slice(&sha256(cp_norm.as_bytes()));
    material.extend_from_slice(&sha256(trust_canonical_json.as_bytes()));
    format!("vrun_{}", hex(&sha256(&material)))
}

/// `isValidVerificationRunId`: `vrun_` and 16 to 64 lowercase hex digits.
pub fn is_valid_verification_run_id(v: &str) -> bool {
    v.strip_prefix("vrun_")
        .is_some_and(|h| (16..=64).contains(&h.len()) && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

// Check statuses and the verdict follow checks.ts.

/// As in `JSON.stringify`, a safe integer has no fraction and a non-finite value becomes null.
fn ser_num<S: Serializer>(x: &f64, s: S) -> Result<S::Ok, S::Error> {
    if !x.is_finite() {
        s.serialize_unit()
    } else if x.fract() == 0.0 && x.abs() <= 9_007_199_254_740_991.0 {
        s.serialize_i64(*x as i64)
    } else {
        s.serialize_f64(*x)
    }
}

fn ser_opt_num<S: Serializer>(x: &Option<f64>, s: S) -> Result<S::Ok, S::Error> {
    match x {
        Some(v) => ser_num(v, s),
        None => s.serialize_unit(),
    }
}

fn ser_nums<S: Serializer>(xs: &[f64], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(xs.len()))?;
    for x in xs {
        seq.serialize_element(&JsNum(*x))?;
    }
    seq.end()
}

struct JsNum(f64);

impl Serialize for JsNum {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ser_num(&self.0, s)
    }
}

/// One check of a report (`CheckResult`): `reason` exactly when the status is unavailable, with `host` and `at`
/// for unreachable requests with caller-supplied fetch details.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Check {
    pub check: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_opt_num")]
    pub at: Option<f64>,
}

impl Check {
    /// A check that ran: pass or fail, with one detail.
    pub fn ran(name: &str, ok: bool, detail: &str) -> Check {
        check(name, ok, detail, detail)
    }
    /// A check that could not run, with its reason.
    pub fn unavailable(name: &str, reason: &str, detail: &str) -> Check {
        unavailable(name, reason, detail, None)
    }
}

/// A fetch the caller made for the verifier and that failed (`FetchFailure`). The verifier itself never fetches.
#[derive(Clone, Debug, PartialEq)]
pub struct Fetch {
    pub host: String,
    pub at: f64,
}

fn check(name: &str, ok: bool, pass_detail: impl Into<String>, fail_detail: impl Into<String>) -> Check {
    Check {
        check: name.into(),
        status: if ok { "pass" } else { "fail" }.into(),
        detail: if ok { pass_detail.into() } else { fail_detail.into() },
        reason: None,
        host: None,
        at: None,
    }
}

fn passed(name: &str, detail: impl Into<String>) -> Check {
    check(name, true, detail, "")
}

fn failed(name: &str, detail: impl Into<String>) -> Check {
    check(name, false, "", detail)
}

pub fn unavailable(name: &str, reason: &str, detail: impl Into<String>, fetch: Option<&Fetch>) -> Check {
    let fetch = fetch.filter(|_| reason == "unreachable");
    Check {
        check: name.into(),
        status: "unavailable".into(),
        detail: detail.into(),
        reason: Some(reason.into()),
        host: fetch.map(|f| f.host.clone()),
        at: fetch.map(|f| f.at),
    }
}

/// `settleStatuses`: a check that could not run stays unavailable when it is required and becomes skip when not.
pub fn settle_statuses(checks: Vec<Check>, required: &[String]) -> Vec<Check> {
    checks
        .into_iter()
        .map(|c| {
            if c.status == "unavailable" && !required.contains(&c.check) {
                Check { check: c.check, status: "skip".into(), detail: c.detail, reason: None, host: None, at: None }
            } else {
                c
            }
        })
        .collect()
}

/// `verdictOf`: FAILED if any check failed; CANNOT_CHECK if a required check did not pass (unavailable, skipped
/// or absent); VERIFIED otherwise.
pub fn verdict_of(checks: &[Check], required: &[String]) -> &'static str {
    if checks.iter().any(|c| c.status == "fail") {
        return "FAILED";
    }
    for name in required {
        let mut results = checks.iter().filter(|c| &c.check == name).peekable();
        if results.peek().is_none() || results.any(|c| c.status != "pass") {
            return "CANNOT_CHECK";
        }
    }
    "VERIFIED"
}

/// `decide` returns the verdict and settled checks. A run counts as recorded here when its ID has valid
/// syntax. Without one, the result cannot be VERIFIED.
fn decide(checks: Vec<Check>, required: &[String], run_id: &str) -> (String, Vec<Check>) {
    let mut settled = settle_statuses(checks, required);
    let recorded = is_valid_verification_run_id(run_id);
    if !recorded {
        settled.push(unavailable("run_id", "run_not_recorded", "no valid verification run id: this run was not recorded", None));
    }
    let verdict = verdict_of(&settled, required);
    let verdict = if verdict == "VERIFIED" && !recorded { "CANNOT_CHECK" } else { verdict };
    (verdict.to_string(), settled)
}

fn witness_policy_present(trust: &TrustRoots) -> bool {
    match &trust.witness_policy {
        WitnessPolicy::None => false,
        WitnessPolicy::Raw(v) => v.truthy(),
        WitnessPolicy::Checked { .. } => true,
    }
}

/// `requiredChecksOf`: a version 2 trust file's `required_checks`, or version 1's fixed set (with the witness
/// quorum when the file pins a witness policy).
pub fn required_checks_of(trust: &TrustRoots) -> Vec<String> {
    if trust.format == 2 {
        let mut req = match &trust.required_checks {
            Some(r) => r.clone(),
            None => return CHECK_NAMES.iter().map(|c| c.to_string()).collect(),
        };
        // Anti-downgrade guard: a signed or unchecked Trust File v2 must never strip "trust_file"
        // from its own required_checks to bypass BUILT_IN_TRUST_ROOTS or caller-pinned trust roots.
        // Only an explicitly unsigned caller-supplied Trust File v2 (e.g., archived retired v1 log
        // keys) may omit "trust_file".
        if trust.trust_file_signature != Some(SignatureStatus::Unsigned)
            && !req.iter().any(|c| c == "trust_file")
        {
            req.push("trust_file".into());
        }
        return req;
    }
    let mut required: Vec<String> = V1_REQUIRED_CHECKS.iter().map(|c| c.to_string()).collect();
    if witness_policy_present(trust) {
        required.push("witness_quorum".into());
    }
    required
}

/// The checks a log entry proof can carry: it has no receipt, capsule, disclosure or anchor proof.
pub const LOG_ENTRY_CHECKS: [&str; 9] = [
    "envelope",
    "trust_file",
    "issuer_identity",
    "signature",
    "key_validity",
    "inclusion",
    "checkpoint_signature",
    "witness_quorum",
    "witness_independence",
];

pub fn required_log_entry_checks_of(trust: &TrustRoots) -> Vec<String> {
    required_checks_of(trust).into_iter().filter(|c| LOG_ENTRY_CHECKS.contains(&c.as_str())).collect()
}


#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LogInfo {
    pub origin: String,
    #[serde(rename = "treeSize", serialize_with = "ser_num")]
    pub tree_size: f64,
    #[serde(rename = "leafIndex", serialize_with = "ser_num")]
    pub leaf_index: f64,
}

/// A batch payload as the report writes it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BatchJson {
    pub profile: &'static str,
    pub batch_root: String,
    #[serde(serialize_with = "ser_num")]
    pub count: f64,
    pub first_action_id: String,
    pub last_action_id: String,
    pub window_start: String,
    pub window_end: String,
}

impl From<&BatchPayload> for BatchJson {
    fn from(b: &BatchPayload) -> BatchJson {
        BatchJson {
            profile: BATCH_PROFILE_URI,
            batch_root: b.batch_root.clone(),
            count: b.count,
            first_action_id: b.first_action_id.clone(),
            last_action_id: b.last_action_id.clone(),
            window_start: b.window_start.clone(),
            window_end: b.window_end.clone(),
        }
    }
}

/// `VerifyReport`, field for field.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub verdict: String,
    pub required_checks: Vec<String>,
    pub run_id: String,
    pub verification_run_id: String,
    #[serde(rename = "verificationRunId")]
    pub verification_run_id_camel: String,
    pub verifier_build_id: String,
    pub checks: Vec<Check>,
    #[serde(rename = "assertedOnly")]
    pub asserted_only: Vec<String>,
    pub capsule: Option<serde_json::Value>,
    pub batch: Option<BatchJson>,
    pub issuer_tier: Option<String>,
    #[serde(rename = "issuerTier")]
    pub issuer_tier_text: Option<String>,
    pub log: Option<LogInfo>,
    #[serde(rename = "witnessTimes", serialize_with = "ser_nums")]
    pub witness_times: Vec<f64>,
    #[serde(serialize_with = "ser_opt_num")]
    pub registered_at: Option<f64>,
    pub confirmation_level: String,
    pub failure_summary: Option<String>,
    pub tampered_region: Option<String>,
}

impl Report {
    fn empty(verdict: String, required: Vec<String>, run_id: &str, checks: Vec<Check>) -> Report {
        Report {
            verdict,
            required_checks: required,
            run_id: run_id.into(),
            verification_run_id: run_id.into(),
            verification_run_id_camel: run_id.into(),
            verifier_build_id: active_verifier_build_id(),
            checks,
            asserted_only: Vec::new(),
            capsule: None,
            batch: None,
            issuer_tier: None,
            issuer_tier_text: None,
            log: None,
            witness_times: Vec::new(),
            registered_at: None,
            confirmation_level: "W0".into(),
            failure_summary: None,
            tampered_region: None,
        }
    }

    /// The capsule id when the report carries a capsule.
    pub fn capsule_id(&self) -> Option<&str> {
        self.capsule.as_ref().and_then(|c| c.get("capsule_id")).and_then(|v| v.as_str())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|e| format!("{{\"error\":{}}}", crate::js::json_quote(&e.to_string())))
    }
}

/// `envelopeFailure`: the envelope itself does not parse; one failing check, nothing else read.
fn envelope_failure(run_id: &str, detail: &str, required: Vec<String>) -> Report {
    let mut r = Report::empty("FAILED".into(), required, run_id, vec![failed("envelope", detail)]);
    r.failure_summary = Some("First failing check: envelope parse failed (tampered region: protected header).".into());
    r.tampered_region = Some("protected header".into());
    r
}

/// `unsupportedEnvelope`: an input of a format this verifier does not read; nothing failed, nothing was checked.
fn unsupported_envelope(run_id: &str, detail: &str, required: Vec<String>) -> Report {
    let (verdict, checks) = decide(vec![unavailable("envelope", "unsupported", detail, None)], &required, run_id);
    Report::empty(verdict, required, run_id, checks)
}

/// `formatReport`: the report as the command line prints it.
pub fn format_report(r: &Report) -> String {
    let run_id = [&r.run_id, &r.verification_run_id, &r.verification_run_id_camel]
        .into_iter()
        .find(|s| !s.is_empty())
        .cloned()
        .unwrap_or_default();
    let issuer = r.issuer_tier_text.clone().unwrap_or_else(|| "Tier unknown".into());
    if !is_valid_verification_run_id(&run_id) {
        return format!("VERDICT: CANNOT_CHECK (run_not_recorded: missing or invalid verification_run_id)\nIssuer: {}", issuer);
    }
    let effective = if r.verdict == "VERIFIED" || r.verdict == "FAILED" { r.verdict.as_str() } else { "CANNOT_CHECK" };
    let mut lines = vec![
        format!("VERDICT: {}", effective),
        format!("run_id: {}", run_id),
        format!("verification_run_id: {}", run_id),
        format!("Issuer: {}", issuer),
    ];
    if let Some(s) = r.failure_summary.as_ref().filter(|s| !s.is_empty()) {
        lines.push(format!("Failure: {}", s));
    }
    if effective == "CANNOT_CHECK" {
        let open: Vec<&str> = r
            .required_checks
            .iter()
            .filter(|name| !r.checks.iter().any(|c| &c.check == *name && c.status == "pass"))
            .map(|s| s.as_str())
            .collect();
        lines.push(format!(
            "Could not check: {}",
            if open.is_empty() { "the report names no open required check".to_string() } else { open.join(", ") }
        ));
    }
    for c in &r.checks {
        let fetch_failed = match (&c.reason, &c.host) {
            (Some(reason), Some(host)) if reason == "unreachable" => {
                format!(": {}{}", host, c.at.map(|at| format!(" at {}", utc_text(at))).unwrap_or_default())
            }
            _ => String::new(),
        };
        let why = match &c.reason {
            Some(reason) if c.status == "unavailable" && !reason.is_empty() => format!(" ({}{})", reason, fetch_failed),
            _ => String::new(),
        };
        lines.push(format!("  [{:<11}] {}: {}{}", c.status.to_uppercase(), c.check, c.detail, why));
    }
    let asserted = r.asserted_only.join(", ");
    lines.push(format!("Asserted only (not attested by this receipt): {}", if asserted.is_empty() { "none" } else { &asserted }));
    lines.push(
        "A receipt proves registration, signatures, witnessed checkpoints and disclosed commitments. It does not prove an output was correct or that an unwitnessed fact is true."
            .into(),
    );
    lines.join("\n")
}


/// The display value as a template literal writes it (`String(v)`; "undefined" when the file gives none).
fn display_text(d: &Option<OJson>) -> String {
    d.as_ref().map(|v| v.js_string()).unwrap_or_else(|| "undefined".into())
}

fn ascii_ci_starts_with(s: &[char], at: usize, word: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    at + w.len() <= s.len() && s[at..at + w.len()].iter().zip(&w).all(|(a, b)| a.to_ascii_lowercase() == *b)
}

/// `/(?:^|\.|:\/\/)(?:[a-z0-9-]+\.)*<domain>(?:\/|$)/i`: the domain, or a name under it, as a whole host.
fn names_domain(s: &[char], domain: &str) -> bool {
    let n = domain.chars().count();
    (0..s.len()).any(|i| {
        let anchored = i == 0 || s[i - 1] == '.' || (i >= 3 && s[i - 3..i] == [':', '/', '/']);
        anchored && ascii_ci_starts_with(s, i, domain) && (i + n == s.len() || s[i + n] == '/')
    })
}

/// `/^hivemind\s+ax\b/i`.
fn names_hivemind_ax(s: &[char]) -> bool {
    if !ascii_ci_starts_with(s, 0, "hivemind") {
        return false;
    }
    let mut i = 8;
    let start = i;
    while i < s.len() && is_js_space(s[i]) {
        i += 1;
    }
    if i == start || !ascii_ci_starts_with(s, i, "ax") {
        return false;
    }
    i += 2;
    i == s.len() || !(s[i].is_ascii_alphanumeric() || s[i] == '_')
}

fn hypereum_pattern(text: &str) -> bool {
    let s: Vec<char> = text.chars().collect();
    names_domain(&s, "hivemindax.com") || names_domain(&s, "hypereum.ai") || ascii_ci_starts_with(&s, 0, "urn:hivemind:ax:") || names_hivemind_ax(&s)
}

/// `isHypereumOperatedIssuer`: EdDSA only for keys Hypereum operates.
pub fn is_hypereum_operated_issuer(issuer: &IssuerTrust, cwt_iss: Option<&str>) -> bool {
    if let Some(by) = &issuer.operated_by {
        let norm = js_trim(by).to_lowercase();
        if norm == "hypereum" {
            return true;
        }
        if norm == "customer" {
            return false;
        }
    }
    if ["hm_prod_receipts_ed25519_", "hypereum-", "hivemind-ax"].iter().any(|p| issuer.kid.starts_with(p)) {
        return true;
    }
    let display = match &issuer.display {
        None | Some(OJson::Null) => String::new(),
        Some(v) => v.js_string(),
    };
    hypereum_pattern(&display) || hypereum_pattern(cwt_iss.unwrap_or(""))
}

fn shard_origin_of(origin: &str) -> Option<LogOrigin> {
    parse_log_origin(origin).ok().filter(|o| o.is_shard())
}

/// `logForOrigin`: the log itself, or for a shard the anchor log it sits under.
pub fn log_for_origin<'a>(trust: &'a TrustRoots, origin: &str) -> Option<&'a LogRecord> {
    let logs: &[LogRecord] = trust.logs.as_deref().unwrap_or(&[]);
    if let Some(exact) = logs.iter().find(|l| l.origin == origin) {
        return Some(exact);
    }
    let shard = shard_origin_of(origin)?;
    logs.iter().find(|l| l.origin == shard.anchor)
}

/// `logKeyForReceipt`: under a version 2 trust file, the key the file assigns to the checkpoint's log.
fn log_key_for_receipt<'a>(trust: &'a TrustRoots, receipt: &Receipt, origin: &str) -> Option<&'a (PubKey, f64)> {
    if trust.logs.is_some() {
        let log = log_for_origin(trust, origin)?;
        if log.kid != receipt.log_kid {
            return None;
        }
    }
    trust.log_keys.get(&receipt.log_kid)
}

fn ed25519_log_verifiers_named(trust: &TrustRoots, name: &str) -> Vec<NoteVerifier> {
    trust
        .note_verifiers
        .iter()
        .filter(|v| v.name == name && v.key_type == NOTE_KEY_ED25519 && v.public_key.len() == 32)
        .cloned()
        .collect()
}

/// `shardLogVerifiers`: the anchor log's key, renamed to the shard's origin.
fn shard_log_verifiers(trust: &TrustRoots, shard: &LogOrigin) -> Vec<NoteVerifier> {
    ed25519_log_verifiers_named(trust, &shard.anchor)
        .into_iter()
        .map(|v| NoteVerifier {
            name: shard.origin.clone(),
            key_id: note_key_id(&shard.origin, NOTE_KEY_ED25519, &v.public_key),
            key_type: NOTE_KEY_ED25519,
            public_key: v.public_key,
        })
        .collect()
}

/// `witnessVerifiers`: the timestamped cosignature keys (0x04) among the pinned verifiers.
fn witness_verifiers(trust: &TrustRoots) -> Vec<NoteVerifier> {
    trust.note_verifiers.iter().filter(|v| v.key_type == NOTE_KEY_COSIGNATURE).cloned().collect()
}

/// The names a version 1 policy lists: `policy.witnesses.map((w) => w.name)`, with the TypeError where that throws.
fn raw_policy_names(policy: &OJson) -> Result<Vec<String>, String> {
    let witnesses = match policy {
        OJson::Obj(_) => policy.get("witnesses"),
        _ => None,
    };
    let items = match witnesses {
        None => return Err("Cannot read properties of undefined (reading 'map')".into()),
        Some(OJson::Null) => return Err("Cannot read properties of null (reading 'map')".into()),
        Some(OJson::Arr(items)) => items,
        Some(_) => return Err("policy.witnesses.map is not a function".into()),
    };
    let mut names = Vec::new();
    for w in items {
        match w {
            OJson::Null => return Err("Cannot read properties of null (reading 'name')".into()),
            OJson::Obj(_) => {
                if let Some(OJson::Str(name)) = w.get("name") {
                    names.push(name.clone());
                }
            }
            _ => {}
        }
    }
    Ok(names)
}

/// `witnessQuorumCheck`: the quorum is the trust file's value. Fewer cosignatures than the quorum are not
/// evidence against anything: the check is unavailable (not yet witnessed).
fn witness_quorum_check(trust: &TrustRoots, valid: &[String]) -> Result<Check, String> {
    let none = || unavailable("witness_quorum", "trust_root_missing", "no witness policy pinned by this relying party", None);
    let (named, quorum_text, quorum) = match &trust.witness_policy {
        WitnessPolicy::None => return Ok(none()),
        WitnessPolicy::Raw(v) if !v.truthy() => return Ok(none()),
        WitnessPolicy::Raw(policy) => {
            let named = raw_policy_names(policy)?;
            let q = policy.get("quorum");
            (named, q.map(|q| q.js_string()).unwrap_or_else(|| "undefined".into()), q.map(|q| q.js_number()).unwrap_or(f64::NAN))
        }
        WitnessPolicy::Checked { quorum, names } => (names.clone(), number_to_string(*quorum), *quorum),
    };
    let mut counted: Vec<&String> = Vec::new();
    for name in valid {
        if named.contains(name) && !counted.contains(&name) {
            counted.push(name);
        }
    }
    let detail = format!("{} cosignatures, {} required", counted.len(), quorum_text);
    Ok(if counted.len() as f64 >= quorum {
        passed("witness_quorum", detail)
    } else {
        unavailable("witness_quorum", "not_yet_witnessed", format!("{}: the quorum has not cosigned this checkpoint yet", detail), None)
    })
}

/// `witnessIndependenceCheck`: whether a witness outside the log's operator cosigned the checkpoint.
fn witness_independence_check(trust: &TrustRoots, log_origin: &str, valid: &[String]) -> Check {
    let Some(log) = log_for_origin(trust, log_origin) else {
        return unavailable(
            "witness_independence",
            "trust_root_missing",
            format!("the trust file names no operator for the log {}", log_origin),
            None,
        );
    };
    let outside: Vec<_> = trust.witnesses.iter().filter(|w| w.independent && w.operator != log.operator).collect();
    if outside.is_empty() {
        return unavailable("witness_independence", "not_yet_witnessed", "no outside witness yet", None);
    }
    let cosigned: Vec<_> = outside.iter().filter(|w| valid.contains(&w.name)).collect();
    if cosigned.is_empty() {
        return unavailable(
            "witness_independence",
            "not_yet_witnessed",
            format!("none of the {} outside witnesses has cosigned this checkpoint yet", outside.len()),
            None,
        );
    }
    passed(
        "witness_independence",
        format!(
            "cosigned by {}, outside {}, which runs the log",
            cosigned.iter().map(|w| format!("{} ({})", w.name, w.operator)).collect::<Vec<_>>().join(", "),
            log.operator
        ),
    )
}

/// `unknownIssuerKey`: evidence against the statement only when the trust file lists every key of the issuer the
/// statement names; otherwise the key may be newer than the file the caller pinned.
fn unknown_issuer_key(trust: &TrustRoots, kid: &str, claimed: Option<&str>, name: &str) -> Check {
    let record = if trust.format == 2 { claimed.and_then(|c| trust.issuer_records.get(c)) } else { None };
    match record {
        Some(r) if r.complete => failed(name, format!("issuer {} has no key {}: the trust file lists every key that issuer has used", r.id, kid)),
        Some(r) => unavailable(
            name,
            "trust_root_missing",
            format!("key {} is not in this trust file, which does not list every key of issuer {}", kid, r.id),
            None,
        ),
        None => unavailable(
            name,
            "trust_root_missing",
            format!("unknown issuer key {}: this trust file does not hold it, nor list every key of the issuer the statement names", kid),
            None,
        ),
    }
}

/// `issuerIdentityCheck`: the signer's identity, for a key the trust file holds. It fails when the key is revoked (a
/// version 1 file), and when the trust file binds the key to one issuer id while the statement's CWT iss names another:
/// a statement never verifies under an issuer other than the one it names. Only a version 2 file binds a key to an
/// issuer id, and only a CWT iss in the issuer-id form names one; no CWT iss, or one in another form (the ingest route
/// also accepts the shard origin there), leaves the identity to the key alone. The CWT iss is read as `parse_sign1`
/// reads it, the same reading that decides which issuer an unknown key is held against.
fn issuer_identity_check(issuer: Option<&IssuerTrust>, kid: &str, claimed: Option<&str>, pass_detail: String, revoked_detail: String) -> Check {
    if issuer.is_some_and(|i| i.revoked) {
        return failed("issuer_identity", revoked_detail);
    }
    if let (Some(bound), Some(named)) = (issuer.and_then(|i| i.issuer_id.as_deref()), claimed) {
        if is_issuer_id(named) && named != bound {
            return failed("issuer_identity", format!("signer key {} belongs to issuer {}; the statement names issuer {}", kid, bound, named));
        }
    }
    passed("issuer_identity", pass_detail)
}

fn signature_without_key(kid: &str) -> Check {
    unavailable("signature", "trust_root_missing", format!("no key {} in the trust file to check the signature with", kid), None)
}

/// Report a verified or invalid signature as pass or fail. An unsupported check is unavailable
/// (unsupported). ES384 is implemented for P-384 in `verify_with_alg`.
fn signature_result(sig: SigCheck, alg: f64, fail_detail: String) -> Check {
    match sig {
        SigCheck::Valid => passed("signature", format!("COSE signature verifies (alg {})", number_to_string(alg))),
        SigCheck::Invalid => failed("signature", fail_detail),
        SigCheck::Unsupported => unavailable(
            "signature",
            "unsupported",
            format!("this build cannot check a signature under alg {} (ES384)", number_to_string(alg)),
            None,
        ),
    }
}

fn trust_file_check(status: Option<SignatureStatus>) -> Check {
    match status {
        Some(SignatureStatus::Pass) => passed("trust_file", "the trust file is signed by a pinned trust root"),
        Some(SignatureStatus::Fail) => failed("trust_file", "the trust file signature does not verify"),
        Some(SignatureStatus::Unsigned) => unavailable(
            "trust_file",
            "input_missing",
            "the trust file is not signed: its keys are trusted only because the caller supplied it",
            None,
        ),
        Some(SignatureStatus::RootMissing) => unavailable(
            "trust_file",
            "trust_root_missing",
            "the trust root that signed this trust file is not pinned here: its keys are trusted only because the caller supplied it",
            None,
        ),
        None => unavailable("trust_file", "trust_root_missing", "the trust file signature was not checked against a trust root", None),
    }
}

/// As in `computeWitnessQuorumTime` in `verify.ts`, take the latest valid time for each distinct named
/// witness. Return the earliest time covered by a full quorum of those times, or none without a quorum.
/// When independence is required, raise that time to the earliest available outside attestation if later.
/// The separate independence check handles a missing outside witness.
fn compute_witness_quorum_time(trust: &TrustRoots, log_origin: &str, valid_cosigs: &[Cosignature]) -> Option<f64> {
    let (quorum, named) = match &trust.witness_policy {
        WitnessPolicy::None => return None,
        WitnessPolicy::Raw(v) if !v.truthy() => return None,
        WitnessPolicy::Raw(policy) => {
            let names = raw_policy_names(policy).ok()?;
            let q = policy.get("quorum").map(|x| x.js_number()).unwrap_or(f64::NAN);
            if !is_safe_integer(q) || q <= 0.0 {
                return None;
            }
            (q as usize, names)
        }
        WitnessPolicy::Checked { quorum, names } => {
            if !is_safe_integer(*quorum) || *quorum <= 0.0 {
                return None;
            }
            (*quorum as usize, names.clone())
        }
    };
    let mut per_witness: HashMap<&str, f64> = HashMap::new();
    for c in valid_cosigs {
        if !c.valid || !named.iter().any(|n| n == &c.name) {
            continue;
        }
        let ts = c.timestamp as f64;
        per_witness
            .entry(c.name.as_str())
            .and_modify(|prev| {
                if ts > *prev {
                    *prev = ts;
                }
            })
            .or_insert(ts);
    }
    if per_witness.len() < quorum {
        return None;
    }
    let mut sorted: Vec<f64> = per_witness.values().copied().collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mut quorum_time = sorted[quorum - 1];
    if trust.format == 2
        && required_checks_of(trust).iter().any(|r| r == "witness_independence")
    {
        if let Some(log) = log_for_origin(trust, log_origin) {
            let outside_times: Vec<f64> = trust
                .witnesses
                .iter()
                .filter(|w| w.independent && w.operator != log.operator)
                .filter_map(|w| per_witness.get(w.name.as_str()).copied())
                .collect();
            if let Some(earliest_outside) = outside_times.into_iter().reduce(f64::min) {
                quorum_time = quorum_time.max(earliest_outside);
            }
        }
    }
    Some(quorum_time)
}

fn check_key_window(role_prefix: &str, kid: &str, key: &KeyRecord, upper_bound: f64, lower_bound: f64) -> Check {
    if let Some(revoked_at) = key.revoked_at {
        if upper_bound >= revoked_at {
            let why = key.reason.as_ref().map(|r| format!(" ({})", r)).unwrap_or_default();
            return failed(
                "key_validity",
                format!(
                    "{}key {} was revoked on {}{}, and the statement reached the log on {}",
                    role_prefix,
                    kid,
                    utc_text(revoked_at),
                    why,
                    utc_text(upper_bound)
                ),
            );
        }
    }
    if let Some(until) = key.valid_until {
        if upper_bound >= until {
            return failed(
                "key_validity",
                format!(
                    "{}key {} was valid until {}, and the statement reached the log on {}",
                    role_prefix,
                    kid,
                    utc_text(until),
                    utc_text(upper_bound)
                ),
            );
        }
    }
    if lower_bound < key.valid_from {
        return failed(
            "key_validity",
            format!(
                "{}key {} became valid on {}, and the statement reached the log on {}",
                role_prefix,
                kid,
                utc_text(key.valid_from),
                utc_text(lower_bound)
            ),
        );
    }
    passed(
        "key_validity",
        format!("{}key {} was valid when the statement reached the log on {}", role_prefix, kid, utc_text(upper_bound)),
    )
}

/// `keyValidityCheck` compares the issuer and verified log signing key windows once a receipt supplies
/// `receipt.iat`. With a quorum, compare valid_from against the earlier time and revocation/expiry
/// against `witness_quorum_time` (never `min(iat, witness)`) so a compromised log cannot backdate
/// `receipt.iat` past a revocation boundary. Without a quorum, use receipt time for both comparisons.
#[allow(clippy::too_many_arguments)]
fn key_validity_check(
    trust: &TrustRoots,
    kid: &str,
    claimed: Option<&str>,
    signer_known: bool,
    registered_iat: Option<f64>,
    witness_quorum_time: Option<f64>,
    verified_log_kid: Option<&str>,
    absent: Check,
) -> Check {
    let upper_bound = witness_quorum_time.or(registered_iat);
    let lower_bound = match (registered_iat, witness_quorum_time) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    let mut log_key_fail: Option<Check> = None;
    let mut log_key_unavail: Option<Check> = None;
    if let (Some(log_kid), Some(_), Some(ub), Some(lb)) = (verified_log_kid, registered_iat, upper_bound, lower_bound) {
        match trust.keys.get(log_kid) {
            None => {
                log_key_unavail = Some(unavailable(
                    "key_validity",
                    "trust_root_missing",
                    format!("the trust file gives log key {} no validity window", log_kid),
                    None,
                ));
            }
            Some(log_rec) => {
                let lc = check_key_window("log ", log_kid, log_rec, ub, lb);
                if lc.status == "fail" {
                    log_key_fail = Some(lc);
                }
            }
        }
    }

    if !signer_known {
        let unknown = unknown_issuer_key(trust, kid, claimed, "key_validity");
        if unknown.status == "fail" {
            return unknown;
        }
        if let Some(lf) = log_key_fail {
            return lf;
        }
        return unknown;
    }
    let Some(key) = trust.keys.get(kid) else {
        if let Some(lf) = log_key_fail {
            return lf;
        }
        return unavailable("key_validity", "trust_root_missing", format!("the trust file gives key {} no validity window", kid), None);
    };
    let (Some(_), Some(ub), Some(lb)) = (registered_iat, upper_bound, lower_bound) else {
        return absent;
    };
    let issuer_check = check_key_window("", kid, key, ub, lb);
    if issuer_check.status == "fail" {
        return issuer_check;
    }
    if let Some(lf) = log_key_fail {
        return lf;
    }
    if let Some(lu) = log_key_unavail {
        return lu;
    }
    issuer_check
}

/// `insertAfter`: right after the last check named `after`, or at the end.
fn insert_after(checks: &mut Vec<Check>, after: &str, result: Check) {
    let at = checks.iter().rposition(|c| c.check == after).map(|i| i + 1).unwrap_or(checks.len());
    checks.insert(at, result);
}


/// A shard checkpoint's place in the public anchor log.
#[derive(Clone, Debug)]
pub struct AnchorInput {
    pub inclusion: InclusionProof,
    pub checkpoint: String,
    pub consistency: Vec<AnchorStep>,
}

struct AnchorResult {
    ok: bool,
    detail: String,
    witnessed: Option<String>,
}

/// `verifyAnchor` checks inclusion and each consistency step, returning the newest verified checkpoint for witnesses.
fn verify_anchor(trust: &TrustRoots, shard: &LogOrigin, shard_text: &str, anchor: &AnchorInput) -> AnchorResult {
    verify_anchor_steps(trust, shard, shard_text, anchor)
        .unwrap_or_else(|e| AnchorResult { ok: false, detail: e, witnessed: None })
}

fn verify_anchor_steps(trust: &TrustRoots, shard: &LogOrigin, shard_text: &str, anchor: &AnchorInput) -> Result<AnchorResult, String> {
    let bad = |detail: String| Ok(AnchorResult { ok: false, detail, witnessed: None });
    let entry = anchor_entry_from_shard_checkpoint(shard_text)?;
    let first = parse_checkpoint(&anchor.checkpoint)?;
    if first.origin != shard.anchor {
        return bad(format!("the anchor checkpoint is from {}, not from {}", first.origin, shard.anchor));
    }
    let anchor_log = ed25519_log_verifiers_named(trust, &shard.anchor);
    if !verify_checkpoint_signatures(&anchor.checkpoint, &anchor_log)?.1 {
        return bad("the anchor checkpoint signature does not verify".into());
    }
    if anchor.inclusion.tree_size != first.tree_size as f64 {
        return bad(format!(
            "the anchor inclusion proof is for tree size {}, the anchor checkpoint has {}",
            number_to_string(anchor.inclusion.tree_size),
            first.tree_size
        ));
    }
    if !verify_inclusion(&anchor_entry_leaf_hash(&entry), &anchor.inclusion, &first.root) {
        return bad("the shard checkpoint is not an entry under the anchor checkpoint root".into());
    }
    let mut newest_text = anchor.checkpoint.clone();
    let (mut newest_size, mut newest_root) = (first.tree_size, first.root);
    for (n, step) in anchor.consistency.iter().enumerate() {
        let next = parse_checkpoint(&step.checkpoint)?;
        let label = format!("newer anchor checkpoint {}", n + 1);
        if next.origin != first.origin {
            return bad(format!("{} is from {}, not from {}", label, next.origin, first.origin));
        }
        if !verify_checkpoint_signatures(&step.checkpoint, &anchor_log)?.1 {
            return bad(format!("{}: signature does not verify", label));
        }
        if step.proof.first_size != newest_size as f64
            || step.proof.second_size != next.tree_size as f64
            || !verify_consistency(&step.proof, &newest_root, &next.root)
        {
            return bad(format!("{}: consistency proof does not verify", label));
        }
        newest_text = step.checkpoint.clone();
        newest_size = next.tree_size;
        newest_root = next.root;
    }
    let k = anchor.consistency.len();
    let newer = if k == 0 { String::new() } else { format!(", consistent with {} newer anchor checkpoint{}", k, if k == 1 { "" } else { "s" }) };
    Ok(AnchorResult {
        ok: true,
        detail: format!(
            "the shard checkpoint is entry {} of {} in {}{}",
            number_to_string(anchor.inclusion.leaf_index),
            first.tree_size,
            first.origin,
            newer
        ),
        witnessed: Some(newest_text),
    })
}


/// What `verifyReceiptBundle` takes (`VerifyInput`).
#[derive(Clone, Debug, Default)]
pub struct VerifyInput {
    /// The transparent statement (it may carry receipts).
    pub statement: Vec<u8>,
    pub detached_payload: Option<Vec<u8>>,
    /// The checkpoint text the receipt proves against; empty reads as none.
    pub checkpoint: Option<String>,
    /// The root at receipt time and a consistency proof from it to the supplied checkpoint's root.
    pub consistency_chain: Option<(Vec<u8>, ConsistencyProof)>,
    pub disclosure: Option<OJson>,
    /// A capsule of a batch: its inclusion proof under the batch root, and its bytes.
    pub batch: Option<(InclusionProof, Vec<u8>)>,
    pub anchor: Option<AnchorInput>,
    /// Bytes the run ID binds in the statement's place, with an empty checkpoint argument.
    /// For format 2 this binds every part of the bundle.
    pub run_id_material: Option<Vec<u8>>,
    pub unreachable_checkpoint: Option<Fetch>,
    pub unreachable_anchor: Option<Fetch>,
    /// Optional RFC 3161 TimeStampToken DER attached to the bundle/receipt.
    pub timestamp_token: Option<Vec<u8>>,
    /// Optional trusted TSA certificate DERs (merged with trust.trusted_tsa_certs).
    pub trusted_tsa_certs: Vec<Vec<u8>>,
    /// Optional bilateral counterparty confirmation (W2).
    pub counterparty_confirmation: Option<CounterpartyConfirmation>,
    /// Optional trusted counterparty public keys (by kid).
    pub counterparty_keys: HashMap<String, (PubKey, f64)>,
}

/// What the TS `Set` of asserted-only facts does: insertion order, no repeats.
#[derive(Default)]
struct Asserted(Vec<String>);

impl Asserted {
    fn add(&mut self, s: &str) {
        if !self.0.iter().any(|x| x == s) {
            self.0.push(s.into());
        }
    }
    fn delete(&mut self, s: &str) {
        self.0.retain(|x| x != s);
    }
}

/// `verifyReceiptBundle` checks a statement and its evidence against the trust policy and returns the report.
pub fn verify_receipt_bundle(input: &VerifyInput, trust: &TrustRoots) -> Result<Report, String> {
    let mut checks: Vec<Check> = Vec::new();
    let mut asserted = Asserted::default();
    let mut capsule: Option<Value> = None;
    let mut batch: Option<BatchPayload> = None;
    let mut issuer_tier: Option<String> = None;
    let mut issuer_tier_text: Option<String> = None;
    let mut log_info: Option<LogInfo> = None;
    let mut witness_times: Vec<f64> = Vec::new();
    let run_id = match &input.run_id_material {
        Some(material) => compute_deterministic_run_id(material, "", &trust.canonical_json),
        None => compute_deterministic_run_id(&input.statement, input.checkpoint.as_deref().unwrap_or(""), &trust.canonical_json),
    };

    let parsed: Sign1 = match parse_sign1(&input.statement) {
        Ok(p) => p,
        Err(e) => return Ok(envelope_failure(&run_id, &e, required_checks_of(trust))),
    };
    checks.push(passed("envelope", "COSE_Sign1 parses in strict deterministic CBOR"));
    if trust.format == 2 {
        checks.push(trust_file_check(trust.trust_file_signature));
    }

    let cwt_iss = parsed.cwt_iss.as_deref();
    let issuer = trust.issuers.get(&parsed.kid);
    // A detached payload the caller did not supply: nothing can be checked against it, and nothing contradicts it.
    let payload_missing = parsed.payload.is_none() && input.detached_payload.is_none();
    match issuer {
        None => {
            checks.push(unknown_issuer_key(trust, &parsed.kid, cwt_iss, "issuer_identity"));
            checks.push(signature_without_key(&parsed.kid));
        }
        Some(issuer) => {
            issuer_tier = issuer.tier.clone();
            let tier_text = match &issuer.issuer_id {
                Some(id) => match &issuer.verified_domain {
                    Some(domain) => format!("{} (verified domain, issuer {})", domain, id),
                    None => format!("issuer {} (no verified domain)", id),
                },
                None => format!("{} · {}", issuer.tier.as_deref().unwrap_or("Tier unknown"), display_text(&issuer.display)),
            };
            issuer_tier_text = Some(tier_text.clone());
            checks.push(issuer_identity_check(
                Some(issuer),
                &parsed.kid,
                cwt_iss,
                tier_text,
                format!("issuer key {} is revoked in key transparency", parsed.kid),
            ));
            let hypereum = is_hypereum_operated_issuer(issuer, cwt_iss);
            let allowed: &[f64] = if hypereum { &HYPEREUM_OPERATED_ALLOWED_ALGS } else { &CUSTOMER_ISSUER_ALLOWED_ALGS };
            let alg_allowed = allowed.contains(&parsed.alg) && allowed.contains(&issuer.alg);
            let same_alg = issuer.alg == parsed.alg;
            let fail_detail = if !alg_allowed {
                if hypereum {
                    format!("Hypereum-operated issuer key requires EdDSA (-8); got alg {}", number_to_string(parsed.alg))
                } else {
                    format!("customer issuer algorithm {} is not in registered algorithm list [-8, -7, -35, -48, -49, -50]", number_to_string(parsed.alg))
                }
            } else {
                "COSE signature does not verify".to_string()
            };
            if payload_missing && alg_allowed && same_alg {
                checks.push(unavailable("signature", "input_missing", "the payload is detached and was not supplied: the signature covers it", None));
            } else {
                let sig = if !payload_missing && alg_allowed && same_alg {
                    verify_sign1(&parsed, &issuer.key, input.detached_payload.as_deref())
                } else {
                    SigCheck::Invalid
                };
                checks.push(signature_result(sig, parsed.alg, fail_detail));
            }
        }
    }

    // The countersignature, when the relying party pins a countersigner (ML-DSA AKP or classical).
    if !trust.counter_signers.is_empty() {
        let has_mldsa = trust.counter_signers.iter().any(|(_, k, _)| k.is_ml_dsa());
        let mut used: Option<(String, bool)> = None;
        let mut unsupported = false;
        for (kid, key, alg) in &trust.counter_signers {
            // A kid that is not text never equals the text kid of a countersignature header.
            let OJson::Str(kid) = kid else { continue };
            match verify_countersignature(&parsed, kid, key, *alg) {
                SigCheck::Valid => {
                    used = Some((kid.clone(), key.is_ml_dsa()));
                    break;
                }
                SigCheck::Unsupported => unsupported = true,
                SigCheck::Invalid => {}
            }
        }
        checks.push(match used {
            Some((kid, true)) => passed("pq_countersignature", format!("ML-DSA countersignature by {} verifies (RFC 9964)", kid)),
            Some((kid, false)) => passed("pq_countersignature", format!("countersignature by {} verifies (hybrid PQ)", kid)),
            None if unsupported => unavailable(
                "pq_countersignature",
                "unsupported",
                "this build cannot check the pinned countersignature algorithm",
                None,
            ),
            None if has_mldsa => failed("pq_countersignature", "no valid ML-DSA countersignature for a pinned key"),
            None => failed("pq_countersignature", "no valid post-quantum countersignature for a pinned key"),
        });
    } else {
        checks.push(unavailable("pq_countersignature", "trust_root_missing", "no PQ countersigner pinned by this relying party", None));
    }

    // The payload: a capsule or a batch.
    match parsed.payload.as_deref().or(input.detached_payload.as_deref()) {
        None => checks.push(unavailable("capsule", "input_missing", "detached payload was not supplied", None)),
        Some(payload) => match parse_capsule(payload) {
            Ok(c) => {
                checks.push(passed("capsule", format!("capsule {} is canonical and valid", cbor_string(prop(Some(&c), "capsule_id"), true))));
                capsule = Some(c);
            }
            Err(_) => {
                if let Some(newer) = capsule_of_unknown_profile(payload) {
                    checks.push(unavailable(
                        "capsule",
                        "unsupported",
                        format!("capsule profile {} is not one this verifier knows: its rules cannot be checked here", newer),
                        None,
                    ));
                } else {
                    match parse_batch_payload(payload) {
                        Ok(b) => {
                            checks.push(passed("capsule", format!("batch of {} capsules, root {}", number_to_string(b.count), b.batch_root)));
                            batch = Some(b);
                        }
                        Err(e) => checks.push(failed("capsule", format!("payload is neither a valid capsule nor a batch: {}", e))),
                    }
                }
            }
        },
    }

    if let (Some(b), Some((proof, capsule_bytes))) = (&batch, &input.batch) {
        match parse_capsule(capsule_bytes) {
            Ok(inner) => {
                let ok = verify_batch_inclusion(capsule_bytes, proof, &b.batch_root, Some(b.count));
                checks.push(check(
                    "batch_inclusion",
                    ok,
                    format!("capsule {} is in the batch", cbor_string(prop(Some(&inner), "capsule_id"), true)),
                    "capsule is not committed to by the batch root",
                ));
                capsule = Some(inner);
            }
            Err(e) => checks.push(failed("batch_inclusion", e)),
        }
    }

    if let Some(c) = &capsule {
        let effect = prop(Some(c), "effect");
        let confirmed = matches!(prop(effect, "status"), Some(Value::Text(t)) if t == "confirmed");
        checks.push(check(
            "effect_binding",
            !confirmed || cbor_truthy(prop(effect, "response_digest")),
            if confirmed {
                "confirmed effect carries the observed response digest".to_string()
            } else {
                format!("verdict {} claims no confirmed effect", cbor_string(prop(Some(c), "verdict_class"), true))
            },
            "invariant 2 violated: confirmed effect without response_digest",
        ));
        if !confirmed {
            asserted.add("effect");
        }
        asserted.add("model");
        asserted.add("issued_at");
        if !cbor_truthy(prop(prop(Some(c), "runtime"), "attestation_ref")) {
            asserted.add("runtime integrity");
        }
    }

    let disclosure = input.disclosure.as_ref().filter(|d| d.truthy());
    match (&capsule, disclosure) {
        (Some(c), Some(d)) => {
            let r = verify_disclosure(c, d)?;
            let opened = r.checked.join(", ");
            checks.push(check(
                "disclosure",
                r.ok,
                format!("disclosed fields match salted commitments: {}", if opened.is_empty() { "none" } else { &opened }),
                format!("disclosure does not open commitments: {}", r.failed.join(", ")),
            ));
            for f in &r.checked {
                if !r.failed.contains(f) {
                    asserted.delete(if f == "response" { "effect" } else { f });
                }
            }
        }
        (Some(_), None) => {
            checks.push(unavailable(
                "disclosure",
                "input_missing",
                "no disclosure supplied; commitments stay closed (private by construction)",
                None,
            ));
            asserted.add("request content");
        }
        _ => {}
    }

    // Inclusion in the log, the log's checkpoint signature and the witnesses. A format 2 shard checkpoint is
    // witnessed through the public anchor log. The receipt that verifies gives the registration time.
    let receipts = extract_receipts(&parsed);
    let leaf_bytes = statement_leaf_bytes(&parsed);
    let mut registered_iat: Option<f64> = None;
    let mut verified_log_kid: Option<String> = None;
    let mut registration_absent = unavailable(
        "key_validity",
        "input_missing",
        "no receipt verifies against the checkpoint: nothing gives the time the statement reached the log",
        None,
    );
    let mut witness_quorum_time: Option<f64> = None;
    let checkpoint_text = input.checkpoint.as_deref().filter(|t| !t.is_empty());
    if receipts.is_empty() {
        checks.push(unavailable("inclusion", "input_missing", "no COSE receipt attached: nothing shows the statement was registered", None));
        registration_absent = unavailable(
            "key_validity",
            "input_missing",
            "no COSE receipt attached: nothing gives the time the statement reached the log",
            None,
        );
    } else if let Some(text) = checkpoint_text {
        let mut proof_block = || -> Result<(), String> {
            let cp = parse_checkpoint(text)?;
            let shard = shard_origin_of(&cp.origin);
            let mut verified = false;
            let mut leaf_index = -1.0;
            let mut via_consistency = false;
            let mut rejected_alg: Option<f64> = None;
            let mut rejected_origin: Option<String> = None;
            let mut refused: Option<String> = None;
            let mut unknown_kid: Option<String> = None;
            for rb in &receipts {
                let receipt = match parse_receipt(rb) {
                    Ok(r) => r,
                    Err(e) => {
                        refused = Some(e);
                        continue;
                    }
                };
                let Some((log_key, log_alg)) = log_key_for_receipt(trust, &receipt, &cp.origin) else {
                    unknown_kid = Some(receipt.log_kid.clone());
                    continue;
                };
                if !HYPEREUM_OPERATED_ALLOWED_ALGS.contains(&receipt.alg) || !HYPEREUM_OPERATED_ALLOWED_ALGS.contains(log_alg) {
                    rejected_alg = Some(receipt.alg);
                    continue;
                }
                // A format 2 receipt names the log it was integrated into: it proves nothing against another log.
                if receipt.format == 2 && receipt.iss.as_deref() != Some(cp.origin.as_str()) {
                    rejected_origin = Some(receipt.iss.clone().unwrap_or_default());
                    continue;
                }
                if receipt.inclusion.tree_size == cp.tree_size as f64 && verify_receipt(rb, &leaf_bytes, &cp.root, log_key) {
                    verified = true;
                    leaf_index = receipt.inclusion.leaf_index;
                    registered_iat = receipt.iat;
                    verified_log_kid = Some(receipt.log_kid.clone());
                    break;
                }
                // An older receipt and a consistency chain to the supplied checkpoint.
                if let Some((root_at_receipt, proof)) = &input.consistency_chain {
                    if receipt.inclusion.tree_size == proof.first_size
                        && proof.second_size == cp.tree_size as f64
                        && verify_receipt(rb, &leaf_bytes, root_at_receipt, log_key)
                        && verify_consistency(proof, root_at_receipt, &cp.root)
                    {
                        verified = true;
                        via_consistency = true;
                        leaf_index = receipt.inclusion.leaf_index;
                        registered_iat = receipt.iat;
                        verified_log_kid = Some(receipt.log_kid.clone());
                        break;
                    }
                }
            }
            if verified && registered_iat.is_none() {
                registration_absent = unavailable(
                    "key_validity",
                    "input_missing",
                    "the receipt that verifies carries no iat in its log-signed header: nothing gives the time the statement reached the log",
                    None,
                );
            }
            log_info = Some(LogInfo { origin: cp.origin.clone(), tree_size: cp.tree_size as f64, leaf_index });
            let fail_detail = if let Some(alg) = rejected_alg {
                format!("log receipt requires EdDSA (-8); got alg {}", number_to_string(alg))
            } else if let Some(iss) = &rejected_origin {
                format!("the receipt names the log {}, but the checkpoint is from {}", iss, cp.origin)
            } else if let Some(why) = &refused {
                format!("the attached receipt is refused: {}", why)
            } else if let Some(kid) = &unknown_kid {
                format!("the receipt is signed by log key {}, which the trust file does not name for {}", kid, cp.origin)
            } else {
                "no attached receipt verifies against the checkpoint root".to_string()
            };
            checks.push(check(
                "inclusion",
                verified,
                format!(
                    "inclusion proof verifies at leaf {} of {} ({}){}",
                    number_to_string(leaf_index),
                    cp.tree_size,
                    cp.origin,
                    if via_consistency { " via consistency proof from the receipt-time root" } else { "" }
                ),
                fail_detail,
            ));
            if let Some(shard) = &shard {
                let (_, log_valid, _) = verify_checkpoint_signatures(text, &shard_log_verifiers(trust, shard))?;
                checks.push(check("checkpoint_signature", log_valid, "log signed the shard checkpoint", "shard checkpoint signature does not verify"));
                match input.anchor.as_ref().map(|a| verify_anchor(trust, shard, text, a)) {
                    None => {
                        let fetch = input.unreachable_anchor.as_ref();
                        let why = if fetch.is_some() { "unreachable" } else { "input_missing" };
                        checks.push(unavailable(
                            "anchor_inclusion",
                            why,
                            match fetch {
                                Some(f) => format!("the anchor proof could not be fetched from {}", f.host),
                                None => "no anchor proof supplied: the shard checkpoint is not shown under the public anchor log".into(),
                            },
                            fetch,
                        ));
                        checks.push(unavailable(
                            "witness_quorum",
                            why,
                            "no checkpoint from the anchor log of this shard to count witness cosignatures on",
                            fetch,
                        ));
                        if trust.format == 2 {
                            checks.push(unavailable(
                                "witness_independence",
                                why,
                                "no checkpoint from the anchor log of this shard to look for an outside witness on",
                                fetch,
                            ));
                        }
                    }
                    Some(AnchorResult { ok: true, detail, witnessed: Some(witnessed) }) => {
                        checks.push(passed("anchor_inclusion", detail));
                        let (_, _, cosignatures) = verify_checkpoint_signatures(&witnessed, &witness_verifiers(trust))?;
                        let cosigned: Vec<_> = cosignatures.into_iter().filter(|c| c.valid).collect();
                        witness_times = cosigned.iter().map(|c| c.timestamp as f64).collect();
                        if verified {
                            witness_quorum_time = compute_witness_quorum_time(trust, &shard.anchor, &cosigned);
                        }
                        let names: Vec<String> = cosigned.into_iter().map(|c| c.name).collect();
                        checks.push(witness_quorum_check(trust, &names)?);
                        if trust.format == 2 {
                            checks.push(witness_independence_check(trust, &shard.anchor, &names));
                        }
                    }
                    Some(a) => {
                        checks.push(failed("anchor_inclusion", a.detail));
                        let none = "no anchor checkpoint shown to hold this shard checkpoint to count witness cosignatures on";
                        checks.push(unavailable("witness_quorum", "input_missing", none, None));
                        if trust.format == 2 {
                            checks.push(unavailable("witness_independence", "input_missing", none, None));
                        }
                    }
                }
            } else {
                let (_, log_valid, cosignatures) = verify_checkpoint_signatures(text, &trust.note_verifiers)?;
                checks.push(check("checkpoint_signature", log_valid, "log signed the checkpoint", "log checkpoint signature does not verify"));
                let cosigned: Vec<_> = cosignatures.into_iter().filter(|c| c.valid).collect();
                witness_times = cosigned.iter().map(|c| c.timestamp as f64).collect();
                if verified {
                    witness_quorum_time = compute_witness_quorum_time(trust, &cp.origin, &cosigned);
                }
                let names: Vec<String> = cosigned.into_iter().map(|c| c.name).collect();
                checks.push(witness_quorum_check(trust, &names)?);
                if trust.format == 2 {
                    checks.push(witness_independence_check(trust, &cp.origin, &names));
                }
            }
            Ok(())
        };
        if let Err(e) = proof_block() {
            checks.push(failed("inclusion", e));
        }
    } else {
        let fetch = input.unreachable_checkpoint.as_ref();
        checks.push(match fetch {
            Some(f) => unavailable("inclusion", "unreachable", format!("the checkpoint could not be fetched from {}", f.host), Some(f)),
            None => unavailable("inclusion", "input_missing", "receipt present but no checkpoint supplied to prove against", None),
        });
        registration_absent = match fetch {
            Some(f) => unavailable(
                "key_validity",
                "unreachable",
                format!(
                    "the checkpoint could not be fetched from {}: no receipt verified to give the time the statement reached the log",
                    f.host
                ),
                Some(f),
            ),
            None => unavailable(
                "key_validity",
                "input_missing",
                "no checkpoint supplied: no receipt verified to give the time the statement reached the log",
                None,
            ),
        };
    }

    // Reported registration time: receipt iat bounded above by witness quorum attestation time when available.
    // Revocation and expiry use witness_quorum_time (never min(iat, witness)) when available, else receipt iat.
    let registered_at = registered_iat.map(|iat| witness_quorum_time.map_or(iat, |q| iat.min(q)));
    if trust.format == 2 {
        let kv = key_validity_check(
            trust,
            &parsed.kid,
            cwt_iss,
            issuer.is_some(),
            registered_iat,
            witness_quorum_time,
            verified_log_kid.as_deref(),
            registration_absent,
        );
        insert_after(&mut checks, "signature", kv);
    }

    let required = required_checks_of(trust);

    // RFC 3161 timestamp verification (as in verify.ts). The imprint covers the anchor checkpoint body,
    // the supplied checkpoint body or the statement leaf, in that order of preference.
    let mut trusted_tsa_certs: Vec<Vec<u8>> = trust.trusted_tsa_certs.clone();
    trusted_tsa_certs.extend(input.trusted_tsa_certs.iter().cloned());
    if let Some(ts_token) = &input.timestamp_token {
        if trusted_tsa_certs.is_empty() {
            checks.push(unavailable(
                "timestamp",
                "trust_root_missing",
                "RFC 3161 timestamp token present, but no trusted TSA certificates configured",
                None,
            ));
            asserted.add("anchor time (RFC 3161 token not checked)");
        } else {
            let target_result: Result<Vec<u8>, String> = if let Some(anchor) = &input.anchor {
                parse_checkpoint(&anchor.checkpoint).map(|cp| cp.body.into_bytes())
            } else if let Some(cp_txt) = checkpoint_text {
                parse_checkpoint(cp_txt).map(|cp| cp.body.into_bytes())
            } else {
                Ok(leaf_bytes.clone())
            };
            match target_result {
                Ok(target_bytes) => {
                    let imprint = sha256(&target_bytes);
                    let ts_res = verify_timestamp_token(ts_token, &imprint, &trusted_tsa_certs);
                    checks.push(check("timestamp", ts_res.valid, ts_res.detail.clone(), ts_res.detail));
                }
                Err(e) => checks.push(failed("timestamp", e)),
            }
        }
    } else if required.iter().any(|r| r == "timestamp") && !trusted_tsa_certs.is_empty() {
        checks.push(unavailable("timestamp", "input_missing", "no RFC 3161 timestamp token attached", None));
    }

    // Bilateral counterparty confirmation (W2) verification, when attached.
    let (cap_digest, eff_digest, has_wire_obs) = capsule_digests_for_bilateral(capsule.as_ref());
    let mut bilateral_verified = false;
    if let Some(conf) = &input.counterparty_confirmation {
        let mut merged_cp_keys = trust.counterparty_keys.clone();
        for (k, v) in &input.counterparty_keys {
            merged_cp_keys.insert(k.clone(), v.clone());
        }
        match (&cap_digest, &eff_digest) {
            (Some(cd), Some(ed)) => {
                let bi_res = verify_counterparty_confirmation(conf, cd, ed, &merged_cp_keys);
                bilateral_verified = bi_res.valid;
                checks.push(check("bilateral_confirmation", bi_res.valid, bi_res.detail.clone(), bi_res.detail));
            }
            _ => {
                checks.push(failed(
                    "bilateral_confirmation",
                    "cannot verify bilateral confirmation without verified capsule_digest and confirmed response_digest",
                ));
            }
        }
    }

    let (verdict, checks) = decide(checks, &required, &run_id);
    let confirmation_level = compute_confirmation_level(
        checks.iter().any(|c| c.check == "signature" && c.status == "pass"),
        checks.iter().any(|c| c.check == "capsule" && c.status == "pass"),
        checks.iter().any(|c| c.check == "effect_binding" && c.status == "pass"),
        has_wire_obs,
        bilateral_verified,
        checks.iter().any(|c| c.check == "timestamp" && c.status == "pass"),
        checks.iter().any(|c| c.check == "anchor_inclusion" && c.status == "pass")
            && checks.iter().any(|c| c.check == "witness_quorum" && c.status == "pass")
            && checks.iter().any(|c| c.check == "witness_independence" && c.status == "pass"),
        checks.iter().any(|c| c.status == "fail"),
    );
    let mut report = Report::empty(verdict, required, &run_id, checks);
    if report.verdict == "FAILED" {
        let capsule_failed = report.checks.iter().any(|c| c.check == "capsule" && c.status == "fail");
        if let Some(first) = report.checks.iter().find(|c| c.status == "fail") {
            let (region, summary) = match first.check.as_str() {
                "envelope" => ("protected header".to_string(), "First failing check: envelope parse failed (tampered region: protected header).".to_string()),
                "signature" => {
                    let region = if capsule_failed { "payload" } else { "signature" };
                    (region.to_string(), format!("First failing check: statement signature check failed (tampered region: {}).", region))
                }
                "capsule" => ("payload".to_string(), "First failing check: capsule payload check failed (tampered region: payload).".to_string()),
                "inclusion" => ("payload".to_string(), "First failing check: log inclusion proof failed (tampered region: payload).".to_string()),
                other => (other.to_string(), format!("First failing check: {} ({}).", other, first.detail)),
            };
            report.tampered_region = Some(region);
            report.failure_summary = Some(summary);
        }
    }
    report.asserted_only = asserted.0;
    report.capsule = capsule.as_ref().map(|c| plain_json(c, true));
    report.batch = batch.as_ref().map(BatchJson::from);
    report.issuer_tier = issuer_tier;
    report.issuer_tier_text = issuer_tier_text;
    report.log = log_info;
    report.witness_times = witness_times;
    report.registered_at = registered_at;
    report.confirmation_level = confirmation_level.to_string();
    Ok(report)
}

/// Options of `verifyBundle`.
#[derive(Clone, Debug, Default)]
pub struct BundleOptions {
    pub checkpoint: Option<String>,
    pub disclosure: Option<OJson>,
    pub detached_payload: Option<Vec<u8>>,
    pub unreachable_checkpoint: Option<Fetch>,
    pub unreachable_anchor: Option<Fetch>,
    pub trusted_tsa_certs: Vec<Vec<u8>>,
    pub counterparty_confirmation: Option<CounterpartyConfirmation>,
    pub counterparty_keys: HashMap<String, (PubKey, f64)>,
}

/// `verifyBundle`: a `.hvr` file of either format. Format 1 is the bare statement and needs its checkpoint from the
/// caller. Format 2 can carry a shard checkpoint and its place under the anchor log. Its run ID binds the
/// whole bundle. A supplied checkpoint is the fallback when the embedded checkpoint is absent.
pub fn verify_bundle(bytes: &[u8], trust: &TrustRoots, opts: &BundleOptions) -> Result<Report, String> {
    let disclosure = opts.disclosure.clone().filter(|d| d.truthy());
    let (format, b) = match decode_bundle_any_format(bytes) {
        Ok(decoded) => decoded,
        Err(e) => {
            let run_id = compute_deterministic_run_id(bytes, "", &trust.canonical_json);
            if let Some(newer) = newer_bundle_version(bytes) {
                return Ok(unsupported_envelope(
                    &run_id,
                    &format!("bundle format {} is newer than this verifier reads", number_to_string(newer)),
                    required_checks_of(trust),
                ));
            }
            return Ok(envelope_failure(&run_id, &format!("bundle does not decode: {}", e), required_checks_of(trust)));
        }
    };
    let opts_checkpoint = opts.checkpoint.clone().filter(|c| !c.is_empty());
    if format == 1 {
        return verify_receipt_bundle(
            &VerifyInput {
                statement: b.statement,
                checkpoint: opts_checkpoint,
                disclosure,
                detached_payload: opts.detached_payload.clone(),
                unreachable_checkpoint: opts.unreachable_checkpoint.clone(),
                unreachable_anchor: opts.unreachable_anchor.clone(),
                trusted_tsa_certs: opts.trusted_tsa_certs.clone(),
                counterparty_confirmation: opts.counterparty_confirmation.clone(),
                counterparty_keys: opts.counterparty_keys.clone(),
                ..Default::default()
            },
            trust,
        );
    }
    let checkpoint = b.shard_checkpoint.clone().or_else(|| opts.checkpoint.clone());
    let anchor = match (&b.anchor_inclusion, &b.anchor_checkpoint) {
        (Some(inclusion), Some(checkpoint)) => Some(AnchorInput {
            inclusion: inclusion.clone(),
            checkpoint: checkpoint.clone(),
            consistency: b.anchor_consistency.clone(),
        }),
        _ => None,
    };
    let counterparty_confirmation = match &opts.counterparty_confirmation {
        Some(c) => Some(c.clone()),
        None => match &b.counterparty_confirmation {
            Some(raw) => Some(parse_counterparty_confirmation_bytes(raw)?),
            None => None,
        },
    };
    verify_receipt_bundle(
        &VerifyInput {
            statement: b.statement.clone(),
            checkpoint,
            anchor,
            run_id_material: Some(bytes.to_vec()),
            disclosure,
            detached_payload: opts.detached_payload.clone(),
            unreachable_checkpoint: opts.unreachable_checkpoint.clone(),
            unreachable_anchor: opts.unreachable_anchor.clone(),
            timestamp_token: b.timestamp_token,
            trusted_tsa_certs: opts.trusted_tsa_certs.clone(),
            counterparty_confirmation,
            counterparty_keys: opts.counterparty_keys.clone(),
            ..Default::default()
        },
        trust,
    )
}

/// `verifyLogEntry`: one log entry offline, without a receipt: signed by a key of the trust file, included in the
/// checkpoint, the checkpoint signed by the log and cosigned by the quorum when the trust policy requires it.
pub fn verify_log_entry(entry: &[u8], inclusion: &InclusionProof, checkpoint: &str, trust: &TrustRoots) -> Result<Report, String> {
    let run_id = compute_deterministic_run_id(entry, checkpoint, &trust.canonical_json);
    let required = required_log_entry_checks_of(trust);
    let parsed = match parse_sign1(entry) {
        Ok(p) => p,
        Err(e) => return Ok(envelope_failure(&run_id, &e, required)),
    };
    let mut checks = vec![passed("envelope", "COSE_Sign1 parses in strict deterministic CBOR")];
    if trust.format == 2 {
        checks.push(trust_file_check(trust.trust_file_signature));
    }
    let cwt_iss = parsed.cwt_iss.as_deref();
    let mut issuer_tier_text: Option<String> = None;
    let issuer = trust.issuers.get(&parsed.kid);
    let log_key = trust.log_keys.get(&parsed.kid);
    match (issuer, log_key) {
        (None, None) => {
            checks.push(unknown_issuer_key(trust, &parsed.kid, cwt_iss, "issuer_identity"));
            checks.push(signature_without_key(&parsed.kid));
        }
        _ => {
            let (key, alg) = match (issuer, log_key) {
                (Some(i), _) => (&i.key, i.alg),
                (None, Some((k, a))) => (k, *a),
                (None, None) => unreachable!(),
            };
            let tier = match issuer {
                Some(i) => match &i.issuer_id {
                    Some(id) => format!("issuer {}", id),
                    None => display_text(&i.display),
                },
                None => format!("log key {}", parsed.kid),
            };
            issuer_tier_text = Some(tier.clone());
            checks.push(issuer_identity_check(issuer, &parsed.kid, cwt_iss, tier, format!("signer key {} is revoked", parsed.kid)));
            let hypereum = issuer.map_or(true, |i| is_hypereum_operated_issuer(i, cwt_iss));
            let allowed: &[f64] = if hypereum { &HYPEREUM_OPERATED_ALLOWED_ALGS } else { &CUSTOMER_ISSUER_ALLOWED_ALGS };
            let alg_ok = allowed.contains(&parsed.alg) && alg == parsed.alg;
            if alg_ok && parsed.payload.is_none() {
                checks.push(unavailable(
                    "signature",
                    "input_missing",
                    "the entry has a detached payload, which a log entry check cannot read",
                    None,
                ));
            } else {
                let sig = if alg_ok { verify_sign1(&parsed, key, None) } else { SigCheck::Invalid };
                let fail_detail = if !alg_ok {
                    format!("algorithm {} is not allowed for this signer", number_to_string(parsed.alg))
                } else {
                    "COSE signature does not verify".to_string()
                };
                checks.push(signature_result(sig, parsed.alg, fail_detail));
            }
        }
    }
    if trust.format == 2 {
        // A log entry is checked without its receipt, so no registration time: the key's window cannot be compared.
        checks.push(key_validity_check(
            trust,
            &parsed.kid,
            cwt_iss,
            issuer.is_some() || log_key.is_some(),
            None,
            None,
            None,
            unavailable(
                "key_validity",
                "input_missing",
                "a log entry is checked without its receipt: nothing gives the time it reached the log",
                None,
            ),
        ));
    }
    let mut log_info: Option<LogInfo> = None;
    let mut witness_times: Vec<f64> = Vec::new();
    let mut proof_block = || -> Result<(), String> {
        let cp = parse_checkpoint(checkpoint)?;
        log_info = Some(LogInfo { origin: cp.origin.clone(), tree_size: cp.tree_size as f64, leaf_index: inclusion.leaf_index });
        let included = inclusion.tree_size == cp.tree_size as f64 && verify_inclusion(&leaf_hash(entry), inclusion, &cp.root);
        checks.push(check(
            "inclusion",
            included,
            format!("the entry is leaf {} of {} ({})", number_to_string(inclusion.leaf_index), cp.tree_size, cp.origin),
            "the entry is not included under the checkpoint root",
        ));
        let (_, log_valid, cosignatures) = verify_checkpoint_signatures(checkpoint, &trust.note_verifiers)?;
        checks.push(check("checkpoint_signature", log_valid, "log signed the checkpoint", "log checkpoint signature does not verify"));
        let cosigned: Vec<_> = cosignatures.into_iter().filter(|c| c.valid).collect();
        witness_times = cosigned.iter().map(|c| c.timestamp as f64).collect();
        let names: Vec<String> = cosigned.into_iter().map(|c| c.name).collect();
        checks.push(witness_quorum_check(trust, &names)?);
        if trust.format == 2 {
            checks.push(witness_independence_check(trust, &cp.origin, &names));
        }
        Ok(())
    };
    if let Err(e) = proof_block() {
        checks.push(failed("inclusion", e));
    }
    let (verdict, checks) = decide(checks, &required, &run_id);
    let mut report = Report::empty(verdict, required, &run_id, checks);
    if report.verdict == "FAILED" {
        if let Some(first) = report.checks.iter().find(|c| c.status == "fail") {
            report.failure_summary = Some(format!("First failing check: {} ({}).", first.check, first.detail));
            report.tampered_region = Some(first.check.clone());
        }
    }
    report.issuer_tier_text = issuer_tier_text;
    report.log = log_info;
    report.witness_times = witness_times;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypereum_names_read_as_the_patterns_do() {
        for yes in [
            "hivemindax.com",
            "https://hivemindax.com/x",
            "a.b.HIVEMINDAX.com",
            "x.hypereum.ai",
            "urn:hivemind:ax:issuer",
            "Hivemind  AX",
            "hivemind\u{a0}ax!",
            "hivemind\tax",
        ] {
            assert!(hypereum_pattern(yes), "{}", yes);
        }
        for no in ["xhivemindax.com", "hivemindax.com.evil", "hivemindax.comx", "urn:hivemind:axe", "hivemind axe", "hivemindax", "evil-hypereum.ai"] {
            assert!(!hypereum_pattern(no), "{}", no);
        }
    }

    #[test]
    fn run_ids_are_recognised() {
        assert!(is_valid_verification_run_id(&format!("vrun_{}", "a".repeat(64))));
        assert!(is_valid_verification_run_id("vrun_0123456789abcdef"));
        assert!(!is_valid_verification_run_id("vrun_0123456789abcde"));
        assert!(!is_valid_verification_run_id(&format!("vrun_{}", "A".repeat(16))));
        assert!(!is_valid_verification_run_id(&format!("vrun_{}", "a".repeat(65))));
    }
}
