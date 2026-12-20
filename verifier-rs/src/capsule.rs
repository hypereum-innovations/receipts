//! Capsules, batches and disclosures, as in `cli/src/core/capsule.ts` and `cli/src/core/batch.ts`. A capsule is the plain view of a
//! deterministic CBOR map (`cborToPlain`): text keys only, `__proto__` refused, tags left as they are. Fields are
//! read as JavaScript reads properties of that view.
use crate::cbor::{decode, encode, Key, Value};
use crate::js::{cbor_number, cbor_string, cbor_string_or_empty, cbor_truthy, is_safe_integer, node_base64_decode, node_hex_decode, number_to_string};
use crate::merkle::{leaf_hash, sha256, verify_inclusion, InclusionProof};
use crate::ojson::OJson;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use std::collections::BTreeMap;

pub const CAPSULE_PROFILE_URI_V1: &str = "urn:hivemind:receipts:capsule:1";
pub const CAPSULE_PROFILE_URI_V2: &str = "urn:hivemind:receipts:capsule:2";
pub const BATCH_PROFILE_URI: &str = "urn:hivemind:receipts:capsule-batch:1";
pub const MAX_BATCH: f64 = 4096.0;
pub const VERDICT_CLASSES: [&str; 6] = ["executed", "blocked", "denied", "errored", "engine_failure", "timed_out"];
pub const RISK_TIERS: [&str; 5] = ["read", "write", "destructive", "financial", "external_communication"];
const LEDGER_MODES: [&str; 3] = ["standalone", "chained", "anchored"];
const CAPSULE_PHASES: [&str; 3] = ["intent", "outcome", "confirmation"];

/// `cborToPlain` as a check: the errors it throws, in the order it would meet them.
pub fn plain_check(v: &Value) -> Result<(), String> {
    match v {
        Value::Map(m) => {
            for (k, val) in crate::cbor::entries_in_order(m) {
                let Key::Text(name) = k else {
                    return Err("CBOR plain conversion needs string keys".into());
                };
                if name == "__proto__" {
                    return Err("CBOR plain conversion refuses __proto__".into());
                }
                plain_check(val)?;
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(plain_check),
        _ => Ok(()),
    }
}

/// `v?.name` on the plain view: a field of a map, nothing on any other value.
pub fn prop<'a>(v: Option<&'a Value>, name: &str) -> Option<&'a Value> {
    match v {
        Some(Value::Map(m)) => m.get(&Key::Text(name.to_string())),
        _ => None,
    }
}

fn text_is(v: Option<&Value>, s: &str) -> bool {
    matches!(v, Some(Value::Text(t)) if t == s)
}

/// Compares two strings by their UTF-8 bytes: unequal lengths are refused first, and strings of equal length go
/// to `subtle::ConstantTimeEq`. Used for the salt commitment and for every field commitment.
pub fn commitment_text_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn one_of(v: Option<&Value>, list: &[&str]) -> bool {
    matches!(v, Some(Value::Text(t)) if list.contains(&t.as_str()))
}

/// Validate a lowercase `sha256:<64 hex>` digest string.
pub fn is_digest_str(t: &str) -> bool {
    t.len() == 71 && t.starts_with("sha256:") && t[7..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_digest(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Text(t)) if is_digest_str(t))
}

fn is_ulid(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !matches!(c, b'I' | b'L' | b'O' | b'U')))
}

fn safe_uint(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(i)) if *i >= 0 && is_safe_integer(*i as f64))
}

fn is_ext_key(k: &str) -> bool {
    let segs: Vec<&str> = k.split('.').collect();
    segs.len() >= 2
        && segs.iter().all(|s| {
            let b = s.as_bytes();
            !b.is_empty() && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        })
}

/// `Object.keys` of a plain value.
fn plain_keys(v: &Value) -> Vec<String> {
    match v {
        Value::Map(m) => {
            let entries: Vec<(String, ())> = crate::cbor::entries_in_order(m)
                .into_iter()
                .filter_map(|(k, _)| if let Key::Text(t) = k { Some((t.clone(), ())) } else { None })
                .collect();
            crate::js::object_keys_order(&entries).into_iter().map(String::from).collect()
        }
        Value::Array(a) => (0..a.len()).map(|i| i.to_string()).collect(),
        Value::Bytes(b) => (0..b.len()).map(|i| i.to_string()).collect(),
        Value::Text(s) => (0..s.encode_utf16().count()).map(|i| i.to_string()).collect(),
        Value::Tag(..) => vec!["tag".into(), "value".into()],
        _ => Vec::new(),
    }
}

/// `validateCapsuleCore`: what is wrong with the core (the capsule without its id), in the words of capsule.ts.
pub fn validate_core(c: &Value) -> Vec<String> {
    let f = |name: &str| prop(Some(c), name);
    let present = |name: &str| f(name).is_some();
    let mut errs: Vec<String> = Vec::new();
    if !one_of(f("profile"), &[CAPSULE_PROFILE_URI_V1, CAPSULE_PROFILE_URI_V2]) {
        errs.push(format!("unknown profile {}", cbor_string(f("profile"), true)));
    }
    if !is_ulid(&cbor_string_or_empty(f("action_id"), true)) {
        errs.push("action_id must be a ULID".into());
    }
    if present("retry_of") && !is_ulid(&cbor_string(f("retry_of"), true)) {
        errs.push("retry_of must be a ULID".into());
    }
    if present("phase") && !one_of(f("phase"), &CAPSULE_PHASES) {
        errs.push(format!("bad phase {}", cbor_string(f("phase"), true)));
    }
    if present("sequence_number") && !safe_uint(f("sequence_number")) {
        errs.push("sequence_number must be a non-negative integer".into());
    }
    for name in ["intent_digest", "prev_capsule_hash"] {
        if present(name) && !is_digest(f(name)) {
            errs.push(format!("{} must be sha256:<hex>", name));
        }
    }
    if present("parent_capsule_hashes") && !matches!(f("parent_capsule_hashes"), Some(Value::Array(a)) if a.iter().all(|h| is_digest(Some(h)))) {
        errs.push("parent_capsule_hashes must be an array of sha256:<hex>".into());
    }
    if present("cross_org_refs") {
        match f("cross_org_refs") {
            Some(Value::Array(refs)) => {
                for r in refs {
                    let r = Some(r);
                    if !matches!(prop(r, "origin"), Some(Value::Text(t)) if !t.is_empty()) {
                        errs.push("cross_org_refs.origin is required".into());
                    }
                    if !safe_uint(prop(r, "leaf_index")) {
                        errs.push("cross_org_refs.leaf_index must be a non-negative integer".into());
                    }
                    if !is_digest(prop(r, "statement_digest")) {
                        errs.push("cross_org_refs.statement_digest must be sha256:<hex>".into());
                    }
                }
            }
            _ => errs.push("cross_org_refs must be an array".into()),
        }
    }
    for name in ["evidence_digest", "outcome_capsule_id"] {
        if present(name) && !is_digest(f(name)) {
            errs.push(format!("{} must be sha256:<hex>", name));
        }
    }
    if !is_digest(f("request_digest")) {
        errs.push("request_digest must be sha256:<hex>".into());
    }
    if !one_of(f("verdict_class"), &VERDICT_CLASSES) {
        errs.push(format!("bad verdict_class {}", cbor_string(f("verdict_class"), true)));
    }
    let confirmed = text_is(prop(f("effect"), "status"), "confirmed");
    if confirmed && !is_digest(prop(f("effect"), "response_digest")) {
        errs.push("invariant 2: a confirmed effect must carry response_digest".into());
    }
    if !text_is(f("verdict_class"), "executed") && confirmed {
        errs.push("a non-executed verdict cannot claim a confirmed effect".into());
    }
    if !one_of(prop(f("operation"), "risk_tier"), &RISK_TIERS) {
        errs.push("bad operation.risk_tier".into());
    }
    if !cbor_truthy(prop(f("operation"), "method")) {
        errs.push("operation.method is required".into());
    }
    if !one_of(prop(f("assurance"), "ledger_mode"), &LEDGER_MODES) {
        errs.push("bad assurance.ledger_mode".into());
    }
    if !is_digest(prop(f("privacy"), "salt_commitment")) {
        errs.push("privacy.salt_commitment must be a digest".into());
    }
    if !cbor_truthy(prop(f("privacy"), "disclosure_policy_id")) {
        errs.push("privacy.disclosure_policy_id is required".into());
    }
    if let Some(ext) = f("extensions") {
        if cbor_truthy(Some(ext)) {
            for k in plain_keys(ext) {
                if !is_ext_key(&k) {
                    errs.push(format!("extension key {} must be namespaced (e.g. io.hivemind.x)", k));
                }
            }
        }
    }
    errs
}

pub fn digest_of(data: &[u8]) -> String {
    format!("sha256:{}", hex(&sha256(data)))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// Whether the capsule id is the digest of the map without it.
fn id_matches(m: &BTreeMap<Key, Value>) -> bool {
    let mut core = m.clone();
    core.remove(&Key::Text("capsule_id".into()));
    text_is(m.get(&Key::Text("capsule_id".into())), &digest_of(&encode(&Value::Map(core.clone()))))
}

/// `parseCapsule`: the plain capsule (a map with its id), or the reason it is not one.
pub fn parse_capsule(bytes: &[u8]) -> Result<Value, String> {
    let v = decode(bytes)?;
    plain_check(&v)?;
    let Value::Map(m) = &v else {
        return Err("capsule_id does not match the canonical payload bytes".into());
    };
    if !id_matches(m) {
        return Err("capsule_id does not match the canonical payload bytes".into());
    }
    let mut core = m.clone();
    core.remove(&Key::Text("capsule_id".into()));
    let errs = validate_core(&Value::Map(core));
    if !errs.is_empty() {
        return Err(format!("invalid capsule: {}", errs.join("; ")));
    }
    Ok(v)
}

/// `capsuleOfUnknownProfile` in verify.ts: the profile of a capsule this verifier does not know (a later
/// `urn:hivemind:receipts:capsule:N` whose id still matches), or nothing.
pub fn capsule_of_unknown_profile(payload: &[u8]) -> Option<String> {
    let v = decode(payload).ok()?;
    plain_check(&v).ok()?;
    let Value::Map(m) = &v else { return None };
    let profile = cbor_string_or_empty(m.get(&Key::Text("profile".into())), true);
    if profile == CAPSULE_PROFILE_URI_V1 || profile == CAPSULE_PROFILE_URI_V2 {
        return None;
    }
    let digits = profile.strip_prefix("urn:hivemind:receipts:capsule:")?;
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    id_matches(m).then_some(profile)
}

/// `cborEncode` of a JSON value, as a disclosed field is committed to.
pub fn json_to_cbor(v: &OJson) -> Result<Value, String> {
    Ok(match v {
        OJson::Null => Value::Null,
        OJson::Bool(b) => Value::Bool(*b),
        OJson::Num(n) => {
            if !is_safe_integer(*n) {
                return Err(format!("CBOR: non-integer or unsafe number {}", number_to_string(*n)));
            }
            Value::Int(*n as i128)
        }
        OJson::Str(s) => Value::Text(s.clone()),
        OJson::Arr(items) => Value::Array(items.iter().map(json_to_cbor).collect::<Result<_, _>>()?),
        OJson::Obj(entries) => {
            let mut m = BTreeMap::new();
            for (k, val) in entries {
                m.insert(Key::Text(k.clone()), json_to_cbor(val)?);
            }
            Value::Map(m)
        }
    })
}

/// `saltedCommitment` authenticates the field name, a zero byte and the encoded value with HMAC-SHA-256.
pub fn salted_commitment(salt: &[u8], field: &str, value: &OJson) -> Result<String, String> {
    let encoded = encode(&json_to_cbor(value)?);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(salt).map_err(|e| e.to_string())?;
    mac.update(field.as_bytes());
    mac.update(&[0]);
    mac.update(&encoded);
    Ok(format!("sha256:{}", hex(&mac.finalize().into_bytes())))
}

/// `verifyCommitment` compares the supplied digest with the commitment computed from the disclosure.
pub fn verify_commitment(commitment: &Value, salt: &[u8], field: &str, value: &OJson) -> Result<bool, String> {
    Ok(commitment_text_equal(&salted_commitment(salt, field, value)?, &cbor_string(Some(commitment), true)))
}

/// `fieldSalt` derives a separate profile 2 salt for each field from the 32-byte record salt.
pub fn field_salt(record_salt: &[u8], field: &str) -> Result<Vec<u8>, String> {
    if record_salt.len() != 32 {
        return Err("the record salt must be 256 bits".into());
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(record_salt).map_err(|e| e.to_string())?;
    mac.update(b"hivemind-receipts/capsule:2/field-salt");
    mac.update(&[0]);
    mac.update(field.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

/// `commitmentsOf` returns the commitment paths and values. A missing principal or operation throws in TypeScript.
fn commitments_of(capsule: &Value) -> Result<Vec<(&'static str, Option<&Value>)>, String> {
    let c = Some(capsule);
    let principal = match prop(c, "principal") {
        None => return Err("Cannot read properties of undefined (reading 'subject_commitment')".into()),
        Some(Value::Null) => return Err("Cannot read properties of null (reading 'subject_commitment')".into()),
        p => p,
    };
    let operation = match prop(c, "operation") {
        None => return Err("Cannot read properties of undefined (reading 'target_commitment')".into()),
        Some(Value::Null) => return Err("Cannot read properties of null (reading 'target_commitment')".into()),
        o => o,
    };
    Ok(vec![
        ("principal.subject", prop(principal, "subject_commitment")),
        ("request", prop(c, "request_digest")),
        ("response", prop(prop(c, "effect"), "response_digest")),
        ("effect.summary", prop(prop(c, "effect"), "summary_commitment")),
        ("operation.target", prop(operation, "target_commitment")),
    ])
}

fn disclosed_salt(text: Option<&OJson>) -> Option<Vec<u8>> {
    let Some(OJson::Str(t)) = text else { return None };
    let bytes = node_base64_decode(t);
    (bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == *t).then_some(bytes)
}

#[derive(Clone, Debug, PartialEq)]
pub struct DisclosureResult {
    pub ok: bool,
    pub checked: Vec<String>,
    pub failed: Vec<String>,
}

/// `verifyDisclosure`. An error is a throw of the TS function (a disclosure or capsule shape it cannot read).
pub fn verify_disclosure(capsule: &Value, disclosure: &OJson) -> Result<DisclosureResult, String> {
    if !disclosure.is_object() {
        return Err("Cannot use 'in' operator to search for 'salt' in a disclosure that is not an object".into());
    }
    let mut checked: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let capsule_id = prop(Some(capsule), "capsule_id");
    let same_id = matches!((disclosure.index("capsule_id"), capsule_id), (Some(OJson::Str(a)), Some(Value::Text(b))) if a == b);
    if !same_id {
        failed.push("capsule_id".into());
    }
    if text_is(prop(Some(capsule), "profile"), CAPSULE_PROFILE_URI_V1) {
        let fields = disclosure.index("fields");
        let salt = match disclosure.index("salt") {
            Some(OJson::Str(s)) => node_base64_decode(s),
            _ => return Err("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object.".into()),
        };
        let salt_commitment = prop(prop(Some(capsule), "privacy"), "salt_commitment");
        let salt_matches = matches!(salt_commitment, Some(Value::Text(t)) if commitment_text_equal(&digest_of(&salt), t));
        if !salt_matches {
            failed.push("salt".into());
        }
        for (field, commitment) in commitments_of(capsule)? {
            let Some(fields) = fields.filter(|f| f.is_object()) else {
                return Err(format!("Cannot use 'in' operator to search for '{}' in {}", field, fields.map(|f| f.js_string()).unwrap_or("undefined".into())));
            };
            if !fields.has(field) {
                continue;
            }
            checked.push(field.into());
            let value = fields.index(field).cloned().unwrap_or(OJson::Null);
            let ok = match commitment {
                Some(c) if cbor_truthy(Some(c)) => verify_commitment(c, &salt, field, &value)?,
                _ => false,
            };
            if !ok {
                failed.push(field.into());
            }
        }
        return Ok(DisclosureResult { ok: failed.is_empty(), checked, failed });
    }
    let empty = OJson::Obj(Vec::new());
    let fields = disclosure.index("fields").filter(|f| f.is_object()).unwrap_or(&empty);
    if disclosure.has("salt") {
        failed.push("salt".into());
    }
    let Some(salts) = disclosure.index("salts").filter(|s| s.is_object()) else {
        failed.push("salts".into());
        return Ok(DisclosureResult { ok: false, checked, failed });
    };
    for f in salts.keys() {
        if !fields.has(&f) {
            failed.push(format!("salts.{}", f));
        }
    }
    let committed = commitments_of(capsule)?;
    for field in fields.keys() {
        checked.push(field.clone());
        let commitment = committed.iter().find(|(name, _)| *name == field).and_then(|(_, c)| *c);
        let salt = disclosed_salt(salts.index(&field));
        let ok = match (commitment, salt) {
            (Some(c), Some(s)) if cbor_truthy(Some(c)) => {
                let value = fields.index(&field).cloned().unwrap_or(OJson::Null);
                verify_commitment(c, &s, &field, &value)?
            }
            _ => false,
        };
        if !ok {
            failed.push(field);
        }
    }
    Ok(DisclosureResult { ok: failed.is_empty(), checked, failed })
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchPayload {
    pub batch_root: String,
    pub count: f64,
    pub first_action_id: String,
    pub last_action_id: String,
    pub window_start: String,
    pub window_end: String,
}

pub fn parse_batch_payload(bytes: &[u8]) -> Result<BatchPayload, String> {
    let Value::Map(m) = decode(bytes)? else {
        return Err("batch payload must be a map".into());
    };
    let get = |k: &str| m.get(&Key::Text(k.to_string()));
    if !text_is(get("profile"), BATCH_PROFILE_URI) {
        return Err("bad batch profile".into());
    }
    let batch_root = match get("batch_root") {
        Some(Value::Text(s)) if is_digest_str(s) => s.clone(),
        _ => return Err("bad batch_root digest".into()),
    };
    let count = cbor_number(get("count"), false);
    if !is_safe_integer(count) || count < 1.0 || count > MAX_BATCH {
        return Err("batch count out of range".into());
    }
    let payload = BatchPayload {
        batch_root,
        count,
        first_action_id: cbor_string(get("first_action_id"), false),
        last_action_id: cbor_string(get("last_action_id"), false),
        window_start: cbor_string(get("window_start"), false),
        window_end: cbor_string(get("window_end"), false),
    };
    Ok(payload)
}

/// `verifyBatchInclusion` checks the capsule's path to the batch root and, when provided, the expected leaf count.
pub fn verify_batch_inclusion(capsule_bytes: &[u8], proof: &InclusionProof, batch_root: &str, expected_count: Option<f64>) -> bool {
    if !is_digest_str(batch_root) {
        return false;
    }
    if let Some(count) = expected_count {
        if proof.tree_size != count {
            return false;
        }
    }
    let root_hex = batch_root.strip_prefix("sha256:").unwrap_or(batch_root);
    verify_inclusion(&leaf_hash(capsule_bytes), proof, &node_hex_decode(root_hex))
}

/// The plain capsule as `JSON.stringify` writes it: bytes as Node's Buffer JSON, a tag as its fields, a map
/// inside a tag (still a JavaScript Map) as an empty object.
pub fn plain_json(v: &Value, plain: bool) -> serde_json::Value {
    use serde_json::{json, Map, Value as J};
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(i) => {
            if is_safe_integer(*i as f64) {
                json!(*i as i64)
            } else {
                J::String(i.to_string())
            }
        }
        Value::Text(s) => J::String(s.clone()),
        Value::Bytes(b) => json!({ "type": "Buffer", "data": b }),
        Value::Array(items) => J::Array(items.iter().map(|x| plain_json(x, plain)).collect()),
        Value::Map(m) => {
            if !plain {
                return J::Object(Map::new());
            }
            let mut o = Map::new();
            for (k, val) in m {
                if let Key::Text(t) = k {
                    o.insert(t.clone(), plain_json(val, true));
                }
            }
            J::Object(o)
        }
        Value::Tag(t, inner) => json!({ "tag": *t, "value": plain_json(inner, false) }),
    }
}
