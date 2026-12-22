//! Trust files, as in `cli/src/core/trust.ts` (format 2) and `trustFromFileV1` in `cli/src/cli/trust-loader.ts`
//! (format 1). Format 2 errors use the TypeScript JSON paths and wording.
use crate::cbor::{Key, Value};
use crate::cose::{
    decode_cose_key, ed25519_verify, public_key_from_cose, PubKey, ALG_EDDSA, ALG_ES256, ALG_ES384, ALG_MLDSA44,
    ALG_MLDSA65, ALG_MLDSA87,
};
use crate::js::{is_control, is_safe_integer, node_base64_decode, utf16_len};
use crate::note::{decode_base64_strict, is_key_name, note_key_id, parse_note_verifier, NoteVerifier, NOTE_KEY_COSIGNATURE, NOTE_KEY_ED25519};
use crate::ojson::{parse, OJson};
use crate::shard::is_host;
use std::collections::HashMap;

pub const TRUST_FILE_SIGNING_CONTEXT: &str = "hivemind-receipts-trust-file/v2\n";

pub const CHECK_NAMES: [&str; 16] = [
    "envelope",
    "trust_file",
    "issuer_identity",
    "signature",
    "key_validity",
    "pq_countersignature",
    "capsule",
    "batch_inclusion",
    "effect_binding",
    "disclosure",
    "inclusion",
    "checkpoint_signature",
    "anchor_inclusion",
    "witness_quorum",
    "witness_independence",
    "timestamp",
];

pub const V1_REQUIRED_CHECKS: [&str; 6] = ["envelope", "issuer_identity", "signature", "capsule", "inclusion", "checkpoint_signature"];

#[derive(Clone, Debug)]
pub struct IssuerTrust {
    pub kid: String,
    pub key: PubKey,
    pub alg: f64,
    pub tier: Option<String>,
    /// The display value: any JSON value in a format 1 file (`None` when absent), text in format 2.
    pub display: Option<OJson>,
    pub revoked: bool,
    pub operated_by: Option<String>,
    pub issuer_id: Option<String>,
    pub verified_domain: Option<String>,
}

#[derive(Clone, Debug)]
pub struct KeyRecord {
    pub kid: String,
    pub key: PubKey,
    pub alg: f64,
    pub valid_from: f64,
    pub valid_until: Option<f64>,
    pub revoked_at: Option<f64>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct IssuerRecord {
    pub id: String,
    pub kids: Vec<String>,
    pub verified_domain: Option<String>,
    pub complete: bool,
}

#[derive(Clone, Debug)]
pub struct LogRecord {
    pub origin: String,
    pub kid: String,
    pub operator: String,
}

#[derive(Clone, Debug)]
pub struct WitnessRecord {
    pub name: String,
    pub verifier: String,
    pub operator: String,
    pub independent: bool,
}

/// The witness policy: none, the raw JSON value of a format 1 file (read with JavaScript semantics where it is
/// used), or the checked policy of a format 2 file.
#[derive(Clone, Debug, Default)]
pub enum WitnessPolicy {
    #[default]
    None,
    Raw(OJson),
    Checked { quorum: f64, names: Vec<String> },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SignatureStatus {
    Pass,
    Fail,
    Unsigned,
    RootMissing,
}

/// A trust root: an Ed25519 key that may sign trust files.
#[derive(Clone, Debug)]
pub struct TrustRootKey {
    pub kid: String,
    pub key: [u8; 32],
}

#[derive(Clone, Debug, Default)]
pub struct TrustRoots {
    pub format: u8,
    pub issuers: HashMap<String, IssuerTrust>,
    pub log_keys: HashMap<String, (PubKey, f64)>,
    pub note_verifiers: Vec<NoteVerifier>,
    pub witness_policy: WitnessPolicy,
    /// Countersigners (classical and ML-DSA AKP) in order of first appearance, by kid value.
    pub counter_signers: Vec<(OJson, PubKey, f64)>,
    pub canonical_json: String,
    pub keys: HashMap<String, KeyRecord>,
    pub logs: Option<Vec<LogRecord>>,
    pub issuer_records: HashMap<String, IssuerRecord>,
    pub witnesses: Vec<WitnessRecord>,
    pub required_checks: Option<Vec<String>>,
    pub trust_file_signature: Option<SignatureStatus>,
    /// Optional pinned RFC 3161 TSA root/signer certificate DERs.
    pub trusted_tsa_certs: Vec<Vec<u8>>,
    /// Optional pinned bilateral counterparty public keys (by kid).
    pub counterparty_keys: HashMap<String, (PubKey, f64)>,
}

fn key_from_b64u(text: &str) -> Result<(PubKey, f64, String), String> {
    public_key_from_cose(&decode_cose_key(&node_base64_decode(text))?)
}

/// `trustRootKeyFromCoseKey` reads an Ed25519 root and its key ID from a base64url COSE_Key.
pub fn trust_root_key_from_cose(b64u: &str) -> Result<TrustRootKey, String> {
    let (key, alg, kid) = key_from_b64u(b64u)?;
    match key {
        PubKey::Ed25519(k) if alg == ALG_EDDSA => Ok(TrustRootKey { kid, key: k }),
        _ => Err("a trust root key must be Ed25519".into()),
    }
}

/// `trustFromFile` on JSON text: format 2 when the top level is an object whose version is 2.
pub fn trust_from_json(text: &str, roots: &[TrustRootKey]) -> Result<TrustRoots, String> {
    let file = parse(text)?;
    trust_from_value(&file, roots)
}

pub fn trust_from_value(file: &OJson, roots: &[TrustRootKey]) -> Result<TrustRoots, String> {
    if matches!(file.get("version"), Some(OJson::Num(v)) if *v == 2.0) {
        let parsed = parse_trust_file_v2(file)?;
        return Ok(roots_from_v2(file, &parsed, roots));
    }
    trust_from_v1(file)
}

fn iterable<'a>(v: Option<&'a OJson>, what: &str) -> Result<&'a [OJson], String> {
    match v {
        Some(OJson::Arr(items)) => Ok(items),
        Some(OJson::Str(s)) if s.is_empty() => Ok(&[]),
        Some(OJson::Str(_)) => Err(format!("Cannot read properties of a character of file.{} as a trust entry", what)),
        _ => Err(format!("file.{} is not iterable", what)),
    }
}

fn entry_key(entry: &OJson, what: &str) -> Result<(PubKey, f64), String> {
    if matches!(entry, OJson::Null) {
        return Err(format!("Cannot read properties of null (reading 'cose_key') in file.{}", what));
    }
    match entry.get("cose_key") {
        Some(OJson::Str(s)) => key_from_b64u(s).map(|(k, a, _)| (k, a)),
        _ => Err("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object.".into()),
    }
}

fn trimmed_text(v: Option<&OJson>) -> Option<String> {
    match v {
        Some(OJson::Str(s)) => {
            let t = crate::js::js_trim(s);
            (!t.is_empty()).then(|| t.to_string())
        }
        _ => None,
    }
}

/// `trustFromFileV1` reads the format 1 keys, issuer records and raw witness policy.
fn trust_from_v1(file: &OJson) -> Result<TrustRoots, String> {
    if !file.is_object() {
        return Err(format!("Cannot read properties of {} (reading 'issuers')", file.js_string()));
    }
    let mut trust = TrustRoots { format: 1, ..Default::default() };
    for i in iterable(file.get("issuers"), "issuers")? {
        let (key, alg) = entry_key(i, "issuers")?;
        let Some(OJson::Str(kid)) = i.get("kid") else { continue };
        trust.issuers.insert(
            kid.clone(),
            IssuerTrust {
                kid: kid.clone(),
                key,
                alg,
                tier: trimmed_text(i.get("tier")),
                display: i.get("display").cloned(),
                revoked: matches!(i.get("revoked"), Some(OJson::Bool(true))),
                operated_by: trimmed_text(i.get("operated_by")),
                issuer_id: None,
                verified_domain: None,
            },
        );
    }
    for l in iterable(file.get("log_keys"), "log_keys")? {
        let (key, alg) = entry_key(l, "log_keys")?;
        if let Some(OJson::Str(kid)) = l.get("kid") {
            trust.log_keys.insert(kid.clone(), (key, alg));
        }
    }
    let Some(OJson::Arr(verifiers)) = file.get("note_verifiers") else {
        return Err("file.note_verifiers.forEach is not a function".into());
    };
    for (i, v) in verifiers.iter().enumerate() {
        let parsed = match v {
            OJson::Str(s) => parse_note_verifier(s),
            _ => Err("s.indexOf is not a function".into()),
        };
        trust.note_verifiers.push(parsed.map_err(|e| format!("trust file note_verifiers[{}]: {}", i, e))?);
    }
    trust.witness_policy = match file.get("witness_policy") {
        None | Some(OJson::Null) => WitnessPolicy::None,
        Some(v) => WitnessPolicy::Raw(v.clone()),
    };
    trust.canonical_json = file.canonical();
    let counter = file.get("counter_signers");
    let has_counter = match counter {
        Some(OJson::Arr(a)) => !a.is_empty(),
        Some(OJson::Str(s)) => !s.is_empty(),
        Some(o @ OJson::Obj(_)) => o.get("length").is_some_and(|l| l.truthy()),
        _ => false,
    };
    if has_counter {
        let Some(OJson::Arr(entries)) = counter else {
            return Err("file.counter_signers is not iterable".into());
        };
        for c in entries {
            let (key, alg) = entry_key(c, "counter_signers")?;
            let kid = c.get("kid").cloned().unwrap_or(OJson::Null);
            let same = |k: &OJson| match (k, &kid) {
                (OJson::Obj(_), _) | (OJson::Arr(_), _) => false,
                (a, b) => a == b,
            };
            match trust.counter_signers.iter_mut().find(|(k, _, _)| same(k)) {
                Some(slot) => {
                    slot.1 = key;
                    slot.2 = alg;
                }
                None => trust.counter_signers.push((kid, key, alg)),
            }
        }
    }
    Ok(trust)
}

fn fail(path: &str, why: &str) -> String {
    format!("trust file {}: {}", path, why)
}

fn record<'a>(v: Option<&'a OJson>, path: &str, required: &[&str], optional: &[&str]) -> Result<&'a OJson, String> {
    let Some(o @ OJson::Obj(_)) = v else {
        return Err(fail(path, "is not an object"));
    };
    for k in o.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(fail(&format!("{}.{}", path, k), "is not a field of the trust file format"));
        }
    }
    for k in required {
        if o.get(k).is_none() {
            return Err(fail(&format!("{}.{}", path, k), "is missing"));
        }
    }
    Ok(o)
}

fn list<'a>(v: Option<&'a OJson>, path: &str, non_empty: bool) -> Result<&'a [OJson], String> {
    let Some(OJson::Arr(items)) = v else {
        return Err(fail(path, "is not an array"));
    };
    if non_empty && items.is_empty() {
        return Err(fail(path, "is empty"));
    }
    Ok(items)
}

fn seconds(v: Option<&OJson>, path: &str) -> Result<f64, String> {
    match v {
        Some(OJson::Num(n)) if is_safe_integer(*n) && *n >= 0.0 => Ok(*n),
        _ => Err(fail(path, "is not whole seconds since the epoch")),
    }
}

fn plain_text(v: Option<&OJson>, path: &str, max: usize) -> Result<String, String> {
    let Some(OJson::Str(s)) = v else {
        return Err(fail(path, &format!("is not a text of 1 to {} characters", max)));
    };
    let n = utf16_len(s);
    if n == 0 || n > max {
        return Err(fail(path, &format!("is not a text of 1 to {} characters", max)));
    }
    if s.chars().any(is_control) {
        return Err(fail(path, "holds a control character"));
    }
    Ok(s.clone())
}

/// `isNoteKeyName` also limits a trust file name to 255 bytes and excludes control characters.
pub fn is_note_key_name(name: &str) -> bool {
    is_key_name(name) && name.len() <= 255 && !name.chars().any(is_control)
}

fn is_kid(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// `ISSUER_ID_RE`: "iss_" and 8 to 64 lowercase letters and digits. The verifier reads a CWT iss in this form as naming
/// an issuer.
pub(crate) fn is_issuer_id(s: &str) -> bool {
    s.strip_prefix("iss_")
        .is_some_and(|r| (8..=64).contains(&r.len()) && r.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
}

/// `parseVerifierKeyStrict`: a witness key "name+id+key" with a lowercase id that matches, and 33 key bytes.
pub fn parse_verifier_key_strict(vkey: &str, path: &str) -> Result<(String, u8, Vec<u8>), String> {
    let parts: Vec<&str> = vkey.split('+').collect();
    if parts.len() < 3 {
        return Err(fail(path, "is not a verifier key \"name+id+key\""));
    }
    let (name, id_hex, key_text) = (parts[0], parts[1], parts[2..].join("+"));
    if !is_note_key_name(name) {
        return Err(fail(path, "names a key with an empty name, a space, a plus sign or a control character"));
    }
    if id_hex.len() != 8 || !id_hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err(fail(path, "key id is not 8 lowercase hex digits"));
    }
    let key_bytes = decode_base64_strict(&key_text, &format!("{} key", path))?;
    if key_bytes.len() != 33 {
        return Err(fail(path, "key is not one type byte and a 32-byte Ed25519 key"));
    }
    let (key_type, raw) = (key_bytes[0], key_bytes[1..].to_vec());
    let id: String = note_key_id(name, key_type, &raw).iter().map(|b| format!("{:02x}", b)).collect();
    if id != id_hex {
        return Err(fail(path, "key id does not match the name and key"));
    }
    Ok((name.to_string(), key_type, raw))
}

/// A format 2 trust file after the strict parse: the values the roots are built from.
pub struct TrustFileV2 {
    keys: Vec<KeyRecord>,
    logs: Vec<LogRecord>,
    issuers: Vec<IssuerRecord>,
    quorum: f64,
    witnesses: Vec<WitnessRecord>,
    required: Vec<String>,
    signature: Option<(String, String)>,
}

pub fn parse_trust_file_v2(json: &OJson) -> Result<TrustFileV2, String> {
    let top = record(
        Some(json),
        "$",
        &["version", "keys", "logs", "issuers", "witness_policy", "required_checks"],
        &["signature"],
    )?;
    if top.get("version") != Some(&OJson::Num(2.0)) {
        return Err(fail("$.version", "is not 2"));
    }
    let mut keys: Vec<KeyRecord> = Vec::new();
    let mut key_alg: HashMap<String, f64> = HashMap::new();
    for (i, raw) in list(top.get("keys"), "$.keys", true)?.iter().enumerate() {
        let p = format!("$.keys[{}]", i);
        let k = record(Some(raw), &p, &["kid", "public_key", "alg", "valid_from"], &["valid_until", "revoked_at", "reason"])?;
        let kid = match k.get("kid") {
            Some(OJson::Str(s)) if is_kid(s) => s.clone(),
            _ => return Err(fail(&format!("{}.kid", p), "is not 1 to 128 base64url characters")),
        };
        if key_alg.contains_key(&kid) {
            return Err(fail(&format!("{}.kid", p), &format!("repeats key {}", kid)));
        }
        let alg = match k.get("alg").and_then(|a| a.as_str()) {
            Some("EdDSA") => ALG_EDDSA,
            Some("ES256") => ALG_ES256,
            Some("ES384") => ALG_ES384,
            Some("ML-DSA-44") => ALG_MLDSA44,
            Some("ML-DSA-65") => ALG_MLDSA65,
            Some("ML-DSA-87") => ALG_MLDSA87,
            _ => return Err(fail(&format!("{}.alg", p), "is not EdDSA, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87")),
        };
        let public = match k.get("public_key") {
            Some(OJson::Str(s)) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') => s.clone(),
            _ => return Err(fail(&format!("{}.public_key", p), "is not base64url")),
        };
        let (key, decoded_alg, decoded_kid) =
            key_from_b64u(&public).map_err(|e| fail(&format!("{}.public_key", p), &format!("is not a COSE_Key: {}", e)))?;
        if decoded_kid != kid {
            return Err(fail(&format!("{}.public_key", p), &format!("is the key of kid {}, not {}", decoded_kid, kid)));
        }
        if decoded_alg != alg {
            return Err(fail(&format!("{}.alg", p), "does not match the COSE_Key"));
        }
        let valid_from = seconds(k.get("valid_from"), &format!("{}.valid_from", p))?;
        let mut valid_until = None;
        if k.get("valid_until").is_some() {
            let until = seconds(k.get("valid_until"), &format!("{}.valid_until", p))?;
            if until <= valid_from {
                return Err(fail(&format!("{}.valid_until", p), "is not after valid_from"));
            }
            valid_until = Some(until);
        }
        let revoked_at = match k.get("revoked_at") {
            Some(v) => Some(seconds(Some(v), &format!("{}.revoked_at", p))?),
            None => None,
        };
        let mut reason = None;
        if k.get("reason").is_some() {
            if k.get("valid_until").is_none() && k.get("revoked_at").is_none() {
                return Err(fail(&format!("{}.reason", p), "is given for a key with no end"));
            }
            reason = Some(plain_text(k.get("reason"), &format!("{}.reason", p), 200)?);
        }
        key_alg.insert(kid.clone(), alg);
        keys.push(KeyRecord { kid, key, alg, valid_from, valid_until, revoked_at, reason });
    }

    let mut used_kids: Vec<String> = Vec::new();
    let mut logs: Vec<LogRecord> = Vec::new();
    for (i, raw) in list(top.get("logs"), "$.logs", true)?.iter().enumerate() {
        let p = format!("$.logs[{}]", i);
        let l = record(Some(raw), &p, &["origin", "kid", "operator"], &[])?;
        let origin = match l.get("origin") {
            Some(OJson::Str(s)) if is_note_key_name(s) => s.clone(),
            _ => return Err(fail(&format!("{}.origin", p), "is not a valid log origin")),
        };
        if logs.iter().any(|x| x.origin == origin) {
            return Err(fail(&format!("{}.origin", p), &format!("repeats origin {}: an origin is never reused", origin)));
        }
        let kid = match l.get("kid") {
            Some(OJson::Str(s)) if key_alg.contains_key(s) => s.clone(),
            _ => return Err(fail(&format!("{}.kid", p), "names no key of this file")),
        };
        if key_alg[&kid] != ALG_EDDSA {
            return Err(fail(&format!("{}.kid", p), "names a key that is not EdDSA"));
        }
        if used_kids.contains(&kid) {
            return Err(fail(&format!("{}.kid", p), &format!("key {} already belongs to another log or issuer", kid)));
        }
        used_kids.push(kid.clone());
        let operator = plain_text(l.get("operator"), &format!("{}.operator", p), 200)?;
        logs.push(LogRecord { origin, kid, operator });
    }

    let mut issuers: Vec<IssuerRecord> = Vec::new();
    for (i, raw) in list(top.get("issuers"), "$.issuers", false)?.iter().enumerate() {
        let p = format!("$.issuers[{}]", i);
        let r = record(Some(raw), &p, &["id", "keys", "complete"], &["verified_domain"])?;
        let id = match r.get("id") {
            Some(OJson::Str(s)) if is_issuer_id(s) => s.clone(),
            _ => return Err(fail(&format!("{}.id", p), "is not \"iss_\" and 8 to 64 lowercase letters and digits")),
        };
        if issuers.iter().any(|x| x.id == id) {
            return Err(fail(&format!("{}.id", p), &format!("repeats issuer {}", id)));
        }
        let mut kids = Vec::new();
        for (j, kid) in list(r.get("keys"), &format!("{}.keys", p), true)?.iter().enumerate() {
            let kid = match kid {
                OJson::Str(s) if key_alg.contains_key(s) => s.clone(),
                _ => return Err(fail(&format!("{}.keys[{}]", p, j), "names no key of this file")),
            };
            if used_kids.contains(&kid) {
                return Err(fail(&format!("{}.keys[{}]", p, j), &format!("key {} already belongs to another log or issuer", kid)));
            }
            used_kids.push(kid.clone());
            kids.push(kid);
        }
        let complete = match r.get("complete") {
            Some(OJson::Bool(b)) => *b,
            _ => return Err(fail(&format!("{}.complete", p), "is not true or false")),
        };
        let verified_domain = match r.get("verified_domain") {
            None => None,
            Some(OJson::Str(d)) if is_host(d) => Some(d.clone()),
            Some(_) => return Err(fail(&format!("{}.verified_domain", p), "is not a lowercase DNS name")),
        };
        issuers.push(IssuerRecord { id, kids, verified_domain, complete });
    }

    let wp = record(top.get("witness_policy"), "$.witness_policy", &["quorum", "witnesses"], &[])?;
    let mut witnesses: Vec<WitnessRecord> = Vec::new();
    for (i, raw) in list(wp.get("witnesses"), "$.witness_policy.witnesses", true)?.iter().enumerate() {
        let p = format!("$.witness_policy.witnesses[{}]", i);
        let w = record(Some(raw), &p, &["name", "key", "operator", "independent"], &[])?;
        let name = match w.get("name") {
            Some(OJson::Str(s)) if is_note_key_name(s) => s.clone(),
            _ => return Err(fail(&format!("{}.name", p), "is not a valid witness name")),
        };
        if witnesses.iter().any(|x| x.name == name) {
            return Err(fail(&format!("{}.name", p), &format!("repeats witness {}", name)));
        }
        let Some(OJson::Str(key)) = w.get("key") else {
            return Err(fail(&format!("{}.key", p), "is not a verifier key"));
        };
        let (vk_name, key_type, _) = parse_verifier_key_strict(key, &format!("{}.key", p))?;
        if vk_name != name {
            return Err(fail(&format!("{}.key", p), "names a different witness"));
        }
        if key_type != NOTE_KEY_COSIGNATURE {
            return Err(fail(&format!("{}.key", p), "is not a timestamped Ed25519 cosignature key (type 0x04)"));
        }
        let independent = match w.get("independent") {
            Some(OJson::Bool(b)) => *b,
            _ => return Err(fail(&format!("{}.independent", p), "is not true or false")),
        };
        let operator = plain_text(w.get("operator"), &format!("{}.operator", p), 200)?;
        witnesses.push(WitnessRecord { name, verifier: key.clone(), operator, independent });
    }
    let quorum = match wp.get("quorum") {
        Some(OJson::Num(q)) if is_safe_integer(*q) && *q >= 1.0 && *q <= witnesses.len() as f64 => *q,
        _ => return Err(fail("$.witness_policy.quorum", &format!("is not a whole number from 1 to {}", witnesses.len()))),
    };

    let mut required: Vec<String> = Vec::new();
    for (i, c) in list(top.get("required_checks"), "$.required_checks", true)?.iter().enumerate() {
        let name = match c {
            OJson::Str(s) if CHECK_NAMES.contains(&s.as_str()) => s.clone(),
            _ => return Err(fail(&format!("$.required_checks[{}]", i), &format!("is not one of {}", CHECK_NAMES.join(", ")))),
        };
        if required.contains(&name) {
            return Err(fail(&format!("$.required_checks[{}]", i), &format!("repeats {}", name)));
        }
        required.push(name);
    }
    for core in V1_REQUIRED_CHECKS {
        if !required.iter().any(|r| r == core) {
            return Err(fail("$.required_checks", &format!("lacks {}, which every verdict needs", core)));
        }
    }

    let mut signature = None;
    if top.get("signature").is_some() {
        let s = record(top.get("signature"), "$.signature", &["kid", "alg", "value"], &[])?;
        let kid = match s.get("kid") {
            Some(OJson::Str(k)) if is_kid(k) => k.clone(),
            _ => return Err(fail("$.signature.kid", "is not 1 to 128 base64url characters")),
        };
        if s.get("alg") != Some(&OJson::Str("EdDSA".into())) {
            return Err(fail("$.signature.alg", "is not EdDSA"));
        }
        let value = match s.get("value") {
            Some(OJson::Str(v)) if v.len() == 86 && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') => v.clone(),
            _ => return Err(fail("$.signature.value", "is not a base64url Ed25519 signature")),
        };
        signature = Some((kid, value));
    }
    Ok(TrustFileV2 { keys, logs, issuers, quorum, witnesses, required, signature })
}

/// `trustFileSigningBytes`: the context line and the canonical JSON of the file without its signature.
pub fn trust_file_signing_bytes(file: &OJson) -> Vec<u8> {
    format!("{}{}", TRUST_FILE_SIGNING_CONTEXT, file.without("signature").canonical()).into_bytes()
}

/// `verifyTrustFileSignature` distinguishes a missing signature or root from a signature that fails verification.
pub fn verify_trust_file_signature(file: &OJson, parsed: &TrustFileV2, roots: &[TrustRootKey]) -> SignatureStatus {
    let Some((kid, value)) = &parsed.signature else {
        return SignatureStatus::Unsigned;
    };
    let Some(root) = roots.iter().find(|r| r.kid == *kid) else {
        return SignatureStatus::RootMissing;
    };
    if ed25519_verify(&root.key, &trust_file_signing_bytes(file), &node_base64_decode(value)) {
        SignatureStatus::Pass
    } else {
        SignatureStatus::Fail
    }
}

/// `trustRootsFromV2` assigns keys to issuers and logs. Unassigned ML-DSA keys become countersigners.
fn roots_from_v2(file: &OJson, parsed: &TrustFileV2, roots: &[TrustRootKey]) -> TrustRoots {
    let mut trust = TrustRoots { format: 2, ..Default::default() };
    let mut assigned_kids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for k in &parsed.keys {
        trust.keys.insert(k.kid.clone(), k.clone());
    }
    for iss in &parsed.issuers {
        trust.issuer_records.insert(iss.id.clone(), iss.clone());
        for kid in &iss.kids {
            assigned_kids.insert(kid.clone());
            let rec = &trust.keys[kid];
            let display = iss.verified_domain.clone().unwrap_or_else(|| format!("issuer {}", iss.id));
            trust.issuers.insert(
                kid.clone(),
                IssuerTrust {
                    kid: kid.clone(),
                    key: rec.key.clone(),
                    alg: rec.alg,
                    tier: None,
                    display: Some(OJson::Str(display)),
                    revoked: false,
                    operated_by: None,
                    issuer_id: Some(iss.id.clone()),
                    verified_domain: iss.verified_domain.clone(),
                },
            );
        }
    }
    for l in &parsed.logs {
        assigned_kids.insert(l.kid.clone());
        let rec = &trust.keys[&l.kid];
        trust.log_keys.insert(l.kid.clone(), (rec.key.clone(), rec.alg));
        if let PubKey::Ed25519(raw) = &rec.key {
            trust.note_verifiers.push(NoteVerifier {
                name: l.origin.clone(),
                key_id: note_key_id(&l.origin, NOTE_KEY_ED25519, raw),
                key_type: NOTE_KEY_ED25519,
                public_key: raw.to_vec(),
            });
        }
    }
    for k in &parsed.keys {
        if !assigned_kids.contains(&k.kid) && k.key.is_ml_dsa() {
            trust.counter_signers.push((OJson::Str(k.kid.clone()), k.key.clone(), k.alg));
        }
    }
    for w in &parsed.witnesses {
        if let Ok(v) = parse_note_verifier(&w.verifier) {
            trust.note_verifiers.push(v);
        }
    }
    trust.witness_policy = WitnessPolicy::Checked { quorum: parsed.quorum, names: parsed.witnesses.iter().map(|w| w.name.clone()).collect() };
    trust.canonical_json = file.canonical();
    trust.logs = Some(parsed.logs.clone());
    trust.witnesses = parsed.witnesses.clone();
    trust.required_checks = Some(parsed.required.clone());
    trust.trust_file_signature = Some(verify_trust_file_signature(file, parsed, roots));
    trust
}

/// Decode COSE_Key bytes to a map for callers outside this module, including tests.
pub fn cose_key_map(bytes: &[u8]) -> Result<std::collections::BTreeMap<Key, Value>, String> {
    decode_cose_key(bytes)
}
