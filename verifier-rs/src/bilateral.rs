//! Bilateral counterparty confirmations (W0-W3), as in `cli/src/core/bilateral.ts`.
//! - W0: Self-attested intent only, or insufficient evidence for any higher level.
//! - W1: A signed, valid capsule with effect binding, request_digest and confirmed response_digest.
//!   The fields describe a gateway or proxy observation. This check cannot establish who observed it.
//! - W2: Cryptographically verified bilateral counterparty receipt (Ed25519 / ES256 / ES384
//!       COSE_Sign1 or RFC 9421 counterparty signature over canonical `capsule_digest` +
//!       `effect_digest`, verified against a trusted counterparty key).
//! - W3: A verified RFC 3161 timestamp from a trusted TSA, or a verified anchor inclusion with
//!   witness quorum and an independent outside witness. The timestamp check does not establish QTSP status.
//!
//! Above W0, signature and capsule must pass. W2 requires W1 evidence. W3 can be reached without W2.
//! A failed check rules out W2 and W3. W1 can still apply when an unrelated check fails.

use crate::capsule::{is_digest_str, prop};
use crate::cbor::Value;
use crate::cose::{
    decode_cose_key, parse_sign1, public_key_from_cose, verify_sign1, verify_with_alg, PubKey, SigCheck, ALG_EDDSA,
    ALG_ES256, ALG_ES384,
};
use crate::js::node_base64_decode;
use crate::ojson::{parse, OJson};
use serde::Serialize;
use std::collections::HashMap;

pub const BILATERAL_CONFIRMATION_TYPE: &str = "hivemind-bilateral-confirmation/v1";

#[derive(Clone, Debug)]
pub struct Rfc9421Confirmation {
    pub signature_input: String,
    pub signature: Vec<u8>,
    pub alg: String,
    pub capsule_digest: String,
    pub effect_digest: String,
}

#[derive(Clone, Debug)]
pub enum CounterpartyConfirmation {
    CoseSign1 { kid: String, cose_sign1: Vec<u8> },
    Rfc9421 { kid: String, rfc9421: Rfc9421Confirmation },
}

impl CounterpartyConfirmation {
    pub fn kid(&self) -> &str {
        match self {
            CounterpartyConfirmation::CoseSign1 { kid, .. } | CounterpartyConfirmation::Rfc9421 { kid, .. } => kid,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BilateralVerificationResult {
    pub valid: bool,
    pub level: &'static str,
    pub counterparty_kid: Option<String>,
    pub capsule_digest: Option<String>,
    pub effect_digest: Option<String>,
    pub detail: String,
}

fn is_allowed_counterparty_alg(alg: f64) -> bool {
    alg == ALG_EDDSA || alg == ALG_ES256 || alg == ALG_ES384
}

fn cose_alg_for_rfc9421(alg: &str) -> Option<f64> {
    match alg {
        "ed25519" => Some(ALG_EDDSA),
        "ecdsa-p256-sha256" => Some(ALG_ES256),
        "ecdsa-p384-sha384" => Some(ALG_ES384),
        _ => None,
    }
}

/// Decode a counterparty public key from base64url COSE_Key (Ed25519, ES256, or ES384).
pub fn counterparty_key_from_cose(b64u: &str, override_kid: Option<&str>) -> Result<(String, PubKey, f64), String> {
    let (key, alg, kid) = public_key_from_cose(&decode_cose_key(&node_base64_decode(b64u))?)?;
    if !is_allowed_counterparty_alg(alg) {
        return Err(format!("bilateral: unsupported counterparty key algorithm {}", alg));
    }
    let resolved_kid = match override_kid {
        Some(k) if !k.is_empty() => k.to_string(),
        _ => kid,
    };
    Ok((resolved_kid, key, alg))
}

/// Parse a `CounterpartyConfirmation` from JSON (`OJson` object).
pub fn parse_counterparty_confirmation_json(v: &OJson) -> Result<CounterpartyConfirmation, String> {
    if !v.is_object() {
        return Err("bilateral: confirmation must be a JSON object".into());
    }
    let kid = match v.get("kid") {
        Some(OJson::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err("bilateral: confirmation missing kid".into()),
    };
    match v.get("format").and_then(|f| f.as_str()) {
        Some("cose_sign1") => {
            let b64 = v.get("cose_sign1").and_then(|x| x.as_str()).ok_or("bilateral: cose_sign1 missing bytes")?;
            let bytes = node_base64_decode(b64);
            if bytes.is_empty() {
                return Err("bilateral: cose_sign1 bytes are empty".into());
            }
            Ok(CounterpartyConfirmation::CoseSign1 { kid, cose_sign1: bytes })
        }
        Some("rfc9421") => {
            let r = v.get("rfc9421").filter(|x| x.is_object()).ok_or("bilateral: rfc9421 missing object")?;
            let signature_input = r
                .get("signature_input")
                .and_then(|x| x.as_str())
                .ok_or("bilateral: rfc9421 missing signature_input")?
                .to_string();
            let sig_b64 = r.get("signature").and_then(|x| x.as_str()).ok_or("bilateral: rfc9421 missing signature")?;
            let alg = r.get("alg").and_then(|x| x.as_str()).ok_or("bilateral: rfc9421 missing alg")?.to_string();
            if cose_alg_for_rfc9421(&alg).is_none() {
                return Err(format!("bilateral: unsupported rfc9421 alg {}", alg));
            }
            let capsule_digest = r
                .get("capsule_digest")
                .and_then(|x| x.as_str())
                .ok_or("bilateral: rfc9421 missing capsule_digest")?
                .to_string();
            let effect_digest = r
                .get("effect_digest")
                .and_then(|x| x.as_str())
                .ok_or("bilateral: rfc9421 missing effect_digest")?
                .to_string();
            Ok(CounterpartyConfirmation::Rfc9421 {
                kid,
                rfc9421: Rfc9421Confirmation {
                    signature_input,
                    signature: node_base64_decode(sig_b64),
                    alg,
                    capsule_digest,
                    effect_digest,
                },
            })
        }
        other => Err(format!("bilateral: unsupported confirmation format {:?}", other)),
    }
}

/// Parse a `CounterpartyConfirmation` from UTF-8 JSON bytes (as embedded in a format 2 `.hvr` bundle).
pub fn parse_counterparty_confirmation_bytes(bytes: &[u8]) -> Result<CounterpartyConfirmation, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "bilateral: confirmation bytes are not UTF-8".to_string())?;
    let json = parse(text)?;
    parse_counterparty_confirmation_json(&json)
}

/// Canonical JSON bytes signed by a bilateral COSE_Sign1 counterparty confirmation.
pub fn bilateral_confirmation_payload_bytes(capsule_digest: &str, effect_digest: &str) -> Vec<u8> {
    let obj = OJson::Obj(vec![
        ("capsule_digest".into(), OJson::Str(capsule_digest.into())),
        ("effect_digest".into(), OJson::Str(effect_digest.into())),
        ("type".into(), OJson::Str(BILATERAL_CONFIRMATION_TYPE.into())),
    ]);
    obj.canonical().into_bytes()
}

/// Extract `(capsule_digest, effect_digest, has_wire_observation)` from a parsed CBOR capsule.
pub fn capsule_digests_for_bilateral(capsule: Option<&Value>) -> (Option<String>, Option<String>, bool) {
    let Some(c) = capsule else {
        return (None, None, false);
    };
    let capsule_digest = match prop(Some(c), "capsule_id") {
        Some(Value::Text(s)) if is_digest_str(s) => Some(s.clone()),
        _ => None,
    };
    let effect = prop(Some(c), "effect");
    let effect_confirmed = matches!(prop(effect, "status"), Some(Value::Text(t)) if t == "confirmed");
    let effect_digest = if effect_confirmed {
        match prop(effect, "response_digest") {
            Some(Value::Text(s)) if is_digest_str(s) => Some(s.clone()),
            _ => None,
        }
    } else {
        None
    };
    let has_request = matches!(prop(Some(c), "request_digest"), Some(Value::Text(s)) if is_digest_str(s));
    let has_wire = capsule_digest.is_some() && effect_digest.is_some() && has_request;
    (capsule_digest, effect_digest, has_wire)
}

/// Verify a bilateral counterparty confirmation against `(expected_capsule_digest, expected_effect_digest)`
/// and trusted counterparty public keys. A mismatch or untrusted key returns an invalid W0 result.
pub fn verify_counterparty_confirmation(
    confirmation: &CounterpartyConfirmation,
    expected_capsule_digest: &str,
    expected_effect_digest: &str,
    trusted_keys: &HashMap<String, (PubKey, f64)>,
) -> BilateralVerificationResult {
    let fail = |detail: String| BilateralVerificationResult {
        valid: false,
        level: "W0",
        counterparty_kid: Some(confirmation.kid().to_string()),
        capsule_digest: Some(expected_capsule_digest.to_string()),
        effect_digest: Some(expected_effect_digest.to_string()),
        detail,
    };
    if !is_digest_str(expected_capsule_digest) || !is_digest_str(expected_effect_digest) {
        return fail("expected capsule_digest and effect_digest must be valid sha256 digests".into());
    }
    let kid = confirmation.kid();
    let Some((trusted_key, trusted_alg)) = trusted_keys.get(kid) else {
        return fail(format!("counterparty key {} is not pinned in trusted counterparty keys", kid));
    };
    if !is_allowed_counterparty_alg(*trusted_alg) {
        return fail(format!("counterparty key algorithm {} is not allowed", trusted_alg));
    }

    match confirmation {
        CounterpartyConfirmation::CoseSign1 { kid, cose_sign1 } => {
            let parsed = match parse_sign1(cose_sign1) {
                Ok(p) => p,
                Err(e) => return fail(format!("bilateral verification error: {}", e)),
            };
            if parsed.kid != *kid {
                return fail(format!("COSE_Sign1 kid {} does not match confirmation kid {}", parsed.kid, kid));
            }
            if parsed.alg != *trusted_alg || !is_allowed_counterparty_alg(parsed.alg) {
                return fail(format!("COSE_Sign1 algorithm {} does not match trusted key alg {}", parsed.alg, trusted_alg));
            }
            let Some(payload) = &parsed.payload else {
                return fail("bilateral COSE_Sign1 payload is detached or missing".into());
            };
            let payload_text = match std::str::from_utf8(payload) {
                Ok(s) => s,
                Err(_) => return fail("bilateral COSE_Sign1 payload is not valid UTF-8".into()),
            };
            let decoded = match parse(payload_text) {
                Ok(v) => v,
                Err(e) => return fail(format!("bilateral COSE_Sign1 payload is not valid JSON: {}", e)),
            };
            if decoded.get("type").and_then(|x| x.as_str()) != Some(BILATERAL_CONFIRMATION_TYPE)
                || decoded.get("capsule_digest").and_then(|x| x.as_str()) != Some(expected_capsule_digest)
                || decoded.get("effect_digest").and_then(|x| x.as_str()) != Some(expected_effect_digest)
            {
                return fail("bilateral COSE_Sign1 payload digests do not match capsule_digest and effect_digest".into());
            }
            let expected_payload = bilateral_confirmation_payload_bytes(expected_capsule_digest, expected_effect_digest);
            if payload.as_slice() != expected_payload.as_slice() {
                return fail("bilateral COSE_Sign1 payload is not in canonical JSON form".into());
            }
            if verify_sign1(&parsed, trusted_key, None) != SigCheck::Valid {
                return fail("bilateral COSE_Sign1 signature does not verify".into());
            }
            BilateralVerificationResult {
                valid: true,
                level: "W2",
                counterparty_kid: Some(kid.clone()),
                capsule_digest: Some(expected_capsule_digest.to_string()),
                effect_digest: Some(expected_effect_digest.to_string()),
                detail: format!(
                    "bilateral COSE_Sign1 confirmation verified by counterparty {} (alg {})",
                    kid,
                    crate::js::number_to_string(parsed.alg)
                ),
            }
        }
        CounterpartyConfirmation::Rfc9421 { kid, rfc9421 } => {
            let Some(expected_alg) = cose_alg_for_rfc9421(&rfc9421.alg) else {
                return fail(format!("unsupported RFC 9421 algorithm {}", rfc9421.alg));
            };
            if expected_alg != *trusted_alg {
                return fail(format!("RFC 9421 algorithm {} does not match trusted key alg {}", rfc9421.alg, trusted_alg));
            }
            if rfc9421.capsule_digest != expected_capsule_digest || rfc9421.effect_digest != expected_effect_digest {
                return fail("RFC 9421 confirmation digests do not match capsule_digest and effect_digest".into());
            }
            let lines: Vec<&str> = rfc9421.signature_input.split('\n').collect();
            let want_capsule_line = format!("\"x-hivemind-capsule-digest\": {}", expected_capsule_digest);
            let want_effect_line = format!("\"x-hivemind-effect-digest\": {}", expected_effect_digest);
            let want_kid_frag = format!("keyid=\"{}\"", kid);
            let has_capsule_line = lines.iter().any(|l| *l == want_capsule_line);
            let has_effect_line = lines.iter().any(|l| *l == want_effect_line);
            let params_ok = lines.iter().find(|l| l.starts_with("\"@signature-params\": ")).is_some_and(|p| {
                p.contains("\"x-hivemind-capsule-digest\"")
                    && p.contains("\"x-hivemind-effect-digest\"")
                    && p.contains(&want_kid_frag)
            });
            if !has_capsule_line || !has_effect_line || !params_ok {
                return fail("RFC 9421 signature_input does not cover canonical capsule_digest, effect_digest, and keyid".into());
            }
            if verify_with_alg(expected_alg, trusted_key, rfc9421.signature_input.as_bytes(), &rfc9421.signature)
                != SigCheck::Valid
            {
                return fail("RFC 9421 counterparty signature does not verify".into());
            }
            BilateralVerificationResult {
                valid: true,
                level: "W2",
                counterparty_kid: Some(kid.clone()),
                capsule_digest: Some(expected_capsule_digest.to_string()),
                effect_digest: Some(expected_effect_digest.to_string()),
                detail: format!("bilateral RFC 9421 confirmation verified by counterparty {} ({})", kid, rfc9421.alg),
            }
        }
    }
}

/// Compute the confirmation level (`W0`-`W3`) from the check results and wire observation.
#[allow(clippy::too_many_arguments)]
pub fn compute_confirmation_level(
    signature_passed: bool,
    capsule_passed: bool,
    effect_binding_passed: bool,
    has_wire_observation: bool,
    bilateral_verified: bool,
    timestamp_verified: bool,
    external_anchor_verified: bool,
    any_check_failed: bool,
) -> &'static str {
    if !signature_passed || !capsule_passed {
        return "W0";
    }
    if !any_check_failed && (timestamp_verified || external_anchor_verified) {
        return "W3";
    }
    if !any_check_failed && effect_binding_passed && has_wire_observation && bilateral_verified {
        return "W2";
    }
    if effect_binding_passed && has_wire_observation {
        return "W1";
    }
    "W0"
}
