//! SD-JWT (RFC 9901) verification for the JSON view of a receipt, tested against the TypeScript fixture.
//! Verify the issuer JWS (ES256), hash the disclosures and match them to the `_sd` digest list
//! with sha-256. Decoy and unrevealed digests
//! stay undisclosed. Reserved claim names, duplicate `_sd` digests, missing
//! trailing `~`, and non-string salts are rejected.

use std::collections::HashSet;
use base64::Engine;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

fn b64u(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64u_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .map_err(|e| e.to_string())
}

pub struct SdJwtVerdict {
    pub valid: bool,
    pub claims: Map<String, Value>,
    pub undisclosed: usize,
    pub detail: String,
}

fn fail(detail: &str) -> SdJwtVerdict {
    SdJwtVerdict { valid: false, claims: Map::new(), undisclosed: 0, detail: detail.into() }
}

/// Verify an SD-JWT presentation against the issuer's P-256 public key
/// (65-byte uncompressed point in the TypeScript fixture).
pub fn verify_sd_jwt(presented: &str, issuer_pub_uncompressed: &[u8]) -> SdJwtVerdict {
    // RFC 9901 Section 4: compact serialization without KB-JWT must end with '~'.
    let Some(without_trailing) = presented.strip_suffix('~') else {
        return fail("SD-JWT presentation missing trailing '~'");
    };
    let mut parts = without_trailing.split('~');
    let jws = match parts.next() {
        Some(j) if !j.is_empty() => j,
        _ => return fail("empty presentation"),
    };
    let mut disclosures: Vec<&str> = Vec::new();
    for part in parts {
        if part.is_empty() {
            return fail("empty disclosure segment in SD-JWT presentation");
        }
        disclosures.push(part);
    }
    let jws_parts: Vec<&str> = jws.split('.').collect();
    if jws_parts.len() != 3 {
        return fail("bad JWS");
    }
    let (header_b64, payload_b64, sig_b64) = (jws_parts[0], jws_parts[1], jws_parts[2]);
    let header_json = match b64u_decode(header_b64).and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    if header_json.get("alg").and_then(Value::as_str) != Some("ES256") {
        return fail("bad alg");
    }
    let vk = match VerifyingKey::from_sec1_bytes(issuer_pub_uncompressed) {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    let sig_bytes = match b64u_decode(sig_b64) {
        Ok(b) => b,
        Err(e) => return fail(&e),
    };
    let sig = match Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    let signing_input = format!("{header_b64}.{payload_b64}");
    if vk.verify(signing_input.as_bytes(), &sig).is_err() {
        return fail("issuer signature does not verify");
    }
    let payload: Value = match b64u_decode(payload_b64).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let sd: Vec<String> = match payload.get("_sd") {
        None => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            let mut seen_sd = HashSet::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return fail("_sd contains non-string digest");
                };
                if !seen_sd.insert(s) {
                    return fail("duplicate digest in _sd");
                }
                out.push(s.to_string());
            }
            out
        }
        Some(_) => return fail("_sd must be an array"),
    };
    if !sd.is_empty() && payload.get("_sd_alg").and_then(Value::as_str) != Some("sha-256") {
        return fail("unsupported _sd_alg");
    }
    let mut claims: Map<String, Value> = match payload {
        Value::Object(m) => m,
        _ => return fail("payload is not an object"),
    };
    claims.remove("_sd");
    claims.remove("_sd_alg");
    let mut seen_disclosures: HashSet<&str> = HashSet::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut revealed = 0usize;
    for d in &disclosures {
        if !seen_disclosures.insert(*d) {
            return fail("duplicate disclosure in presentation");
        }
        let digest = b64u(&Sha256::digest(d.as_bytes()));
        if !sd.iter().any(|x| x == &digest) {
            return fail("disclosure digest not in _sd");
        }
        let decoded: Value = match b64u_decode(d).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
            Ok(v) => v,
            Err(e) => return fail(&e),
        };
        let arr = match decoded.as_array() {
            Some(a) if a.len() == 3 => a,
            _ => return fail("disclosure is not a 3-element array"),
        };
        // RFC 9901 Section 4.2.1 puts the salt at element 0. Here it must be a non-empty string.
        match arr[0].as_str() {
            Some(salt) if !salt.is_empty() => {}
            _ => return fail("disclosure salt is not a non-empty string"),
        }
        let name = match arr[1].as_str() {
            Some(n) => n,
            None => return fail("disclosure name is not a string"),
        };
        if matches!(name, "_sd" | "_sd_alg" | "..." | "__proto__" | "constructor" | "prototype") {
            return fail("reserved claim name in disclosure");
        }
        if !seen_names.insert(name.to_string()) || claims.contains_key(name) {
            return fail("disclosure claim name collides with existing claim");
        }
        claims.insert(name.to_string(), arr[2].clone());
        revealed += 1;
    }
    SdJwtVerdict {
        valid: true,
        undisclosed: sd.len().saturating_sub(revealed),
        claims,
        detail: "SD-JWT verified".into(),
    }
}
