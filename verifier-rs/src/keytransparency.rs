//! Key-transparency replay over supplied events. The caller establishes the log and event provenance.
//! Key events are statements in the same log. For the three event kinds below, a kid is valid at time T iff
//! the latest event at or before T is a creation/rotation that has not
//! expired (half-open `[valid_from, valid_until)`), and no revocation applies.
//! At identical `valid_from` timestamps, `revoked` deterministically wins
//! over `created` and `rotated`.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct KeyEvent {
    pub profile: String,
    pub kind: String, // created | rotated | revoked
    pub kid: String,
    pub key_thumbprint: String,
    pub issuer: String,
    pub valid_from: i64,
    #[serde(default)]
    pub valid_until: Option<i64>,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Deterministic tie-breaking priority at identical `valid_from` timestamps:
/// `created` / `rotated` are applied before `revoked`, so `revoked` always wins.
fn kind_tie_rank(kind: &str) -> u8 {
    match kind {
        "created" => 0,
        "rotated" => 1,
        "revoked" => 2,
        _ => 3,
    }
}

/// Was `kid` a valid signing key at `at_seconds` (registration time)?
/// Uses half-open validity windows `[valid_from, valid_until)` and safe `i128` comparisons.
pub fn key_valid_at(events: &[KeyEvent], kid: &str, at_seconds: i64) -> bool {
    let at = i128::from(at_seconds);
    let mut relevant: Vec<&KeyEvent> = events
        .iter()
        .filter(|e| e.kid == kid && e.profile == "urn:hivemind:receipts:key-event:1")
        .collect();
    relevant.sort_by_key(|e| (i128::from(e.valid_from), kind_tie_rank(&e.kind)));
    let mut valid = false;
    for e in relevant {
        if i128::from(e.valid_from) > at {
            break;
        }
        match e.kind.as_str() {
            "created" | "rotated" => valid = true,
            "revoked" => valid = false,
            _ => {}
        }
        if let Some(until) = e.valid_until {
            if at >= i128::from(until) {
                valid = false;
            }
        }
    }
    valid
}

/// Parse a key-event payload from deterministic CBOR (string-keyed map),
/// using this crate's strict decoder, rejecting out-of-range integers instead
/// of silently truncating `i128` to `i64`.
pub fn key_event_from_cbor(payload: &[u8]) -> Result<KeyEvent, String> {
    use crate::cbor::{Key, Value};
    let value = crate::cbor::decode(payload)?;
    let map = match &value {
        Value::Map(m) => m,
        _ => return Err("key event payload is not a map".into()),
    };
    let get_str = |k: &str| -> Option<String> { map.get(&Key::Text(k.to_string())).and_then(Value::as_text).map(str::to_string) };
    let get_i64 = |k: &str| -> Result<Option<i64>, String> {
        match map.get(&Key::Text(k.to_string())) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let raw = v.as_int().ok_or_else(|| format!("{k} is not an integer"))?;
                let bounded = i64::try_from(raw).map_err(|_| format!("{k} integer out of i64 range"))?;
                Ok(Some(bounded))
            }
        }
    };
    Ok(KeyEvent {
        profile: get_str("profile").ok_or("missing profile")?,
        kind: get_str("kind").ok_or("missing kind")?,
        kid: get_str("kid").ok_or("missing kid")?,
        key_thumbprint: get_str("key_thumbprint").unwrap_or_default(),
        issuer: get_str("issuer").unwrap_or_default(),
        valid_from: get_i64("valid_from")?.ok_or("missing valid_from")?,
        valid_until: get_i64("valid_until")?,
        supersedes: get_str("supersedes"),
        reason: get_str("reason"),
    })
}
