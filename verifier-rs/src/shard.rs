//! Log origins and anchor entries, as in `cli/src/core/shard.ts`. An anchor log is `host/log/region/generation`. A shard log
//! is its anchor followed by `/shard/id`. The anchor log holds, for each shard checkpoint, an entry made of the
//! three checkpoint lines (origin, tree size, root hash).
use crate::cbor::{Key, Value};
use crate::cose::{parse_sign1, ALG_EDDSA, LABEL_CONTENT_TYPE, LABEL_CWT_CLAIMS};
use crate::js::{cbor_number, cbor_string_or_empty, is_safe_integer, json_quote};
use crate::merkle::leaf_hash;
use crate::note::{decode_base64_strict, parse_tree_size};
use crate::ojson::{parse as parse_ojson, OJson};

pub const CONTENT_TYPE_KEY_EVENT: &str = "application/vnd.hivemind.receipts.key-event+json";
pub const KEY_EVENT_PAYLOAD_TYPE: &str = "hivemind-receipts-key-event/v1";

#[derive(Clone, Debug, PartialEq)]
pub struct LogOrigin {
    pub origin: String,
    /// The anchor origin: the origin itself for an anchor log.
    pub anchor: String,
    pub host: String,
    pub region: String,
    pub generation: u32,
    /// The shard id for a shard log, `None` for an anchor log.
    pub shard_id: Option<String>,
}

impl LogOrigin {
    pub fn is_shard(&self) -> bool {
        self.shard_id.is_some()
    }
}

fn is_label(l: &str) -> bool {
    let b = l.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 63
        && alnum(&b[0])
        && alnum(&b[b.len() - 1])
        && b.iter().all(|c| alnum(c) || *c == b'-')
}

/// `HOST_RE`: a lowercase DNS name of two labels or more, 253 characters at most.
pub fn is_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.split('.').count() >= 2 && h.split('.').all(is_label)
}

fn is_region(r: &str) -> bool {
    let b = r.as_bytes();
    (2..=16).contains(&b.len())
        && b[..2].iter().all(|c| c.is_ascii_lowercase())
        && b[2..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn is_generation(g: &str) -> bool {
    let b = g.as_bytes();
    (1..=9).contains(&b.len()) && (b'1'..=b'9').contains(&b[0]) && b.iter().all(|c| c.is_ascii_digit())
}

fn is_shard_id(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn parse_log_origin(origin: &str) -> Result<LogOrigin, String> {
    let parts: Vec<&str> = origin.split('/').collect();
    if parts.len() != 4 && parts.len() != 6 {
        return Err(format!("log origin {} has {} parts", json_quote(origin), parts.len()));
    }
    let (host, log_word, region, generation) = (parts[0], parts[1], parts[2], parts[3]);
    if !is_host(host) {
        return Err(format!("log origin host {} is not a lowercase DNS name", json_quote(host)));
    }
    if log_word != "log" {
        return Err(format!("log origin {} does not continue with /log/", json_quote(origin)));
    }
    if !is_region(region) {
        return Err(format!("log origin region {} is not 2 to 16 lowercase letters and digits", json_quote(region)));
    }
    if !is_generation(generation) {
        return Err(format!("log origin generation {} is not a positive decimal", json_quote(generation)));
    }
    let anchor = format!("{}/log/{}/{}", host, region, generation);
    let mut parsed = LogOrigin {
        origin: anchor.clone(),
        anchor,
        host: host.to_string(),
        region: region.to_string(),
        generation: generation.parse().unwrap_or(0),
        shard_id: None,
    };
    if parts.len() == 4 {
        return Ok(parsed);
    }
    if parts[4] != "shard" {
        return Err(format!("log origin {} does not continue with /shard/", json_quote(origin)));
    }
    if !is_shard_id(parts[5]) {
        return Err(format!("shard id {} is not 16 to 64 lowercase letters and digits", json_quote(parts[5])));
    }
    parsed.origin = origin.to_string();
    parsed.shard_id = Some(parts[5].to_string());
    Ok(parsed)
}

pub fn is_shard_of(shard: &str, anchor: &str) -> bool {
    matches!(parse_log_origin(shard), Ok(p) if p.is_shard() && p.anchor == anchor)
}

#[derive(Clone, Debug, PartialEq)]
pub struct AnchorEntry {
    pub origin: String,
    pub tree_size: u64,
    pub root: Vec<u8>,
    pub body: String,
}

/// `parseAnchorEntry` reads exactly three LF-terminated lines with a shard origin, tree size and 32-byte root.
pub fn parse_anchor_entry(bytes: &[u8]) -> Result<AnchorEntry, String> {
    let body = std::str::from_utf8(bytes).map_err(|_| "anchor entry is not valid UTF-8".to_string())?;
    let Some(text) = body.strip_suffix('\n') else {
        return Err("anchor entry does not end with a newline".into());
    };
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() != 3 {
        return Err(format!("anchor entry has {} lines, expected the 3 checkpoint lines", lines.len()));
    }
    let parsed = parse_log_origin(lines[0])?;
    if !parsed.is_shard() {
        return Err(format!("anchor entry origin {} is not a shard origin", json_quote(lines[0])));
    }
    let tree_size = parse_tree_size(lines[1], "anchor entry tree size")?;
    let root = decode_base64_strict(lines[2], "anchor entry root")?;
    if root.len() != 32 {
        return Err(format!("anchor entry root is {} bytes, expected 32", root.len()));
    }
    Ok(AnchorEntry { origin: lines[0].to_string(), tree_size, root, body: body.to_string() })
}

/// `anchorEntryFromShardCheckpoint`: the entry the anchor log holds for a shard checkpoint, its text up to the
/// last empty line.
pub fn anchor_entry_from_shard_checkpoint(checkpoint: &str) -> Result<Vec<u8>, String> {
    let sep = checkpoint.rfind("\n\n").ok_or("shard checkpoint has no signature block")?;
    let bytes = checkpoint.as_bytes()[..sep + 1].to_vec();
    parse_anchor_entry(&bytes)?;
    Ok(bytes)
}

pub fn anchor_entry_leaf_hash(entry: &[u8]) -> Vec<u8> {
    leaf_hash(entry)
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyEventAnchorEntry {
    pub signer_kid: String,
    pub anchor_origin: String,
    pub kid: String,
    pub effective_at: f64,
    pub event: String,
    pub role: String,
    pub region: String,
    pub payload: OJson,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AnyAnchorEntry {
    ShardCheckpoint(AnchorEntry),
    KeyEvent(KeyEventAnchorEntry),
}

/// `isKeyEventAnchorEntry`: true when the entry starts with CBOR tag 18 (`0xd2`).
pub fn is_key_event_anchor_entry(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0xd2)
}

/// `parseKeyEventAnchorEntry` checks the key-event fields and claims. Signature verification is separate.
pub fn parse_key_event_anchor_entry(bytes: &[u8]) -> Result<KeyEventAnchorEntry, String> {
    if !is_key_event_anchor_entry(bytes) {
        return Err("key-event anchor entry does not start with CBOR tag 18 (0xd2)".into());
    }
    let sign1 = parse_sign1(bytes)?;
    if sign1.alg != ALG_EDDSA {
        return Err(format!("key-event anchor entry alg {} is not EdDSA (-8)", sign1.alg));
    }
    let ct = match sign1.protected.get(&Key::Int(LABEL_CONTENT_TYPE)) {
        Some(Value::Text(s)) => s.as_str(),
        _ => "",
    };
    if ct != CONTENT_TYPE_KEY_EVENT {
        return Err(format!(
            "key-event anchor entry content-type {} is not {}",
            json_quote(ct),
            CONTENT_TYPE_KEY_EVENT
        ));
    }
    if sign1.kid.is_empty() {
        return Err("key-event anchor entry has no signer kid".into());
    }
    if !sign1.unprotected.is_empty() {
        return Err("key-event anchor entry unprotected header is not empty".into());
    }
    let Some(Value::Map(cwt)) = sign1.protected.get(&Key::Int(LABEL_CWT_CLAIMS)) else {
        return Err("key-event anchor entry has no CWT claims".into());
    };
    let cwt_iss = cbor_string_or_empty(cwt.get(&Key::Int(1)), false);
    let cwt_sub = cbor_string_or_empty(cwt.get(&Key::Int(2)), false);
    let cwt_iat = cbor_number(cwt.get(&Key::Int(6)), false);
    let anchor_parsed = parse_log_origin(&cwt_iss)?;
    if anchor_parsed.is_shard() {
        return Err(format!("key-event anchor entry iss {} is not an anchor origin", json_quote(&cwt_iss)));
    }
    if !is_safe_integer(cwt_iat) || cwt_iat < 0.0 {
        return Err("key-event anchor entry CWT iat is not whole seconds since the epoch".into());
    }
    let Some(payload_bytes) = &sign1.payload else {
        return Err("key-event anchor entry has no payload".into());
    };
    let payload_text = std::str::from_utf8(payload_bytes)
        .map_err(|_| "key-event anchor entry payload is not valid UTF-8".to_string())?;
    let payload = parse_ojson(payload_text)
        .map_err(|_| "key-event anchor entry payload is not valid JSON".to_string())?;
    if !payload.is_object() {
        return Err("key-event anchor entry payload is not a JSON object".into());
    }
    if payload.canonical() != payload_text {
        return Err("key-event anchor entry payload is not canonical JSON".into());
    }
    if payload.get("type").and_then(|v| v.as_str()) != Some(KEY_EVENT_PAYLOAD_TYPE) {
        return Err(format!("key-event anchor entry payload type is not {}", KEY_EVENT_PAYLOAD_TYPE));
    }
    let event = payload.get("event").and_then(|v| v.as_str()).unwrap_or("");
    if event != "activated" && event != "revoked" {
        return Err(format!("key-event anchor entry event {} is not activated or revoked", json_quote(event)));
    }
    if payload.get("anchor_origin").and_then(|v| v.as_str()) != Some(cwt_iss.as_str()) {
        return Err("key-event anchor entry anchor_origin does not match CWT iss".into());
    }
    let kid = payload.get("kid").and_then(|v| v.as_str()).unwrap_or("");
    if kid.is_empty() || kid != cwt_sub {
        return Err("key-event anchor entry kid does not match CWT sub".into());
    }
    let role = payload.get("role").and_then(|v| v.as_str()).unwrap_or("");
    if role != "log" && role != "issuer" && role != "witness" {
        return Err(format!("key-event anchor entry role {} is not log, issuer or witness", json_quote(role)));
    }
    if payload.get("region").and_then(|v| v.as_str()) != Some(anchor_parsed.region.as_str()) {
        return Err("key-event anchor entry region does not match anchor_origin".into());
    }
    if payload.get("effective_at").and_then(|v| v.as_num()) != Some(cwt_iat) {
        return Err("key-event anchor entry effective_at does not match CWT iat".into());
    }
    if event == "activated" {
        if payload.get("public_key").and_then(|v| v.as_str()).is_none_or(|s| s.is_empty()) {
            return Err("activated key-event anchor entry lacks public_key".into());
        }
        if payload.get("valid_from").and_then(|v| v.as_num()).is_none_or(|n| !is_safe_integer(n) || n < 0.0) {
            return Err("activated key-event anchor entry lacks valid_from".into());
        }
    } else if payload.get("reason").and_then(|v| v.as_str()).is_none_or(|s| s.is_empty()) {
        return Err("revoked key-event anchor entry lacks reason".into());
    }
    Ok(KeyEventAnchorEntry {
        signer_kid: sign1.kid,
        anchor_origin: cwt_iss,
        kid: cwt_sub,
        effective_at: cwt_iat,
        event: event.to_string(),
        role: role.to_string(),
        region: anchor_parsed.region,
        payload,
        bytes: bytes.to_vec(),
    })
}

/// `parseAnyAnchorEntry`: a key-event statement when it begins with `0xd2`, or a shard checkpoint body otherwise.
pub fn parse_any_anchor_entry(bytes: &[u8]) -> Result<AnyAnchorEntry, String> {
    if is_key_event_anchor_entry(bytes) {
        return parse_key_event_anchor_entry(bytes).map(AnyAnchorEntry::KeyEvent);
    }
    parse_anchor_entry(bytes).map(AnyAnchorEntry::ShardCheckpoint)
}
