//! The receipt bundle (.hvr format 2), as in `cli/src/core/bundle.ts`: a deterministic CBOR map holding the statement.
//! Optional fields carry the shard checkpoint, anchor inclusion proof, anchor checkpoint, consistency steps
//! to newer anchor checkpoints, an RFC 3161 token and a counterparty confirmation. A format 1 file is the bare statement.
use crate::cbor::{decode, entries_in_order, Key, Value};
use crate::js::{cbor_string, is_safe_integer, key_string, number_to_string};
use crate::merkle::{ConsistencyProof, InclusionProof};

pub const BUNDLE_FORMAT: i128 = 2;
const KEYS: [&str; 8] = [
    "v",
    "statement",
    "shard_checkpoint",
    "anchor_inclusion",
    "anchor_checkpoint",
    "anchor_consistency",
    "timestamp_token",
    "counterparty_confirmation",
];

#[derive(Clone, Debug)]
pub struct AnchorStep {
    pub checkpoint: String,
    pub proof: ConsistencyProof,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub statement: Vec<u8>,
    pub shard_checkpoint: Option<String>,
    pub anchor_inclusion: Option<InclusionProof>,
    pub anchor_checkpoint: Option<String>,
    pub anchor_consistency: Vec<AnchorStep>,
    pub timestamp_token: Option<Vec<u8>>,
    pub counterparty_confirmation: Option<Vec<u8>>,
}

fn uint(v: Option<&Value>, what: &str) -> Result<f64, String> {
    match v {
        Some(Value::Int(i)) if *i >= 0 && is_safe_integer(*i as f64) => Ok(*i as f64),
        _ => Err(format!("bundle {} is not an unsigned integer", what)),
    }
}

fn bytes_list(v: Option<&Value>, what: &str) -> Result<Vec<Vec<u8>>, String> {
    let Some(Value::Array(items)) = v else {
        return Err(format!("bundle {} is not an array of hashes", what));
    };
    items
        .iter()
        .map(|h| match h {
            Value::Bytes(b) if b.len() == 32 => Ok(b.clone()),
            _ => Err(format!("bundle {} holds a value that is not a 32-byte hash", what)),
        })
        .collect()
}

fn text(v: Option<&Value>, what: &str) -> Result<String, String> {
    match v {
        Some(Value::Text(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(format!("bundle {} is not a non-empty text string", what)),
    }
}

pub fn decode_bundle(bytes: &[u8]) -> Result<Bundle, String> {
    let Value::Map(m) = decode(bytes)? else {
        return Err("bundle is not a CBOR map".into());
    };
    for (k, _) in entries_in_order(&m) {
        if !matches!(k, Key::Text(t) if KEYS.contains(&t.as_str())) {
            return Err(format!("bundle carries unknown key {}", key_string(k)));
        }
    }
    let get = |k: &str| m.get(&Key::Text(k.to_string()));
    if !matches!(get("v"), Some(Value::Int(BUNDLE_FORMAT))) {
        return Err(format!("bundle format {} is not {}", cbor_string(get("v"), false), BUNDLE_FORMAT));
    }
    let statement = match get("statement") {
        Some(Value::Bytes(b)) if !b.is_empty() => b.clone(),
        _ => return Err("bundle lacks the statement".into()),
    };
    let shard_checkpoint = match get("shard_checkpoint") {
        Some(v) => Some(text(Some(v), "shard_checkpoint")?),
        None => None,
    };
    let anchor_inclusion = match get("anchor_inclusion") {
        None => None,
        Some(Value::Array(a)) if a.len() == 3 => {
            let tree_size = uint(a.first(), "anchor tree size")?;
            let leaf_index = uint(a.get(1), "anchor leaf index")?;
            if tree_size < 1.0 || leaf_index >= tree_size {
                return Err("bundle anchor leaf index is not below its tree size".into());
            }
            Some(InclusionProof { tree_size, leaf_index, hashes: bytes_list(a.get(2), "anchor inclusion path")? })
        }
        Some(_) => return Err("bundle anchor_inclusion is not [tree_size, leaf_index, path]".into()),
    };
    let anchor_checkpoint = match get("anchor_checkpoint") {
        Some(v) => Some(text(Some(v), "anchor_checkpoint")?),
        None => None,
    };
    let mut anchor_consistency = Vec::new();
    if let Some(steps) = get("anchor_consistency") {
        let Value::Array(steps) = steps else {
            return Err("bundle anchor_consistency is not a non-empty array".into());
        };
        if steps.is_empty() {
            return Err("bundle anchor_consistency is not a non-empty array".into());
        }
        for s in steps {
            let Value::Array(s) = s else {
                return Err("bundle anchor_consistency step is not [checkpoint, proof]".into());
            };
            if s.len() != 2 {
                return Err("bundle anchor_consistency step is not [checkpoint, proof]".into());
            }
            let p = match &s[1] {
                Value::Array(p) if p.len() == 3 => p,
                _ => return Err("bundle consistency proof is not [first_size, second_size, path]".into()),
            };
            let checkpoint = text(s.first(), "anchor_consistency checkpoint")?;
            let first_size = uint(p.first(), "consistency first size")?;
            let second_size = uint(p.get(1), "consistency second size")?;
            let hashes = bytes_list(p.get(2), "consistency path")?;
            anchor_consistency.push(AnchorStep { checkpoint, proof: ConsistencyProof { first_size, second_size, hashes } });
        }
    }
    let timestamp_token = match get("timestamp_token") {
        None => None,
        Some(Value::Bytes(t)) if !t.is_empty() => Some(t.clone()),
        Some(_) => return Err("bundle timestamp_token is not a byte string".into()),
    };
    let counterparty_confirmation = match get("counterparty_confirmation") {
        None => None,
        Some(Value::Bytes(c)) if !c.is_empty() => Some(c.clone()),
        Some(_) => return Err("bundle counterparty_confirmation is not a byte string".into()),
    };
    Ok(Bundle {
        statement,
        shard_checkpoint,
        anchor_inclusion,
        anchor_checkpoint,
        anchor_consistency,
        timestamp_token,
        counterparty_confirmation,
    })
}

/// `newerBundleVersion`: the format of a bundle newer than this verifier reads, if it is one.
pub fn newer_bundle_version(bytes: &[u8]) -> Option<f64> {
    let Ok(Value::Map(m)) = decode(bytes) else { return None };
    match m.get(&Key::Text("v".into())) {
        Some(Value::Int(v)) if is_safe_integer(*v as f64) && *v > BUNDLE_FORMAT => Some(*v as f64),
        _ => None,
    }
}

/// `decodeBundleAnyFormat`: format 1 (a COSE_Sign1, tagged or not) or format 2.
pub fn decode_bundle_any_format(bytes: &[u8]) -> Result<(u8, Bundle), String> {
    let top = decode(bytes)?;
    match top {
        Value::Tag(tag, _) if tag != 18 => Err(format!(".hvr format 1 must be a COSE_Sign1 (tag 18), got tag {}", number_to_string(tag as f64))),
        Value::Tag(..) | Value::Array(_) => Ok((
            1,
            Bundle {
                statement: bytes.to_vec(),
                shard_checkpoint: None,
                anchor_inclusion: None,
                anchor_checkpoint: None,
                anchor_consistency: Vec::new(),
                timestamp_token: None,
                counterparty_confirmation: None,
            },
        )),
        _ => Ok((2, decode_bundle(bytes)?)),
    }
}
