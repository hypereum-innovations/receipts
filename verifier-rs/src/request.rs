//! One JSON request for each thing the verifier checks, read the same way by the WebAssembly build, the native
//! command line (`hivemind-receipts-verify batch-jsonl`) and the TypeScript verifier. A differential test, which
//! is not published, compares the results of the three implementations on the same inputs.
//!
//! ```text
//! {
//!   "trust": <trust file, version 1 or 2>,
//!   "trust_roots": ["<COSE_Key, base64url>", ...],                    optional: roots pinned for a version 2 file
//!   one of
//!     "bundle": "<.hvr bytes, base64>"                                 verifyBundle
//!     "statement": "<COSE_Sign1, base64>"                              verifyReceiptBundle
//!     "entry": {"entry": "<base64>", "inclusion": <proof>, "checkpoint": "<text>"}     verifyLogEntry
//!   and, as each needs them:
//!   "checkpoint": "<text>",
//!   "detached_payload": "<base64>",
//!   "disclosure": <any JSON value>,
//!   "consistency_chain": {"root_at_receipt": "<base64>", "proof": {"first_size", "second_size", "hashes"}},
//!   "batch": {"capsule": "<base64>", "proof": <proof>},
//!   "anchor": {"inclusion": <proof>, "checkpoint": "<text>", "consistency": [{"checkpoint", "proof": {...}}]},
//!   "run_id_material": "<base64>",
//!   "unreachable": {"checkpoint": {"host", "at"}, "anchor": {"host", "at"}}
//! }
//! ```
//!
//! A proof is `{"treeSize", "leafIndex", "hashes": ["<base64>", ...]}`. The payload and proof fields marked
//! base64 use the standard alphabet with padding. Trust roots use base64url. The answer is the report,
//! or `{"error": "..."}` when the request does not read or the verifier refused it (the TS core threw).
use crate::bilateral::{
    counterparty_key_from_cose, parse_counterparty_confirmation_bytes, parse_counterparty_confirmation_json,
    verify_counterparty_confirmation, CounterpartyConfirmation,
};
use crate::bundle::AnchorStep;
use crate::cose::PubKey;
use crate::equivocation::{verify_equivocation, EquivocationReport};
use crate::merkle::{ConsistencyProof, InclusionProof};
use crate::note::decode_base64_strict;
use crate::ojson::{parse, OJson};
use crate::rfc3161::parse_tsa_certs_pem_or_b64;
use crate::trust::{trust_from_value, trust_root_key_from_cose, TrustRoots};
use crate::verify::{verify_bundle, verify_log_entry, verify_receipt_bundle, AnchorInput, BundleOptions, Fetch, Report, VerifyInput};
use std::collections::HashMap;

fn text<'a>(v: Option<&'a OJson>, what: &str) -> Result<&'a str, String> {
    match v {
        Some(OJson::Str(s)) => Ok(s),
        _ => Err(format!("{} is not text", what)),
    }
}

fn number(v: Option<&OJson>, what: &str) -> Result<f64, String> {
    match v {
        Some(OJson::Num(n)) => Ok(*n),
        _ => Err(format!("{} is not a number", what)),
    }
}

fn bytes(v: Option<&OJson>, what: &str) -> Result<Vec<u8>, String> {
    decode_base64_strict(text(v, what)?, what)
}

fn hashes(v: Option<&OJson>, what: &str) -> Result<Vec<Vec<u8>>, String> {
    let Some(OJson::Arr(items)) = v else {
        return Err(format!("{} is not an array", what));
    };
    items.iter().enumerate().map(|(i, h)| bytes(Some(h), &format!("{} {}", what, i))).collect()
}

/// `{"treeSize", "leafIndex", "hashes"}`.
pub fn inclusion_proof(v: Option<&OJson>, what: &str) -> Result<InclusionProof, String> {
    let Some(p @ OJson::Obj(_)) = v else {
        return Err(format!("{} is not a proof {{treeSize, leafIndex, hashes}}", what));
    };
    Ok(InclusionProof {
        tree_size: number(p.get("treeSize"), &format!("{} treeSize", what))?,
        leaf_index: number(p.get("leafIndex"), &format!("{} leafIndex", what))?,
        hashes: hashes(p.get("hashes"), &format!("{} hash", what))?,
    })
}

/// `{"first_size", "second_size", "hashes"}` (also accepts camelCase `firstSize`/`secondSize`).
pub fn consistency_proof(v: Option<&OJson>, what: &str) -> Result<ConsistencyProof, String> {
    let Some(p @ OJson::Obj(_)) = v else {
        return Err(format!("{} is not a proof {{first_size, second_size, hashes}}", what));
    };
    let first = p.get("first_size").or_else(|| p.get("firstSize"));
    let second = p.get("second_size").or_else(|| p.get("secondSize"));
    Ok(ConsistencyProof {
        first_size: number(first, &format!("{} first_size", what))?,
        second_size: number(second, &format!("{} second_size", what))?,
        hashes: hashes(p.get("hashes"), &format!("{} hash", what))?,
    })
}

fn parse_trusted_tsa_certs(req: &OJson) -> Result<Vec<Vec<u8>>, String> {
    let field = req.get("trusted_tsa_certs").or_else(|| req.get("trusted_tsa_cert_pems"));
    match field {
        None | Some(OJson::Null) => Ok(Vec::new()),
        Some(OJson::Arr(items)) => {
            let mut entries = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                entries.push(text(Some(item), &format!("trusted_tsa_certs {}", i))?.to_string());
            }
            parse_tsa_certs_pem_or_b64(&entries)
        }
        Some(_) => Err("trusted_tsa_certs is not an array".into()),
    }
}

fn parse_counterparty_keys_val(val: Option<&OJson>) -> Result<HashMap<String, (PubKey, f64)>, String> {
    let mut out = HashMap::new();
    match val {
        None | Some(OJson::Null) => Ok(out),
        Some(OJson::Arr(items)) => {
            for (i, item) in items.iter().enumerate() {
                match item {
                    OJson::Str(b64u) => {
                        let (kid, pk, alg) = counterparty_key_from_cose(b64u, None)?;
                        out.insert(kid, (pk, alg));
                    }
                    OJson::Obj(_) => {
                        let kid_override = item.get("kid").and_then(|v| v.as_str());
                        let cose_b64u = item
                            .get("cose_key")
                            .or_else(|| item.get("coseKey"))
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| format!("counterparty_keys {} missing cose_key", i))?;
                        let (kid, pk, alg) = counterparty_key_from_cose(cose_b64u, kid_override)?;
                        out.insert(kid, (pk, alg));
                    }
                    _ => return Err(format!("counterparty_keys {} must be an object or base64url COSE_Key", i)),
                }
            }
            Ok(out)
        }
        Some(OJson::Obj(entries)) => {
            for (k, v) in entries {
                let cose_b64u = text(Some(v), &format!("counterparty_keys {}", k))?;
                let (kid, pk, alg) = counterparty_key_from_cose(cose_b64u, Some(k))?;
                out.insert(kid, (pk, alg));
            }
            Ok(out)
        }
        Some(_) => Err("counterparty_keys must be an array or object".into()),
    }
}

fn parse_optional_counterparty_confirmation(req: &OJson) -> Result<Option<CounterpartyConfirmation>, String> {
    match req.get("counterparty_confirmation") {
        None | Some(OJson::Null) => Ok(None),
        Some(OJson::Str(b64)) => {
            let raw = decode_base64_strict(b64, "counterparty_confirmation")?;
            parse_counterparty_confirmation_bytes(&raw).map(Some)
        }
        Some(obj @ OJson::Obj(_)) => parse_counterparty_confirmation_json(obj).map(Some),
        Some(_) => Err("counterparty_confirmation must be a JSON object or base64 bytes".into()),
    }
}

fn fetch(v: Option<&OJson>, what: &str) -> Result<Option<Fetch>, String> {
    match v {
        None => Ok(None),
        Some(f @ OJson::Obj(_)) => Ok(Some(Fetch {
            host: text(f.get("host"), &format!("{} host", what))?.to_string(),
            at: number(f.get("at"), &format!("{} at", what))?,
        })),
        Some(_) => Err(format!("{} is not {{host, at}}", what)),
    }
}

fn optional_bytes(req: &OJson, key: &str) -> Result<Option<Vec<u8>>, String> {
    match req.get(key) {
        None => Ok(None),
        some => bytes(some, key).map(Some),
    }
}

fn optional_text(req: &OJson, key: &str) -> Result<Option<String>, String> {
    match req.get(key) {
        None => Ok(None),
        some => text(some, key).map(|s| Some(s.to_string())),
    }
}

/// Trust root public keys built into this verifier (currently
/// kid `qpAy5rqJnQEUfdiNkKq62Ux8owjuYsoV_2TpZFZrR50`), as base64url COSE_Keys.
pub const BUILT_IN_TRUST_ROOTS: &[&str] = &[
    "pQEBAlgrcXBBeTVycUpuUUVVZmRpTmtLcTYyVXg4b3dqdVlzb1ZfMlRwWkZaclI1MAMnIAYhWCBqh_nlRuPLIkletp9o-ZlfREalGhFatZ4zbcfGGZklXA",
];

/// The trust roots a request names: its trust file, read with the built-in and caller-pinned roots.
pub fn request_trust(req: &OJson) -> Result<TrustRoots, String> {
    let mut roots = BUILT_IN_TRUST_ROOTS
        .iter()
        .map(|b64u| trust_root_key_from_cose(b64u))
        .collect::<Result<Vec<_>, String>>()?;
    match req.get("trust_roots") {
        None => {}
        Some(OJson::Arr(items)) => {
            for (i, r) in items.iter().enumerate() {
                roots.push(trust_root_key_from_cose(text(Some(r), &format!("trust_roots {}", i))?)?);
            }
        }
        Some(_) => return Err("trust_roots is not an array".into()),
    }
    let Some(trust) = req.get("trust") else {
        return Err("the request has no trust file".into());
    };
    trust_from_value(trust, &roots)
}

/// Run one request. `Err` when the request does not read, or the verifier refused the input (the TS core threw).
pub fn run_request(req: &OJson) -> Result<Report, String> {
    if !matches!(req, OJson::Obj(_)) {
        return Err("the request is not an object".into());
    }
    let trust = request_trust(req)?;
    let unreachable = req.get("unreachable");
    let (unreachable_checkpoint, unreachable_anchor) = match unreachable {
        None => (None, None),
        Some(u @ OJson::Obj(_)) => (fetch(u.get("checkpoint"), "unreachable checkpoint")?, fetch(u.get("anchor"), "unreachable anchor")?),
        Some(_) => return Err("unreachable is not an object".into()),
    };
    let checkpoint = optional_text(req, "checkpoint")?;
    let detached_payload = optional_bytes(req, "detached_payload")?;
    let disclosure = req.get("disclosure").cloned();
    let trusted_tsa_certs = parse_trusted_tsa_certs(req)?;
    let counterparty_confirmation = parse_optional_counterparty_confirmation(req)?;
    let counterparty_keys = parse_counterparty_keys_val(req.get("counterparty_keys"))?;
    if let Some(entry) = req.get("entry") {
        // As `logEntryProofFromJson` reads a log entry proof file.
        if !matches!(entry.get("entry"), Some(OJson::Str(_))) {
            return Err("entry proof lacks the entry".into());
        }
        if !matches!(entry.get("checkpoint"), Some(OJson::Str(_))) {
            return Err("entry proof lacks the checkpoint".into());
        }
        let inclusion = match entry.get("inclusion") {
            Some(inc @ OJson::Obj(_))
                if matches!(inc.get("treeSize"), Some(OJson::Num(_)))
                    && matches!(inc.get("leafIndex"), Some(OJson::Num(_)))
                    && matches!(inc.get("hashes"), Some(OJson::Arr(_))) =>
            {
                inc
            }
            _ => return Err("entry proof lacks the inclusion proof {treeSize, leafIndex, hashes}".into()),
        };
        let entry_bytes = bytes(entry.get("entry"), "entry")?;
        let Some(OJson::Arr(raw_hashes)) = inclusion.get("hashes") else { unreachable!() };
        let mut hs = Vec::new();
        for (i, h) in raw_hashes.iter().enumerate() {
            let Some(t) = h.as_str() else {
                return Err(format!("inclusion hash {} is not text", i));
            };
            hs.push(decode_base64_strict(t, &format!("inclusion hash {}", i))?);
        }
        let proof = InclusionProof {
            tree_size: inclusion.get("treeSize").and_then(|n| n.as_num()).unwrap_or(f64::NAN),
            leaf_index: inclusion.get("leafIndex").and_then(|n| n.as_num()).unwrap_or(f64::NAN),
            hashes: hs,
        };
        let cp = entry.get("checkpoint").and_then(|c| c.as_str()).unwrap_or_default();
        return verify_log_entry(&entry_bytes, &proof, cp, &trust);
    }
    if req.get("bundle").is_some() {
        let bundle = bytes(req.get("bundle"), "bundle")?;
        return verify_bundle(
            &bundle,
            &trust,
            &BundleOptions {
                checkpoint,
                disclosure,
                detached_payload,
                unreachable_checkpoint,
                unreachable_anchor,
                trusted_tsa_certs,
                counterparty_confirmation,
                counterparty_keys,
            },
        );
    }
    let statement = bytes(req.get("statement"), "statement")?;
    let consistency_chain = match req.get("consistency_chain") {
        None => None,
        Some(cc @ OJson::Obj(_)) => {
            Some((bytes(cc.get("root_at_receipt"), "consistency_chain root_at_receipt")?, consistency_proof(cc.get("proof"), "consistency_chain proof")?))
        }
        Some(_) => return Err("consistency_chain is not an object".into()),
    };
    let batch = match req.get("batch") {
        None => None,
        Some(b @ OJson::Obj(_)) => Some((inclusion_proof(b.get("proof"), "batch proof")?, bytes(b.get("capsule"), "batch capsule")?)),
        Some(_) => return Err("batch is not an object".into()),
    };
    let anchor = match req.get("anchor") {
        None => None,
        Some(a @ OJson::Obj(_)) => {
            let steps = match a.get("consistency") {
                None => Vec::new(),
                Some(OJson::Arr(items)) => items
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        Ok(AnchorStep {
                            checkpoint: text(s.get("checkpoint"), &format!("anchor consistency {} checkpoint", i))?.to_string(),
                            proof: consistency_proof(s.get("proof"), &format!("anchor consistency {} proof", i))?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?,
                Some(_) => return Err("anchor consistency is not an array".into()),
            };
            Some(AnchorInput {
                inclusion: inclusion_proof(a.get("inclusion"), "anchor inclusion")?,
                checkpoint: text(a.get("checkpoint"), "anchor checkpoint")?.to_string(),
                consistency: steps,
            })
        }
        Some(_) => return Err("anchor is not an object".into()),
    };
    verify_receipt_bundle(
        &VerifyInput {
            statement,
            detached_payload,
            checkpoint,
            consistency_chain,
            disclosure,
            batch,
            anchor,
            run_id_material: optional_bytes(req, "run_id_material")?,
            unreachable_checkpoint,
            unreachable_anchor,
            timestamp_token: optional_bytes(req, "timestamp_token")?,
            trusted_tsa_certs,
            counterparty_confirmation,
            counterparty_keys,
        },
        &trust,
    )
}

/// The answer to a request as JSON: the report, or `{"error": "..."}`.
pub fn answer_json(result: Result<Report, String>) -> String {
    match result {
        Ok(report) => report.to_json(),
        Err(e) => format!("{{\"error\":{}}}", crate::js::json_quote(&e)),
    }
}

/// Run a request given as JSON text.
pub fn verify_request_json(request: &str) -> String {
    answer_json(parse(request).and_then(|req| run_request(&req)))
}

/// Verify cryptographic equivocation between two signed checkpoints from JSON input:
/// `{ "checkpoint_a": "...", "checkpoint_b": "...", "trust": {...}, "trust_roots"?: [...], "consistency_proof"?: {...} }`.
pub fn verify_equivocation_json(request: &str) -> String {
    let run = || -> Result<EquivocationReport, String> {
        let req = parse(request)?;
        if !req.is_object() {
            return Err("equivocation request must be a JSON object".into());
        }
        let trust = request_trust(&req)?;
        let cp_a = text(req.get("checkpoint_a"), "checkpoint_a")?;
        let cp_b = text(req.get("checkpoint_b"), "checkpoint_b")?;
        let proof = match req.get("consistency_proof") {
            None | Some(OJson::Null) => None,
            some => Some(consistency_proof(some, "consistency_proof")?),
        };
        Ok(verify_equivocation(cp_a, cp_b, &trust, proof.as_ref()))
    };
    match run() {
        Ok(report) => report.to_json(),
        Err(reason) => EquivocationReport {
            verdict: "INVALID_INPUT",
            equivocation_proven: false,
            origin: None,
            checkpoint_a: None,
            checkpoint_b: None,
            reason,
        }
        .to_json(),
    }
}

/// Verify a standalone bilateral counterparty confirmation from JSON input:
/// `{ "confirmation": {...} | "<base64>", "capsule_digest": "sha256:...", "effect_digest": "sha256:...", "counterparty_keys": [...] | {...} }`.
pub fn verify_bilateral_json(request: &str) -> String {
    let run = || -> Result<String, String> {
        let req = parse(request)?;
        if !req.is_object() {
            return Err("bilateral request must be a JSON object".into());
        }
        let conf = match req.get("confirmation") {
            Some(OJson::Str(b64)) => parse_counterparty_confirmation_bytes(&decode_base64_strict(b64, "confirmation")?)?,
            Some(obj @ OJson::Obj(_)) => parse_counterparty_confirmation_json(obj)?,
            _ => return Err("confirmation is required".into()),
        };
        let capsule_digest = text(req.get("capsule_digest"), "capsule_digest")?;
        let effect_digest = text(req.get("effect_digest"), "effect_digest")?;
        let keys = parse_counterparty_keys_val(req.get("counterparty_keys"))?;
        let res = verify_counterparty_confirmation(&conf, capsule_digest, effect_digest, &keys);
        serde_json::to_string(&res).map_err(|e| e.to_string())
    };
    match run() {
        Ok(s) => s,
        Err(e) => format!("{{\"error\":{}}}", crate::js::json_quote(&e)),
    }
}

/// The version 1 entry point of the verify page: a format 1 statement (base64), its checkpoint, the trust file and
/// the extras (`disclosure`, `consistency_chain`, `batch`, `unreachable`) as JSON. An extras object without a
/// `disclosure` key that holds `salt` or `fields` is itself the disclosure, as the page always sent it.
pub fn verify_statement_json(statement_b64: &str, checkpoint: &str, trust_json: &str, aux_json: &str) -> String {
    let build = || -> Result<OJson, String> {
        let trust = parse(trust_json)?;
        let aux = if aux_json.trim().is_empty() { OJson::Obj(Vec::new()) } else { parse(aux_json)? };
        let mut req: Vec<(String, OJson)> = vec![("trust".into(), trust), ("statement".into(), OJson::Str(statement_b64.into()))];
        if !checkpoint.is_empty() {
            req.push(("checkpoint".into(), OJson::Str(checkpoint.into())));
        }
        if aux.is_object() {
            match aux.get("disclosure") {
                Some(OJson::Null) | None => {
                    if aux.get("disclosure").is_none() && (aux.get("salt").is_some() || aux.get("fields").is_some()) {
                        req.push(("disclosure".into(), aux.clone()));
                    }
                }
                Some(d) => req.push(("disclosure".into(), d.clone())),
            }
            for key in [
                "consistency_chain",
                "batch",
                "unreachable",
                "timestamp_token",
                "trusted_tsa_certs",
                "counterparty_confirmation",
                "counterparty_keys",
            ] {
                if let Some(v) = aux.get(key) {
                    req.push((key.into(), v.clone()));
                }
            }
        }
        Ok(OJson::Obj(req))
    };
    answer_json(build().and_then(|req| run_request(&req)))
}
