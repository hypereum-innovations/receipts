//! COSE as the TypeScript verifier reads it (`cli/src/core/cose.ts`, `cli/src/core/keys.ts`):
//! COSE_Sign1 statements and receipts, COSE_Key public keys,
//! countersignatures, and the leaf bytes a log registers. Values a well-formed statement never holds go through
//! the same JavaScript conversions as in TS (`Number()`, `String()`, indexing, `Buffer.from`), so a mutated
//! statement takes the same path in both verifiers.
use crate::cbor::{decode, encode, entries_in_order, Key, Value};
use crate::js::{cbor_number, cbor_string, cbor_string_or_empty, is_safe_integer, key_string, number_to_string};
use crate::merkle::{leaf_hash, verify_inclusion, InclusionProof};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::collections::BTreeMap;

pub const ALG_EDDSA: f64 = -8.0;
pub const ALG_ES256: f64 = -7.0;
pub const ALG_ES384: f64 = -35.0;
pub const ALG_MLDSA44: f64 = -48.0;
pub const ALG_MLDSA65: f64 = -49.0;
pub const ALG_MLDSA87: f64 = -50.0;
pub const HYPEREUM_OPERATED_ALLOWED_ALGS: [f64; 1] = [ALG_EDDSA];
pub const CUSTOMER_ISSUER_ALLOWED_ALGS: [f64; 6] = [
    ALG_EDDSA,
    ALG_ES256,
    ALG_ES384,
    ALG_MLDSA44,
    ALG_MLDSA65,
    ALG_MLDSA87,
];

pub const LABEL_ALG: i64 = 1;
pub const LABEL_CONTENT_TYPE: i64 = 3;
pub const LABEL_KID: i64 = 4;
pub const LABEL_COUNTER_SIGNATURE: i64 = 7;
pub const LABEL_CWT_CLAIMS: i64 = 15;
pub const LABEL_RECEIPTS: i64 = 394;
pub const LABEL_VDS: i64 = 395;
pub const LABEL_VDP: i64 = 396;
pub const LABEL_TIMESTAMP_TOKEN: i64 = -25900;
pub const CONTENT_TYPE_SCITT_RECEIPT: &str = "application/scitt-receipt+cose";

/// A public key as the TS core holds it: Ed25519, ECDSA P-256, ECDSA P-384, and
/// FIPS 204 post-quantum ML-DSA-44/65/87 (AKP kty=7 per RFC 9964).
#[derive(Clone, Debug)]
pub enum PubKey {
    Ed25519([u8; 32]),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    MlDsa44(Vec<u8>),
    MlDsa65(Vec<u8>),
    MlDsa87(Vec<u8>),
}

impl PubKey {
    pub fn is_ed25519(&self) -> bool {
        matches!(self, PubKey::Ed25519(_))
    }
    pub fn is_ml_dsa(&self) -> bool {
        matches!(self, PubKey::MlDsa44(_) | PubKey::MlDsa65(_) | PubKey::MlDsa87(_))
    }
}

/// What a signature check found: verified or not, or not checkable by this build.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SigCheck {
    Valid,
    Invalid,
    Unsupported,
}

pub fn ed25519_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let Ok(sb) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    match VerifyingKey::from_bytes(key) {
        Ok(vk) => vk.verify(msg, &Signature::from_bytes(&sb)).is_ok(),
        Err(_) => false,
    }
}

/// Verify a FIPS 204 ML-DSA-44/65/87 pure external signature with explicit context string (empty `&[]` in COSE).
pub fn ml_dsa_verify_with_context(alg: f64, pk_bytes: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    if ctx.len() > 255 {
        return false;
    }
    if alg == ALG_MLDSA44 {
        let (Ok(pk_arr), Ok(sig_arr)) = (<[u8; fips204::ml_dsa_44::PK_LEN]>::try_from(pk_bytes), <[u8; fips204::ml_dsa_44::SIG_LEN]>::try_from(sig)) else {
            return false;
        };
        let Ok(pk) = fips204::ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        return pk.verify(msg, &sig_arr, ctx);
    }
    if alg == ALG_MLDSA65 {
        let (Ok(pk_arr), Ok(sig_arr)) = (<[u8; fips204::ml_dsa_65::PK_LEN]>::try_from(pk_bytes), <[u8; fips204::ml_dsa_65::SIG_LEN]>::try_from(sig)) else {
            return false;
        };
        let Ok(pk) = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        return pk.verify(msg, &sig_arr, ctx);
    }
    if alg == ALG_MLDSA87 {
        let (Ok(pk_arr), Ok(sig_arr)) = (<[u8; fips204::ml_dsa_87::PK_LEN]>::try_from(pk_bytes), <[u8; fips204::ml_dsa_87::SIG_LEN]>::try_from(sig)) else {
            return false;
        };
        let Ok(pk) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        return pk.verify(msg, &sig_arr, ctx);
    }
    false
}

/// `verifyWithAlg` (with the throw of an unknown algorithm read as false, as every caller catches it).
pub fn verify_with_alg(alg: f64, key: &PubKey, data: &[u8], sig: &[u8]) -> SigCheck {
    let ok = |b: bool| if b { SigCheck::Valid } else { SigCheck::Invalid };
    if alg == ALG_ES256 {
        use p256::ecdsa::{signature::Verifier as _, Signature};
        return match key {
            PubKey::P256(vk) => ok(Signature::from_slice(sig).map(|s| vk.verify(data, &s).is_ok()).unwrap_or(false)),
            _ => SigCheck::Invalid,
        };
    }
    if alg == ALG_ES384 {
        use p384::ecdsa::{signature::Verifier as _, Signature};
        return match key {
            PubKey::P384(vk) => ok(Signature::from_slice(sig).map(|s| vk.verify(data, &s).is_ok()).unwrap_or(false)),
            _ => SigCheck::Invalid,
        };
    }
    if alg == ALG_EDDSA {
        return match key {
            PubKey::Ed25519(k) => ok(ed25519_verify(k, data, sig)),
            _ => SigCheck::Invalid,
        };
    }
    if alg == ALG_MLDSA44 {
        return match key {
            PubKey::MlDsa44(pk) => ok(ml_dsa_verify_with_context(ALG_MLDSA44, pk, data, sig, &[])),
            _ => SigCheck::Invalid,
        };
    }
    if alg == ALG_MLDSA65 {
        return match key {
            PubKey::MlDsa65(pk) => ok(ml_dsa_verify_with_context(ALG_MLDSA65, pk, data, sig, &[])),
            _ => SigCheck::Invalid,
        };
    }
    if alg == ALG_MLDSA87 {
        return match key {
            PubKey::MlDsa87(pk) => ok(ml_dsa_verify_with_context(ALG_MLDSA87, pk, data, sig, &[])),
            _ => SigCheck::Invalid,
        };
    }
    SigCheck::Invalid
}

/// `Buffer.from(v)` for the values a decoded item holds: bytes are copied, text is UTF-8, an array takes each
/// finite number modulo 256 after truncation. Non-finite elements become zero and a BigInt raises a TypeError.
/// Other input types give the TypeError Node throws.
pub fn buffer_from(v: Option<&Value>) -> Result<Vec<u8>, String> {
    match v {
        Some(Value::Bytes(b)) => Ok(b.clone()),
        Some(Value::Text(s)) => Ok(s.as_bytes().to_vec()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|x| {
                if let Value::Int(i) = x {
                    if !is_safe_integer(*i as f64) {
                        return Err("Cannot convert a BigInt value to a number".to_string());
                    }
                }
                let n = cbor_number(Some(x), false);
                Ok(if n.is_finite() { (n.trunc().rem_euclid(256.0)) as u8 } else { 0 })
            })
            .collect(),
        other => Err(format!(
            "The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received {}",
            match other {
                None => "undefined".to_string(),
                Some(Value::Null) => "null".to_string(),
                Some(x) => format!("type {}", if matches!(x, Value::Map(_) | Value::Tag(..)) { "object" } else { "primitive" }),
            }
        )),
    }
}

pub fn decode_cose_key(bytes: &[u8]) -> Result<BTreeMap<Key, Value>, String> {
    match decode(bytes)? {
        Value::Map(m) => Ok(m),
        _ => Err("COSE_Key must be a CBOR map".into()),
    }
}

fn safe_number_for_cbor(n: f64) -> Result<i128, String> {
    if is_safe_integer(n) {
        Ok(n as i128)
    } else {
        Err(format!("CBOR: non-integer or unsafe number {}", number_to_string(n)))
    }
}

/// `coseKeyThumbprintFromCoseKey` (RFC 9679 + AKP kty=7).
fn thumbprint(m: &BTreeMap<Key, Value>) -> Result<String, String> {
    let kty = cbor_number(m.get(&Key::Int(1)), false);
    if kty == 7.0 {
        let alg = cbor_number(m.get(&Key::Int(3)), false);
        let pub_bytes = buffer_from(m.get(&Key::Int(-1)))?;
        let mut t = BTreeMap::new();
        t.insert(Key::Int(1), Value::Int(7));
        t.insert(Key::Int(3), Value::Int(safe_number_for_cbor(alg)?));
        t.insert(Key::Int(-1), Value::Bytes(pub_bytes));
        return Ok(URL_SAFE_NO_PAD.encode(crate::merkle::sha256(&encode(&Value::Map(t)))));
    }
    let crv = cbor_number(m.get(&Key::Int(-1)), false);
    let x = buffer_from(m.get(&Key::Int(-2)))?;
    let mut t = BTreeMap::new();
    let kty_i = safe_number_for_cbor(kty)?;
    t.insert(Key::Int(1), Value::Int(kty_i));
    t.insert(Key::Int(-1), Value::Int(safe_number_for_cbor(crv)?));
    t.insert(Key::Int(-2), Value::Bytes(x));
    if kty == 2.0 {
        t.insert(Key::Int(-3), Value::Bytes(buffer_from(m.get(&Key::Int(-3)))?));
    }
    Ok(URL_SAFE_NO_PAD.encode(crate::merkle::sha256(&encode(&Value::Map(t)))))
}

/// The kid of a decoded value as `parseSign1` and `publicKeyFromCoseKey` read it: bytes as UTF-8, anything else
/// through `String(v ?? '')`.
pub fn kid_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        other => cbor_string_or_empty(other, false),
    }
}

/// `publicKeyFromCoseKey`: the key, its algorithm and its kid (the RFC 9679 thumbprint when it has none).
/// Supports OKP Ed25519 (kty=1), EC2 P-256/P-384 (kty=2), and AKP ML-DSA-44/65/87 (kty=7, RFC 9964).
pub fn public_key_from_cose(m: &BTreeMap<Key, Value>) -> Result<(PubKey, f64, String), String> {
    let kty = m.get(&Key::Int(1));
    let raw_kid = kid_text(m.get(&Key::Int(2)));
    let kid = if raw_kid.is_empty() { thumbprint(m)? } else { raw_kid };
    let bytes_of = |label: i64| -> Result<Vec<u8>, String> {
        match m.get(&Key::Int(label)) {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            other => buffer_from(other),
        }
    };
    if matches!(kty, Some(Value::Int(7))) {
        use fips204::traits::SerDes;
        let pub_bytes = bytes_of(-1)?;
        let alg = cbor_number(m.get(&Key::Int(3)), false);
        if alg == ALG_MLDSA44 {
            let arr: [u8; fips204::ml_dsa_44::PK_LEN] = pub_bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("invalid ML-DSA-44 public key length {}", pub_bytes.len()))?;
            fips204::ml_dsa_44::PublicKey::try_from_bytes(arr)
                .map_err(|e| format!("invalid ML-DSA-44 public key: {}", e))?;
            return Ok((PubKey::MlDsa44(pub_bytes), ALG_MLDSA44, kid));
        }
        if alg == ALG_MLDSA65 {
            let arr: [u8; fips204::ml_dsa_65::PK_LEN] = pub_bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("invalid ML-DSA-65 public key length {}", pub_bytes.len()))?;
            fips204::ml_dsa_65::PublicKey::try_from_bytes(arr)
                .map_err(|e| format!("invalid ML-DSA-65 public key: {}", e))?;
            return Ok((PubKey::MlDsa65(pub_bytes), ALG_MLDSA65, kid));
        }
        if alg == ALG_MLDSA87 {
            let arr: [u8; fips204::ml_dsa_87::PK_LEN] = pub_bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("invalid ML-DSA-87 public key length {}", pub_bytes.len()))?;
            fips204::ml_dsa_87::PublicKey::try_from_bytes(arr)
                .map_err(|e| format!("invalid ML-DSA-87 public key: {}", e))?;
            return Ok((PubKey::MlDsa87(pub_bytes), ALG_MLDSA87, kid));
        }
        return Err(format!("unsupported AKP algorithm {}", number_to_string(alg)));
    }
    if matches!(kty, Some(Value::Int(2))) {
        let p384 = cbor_number(m.get(&Key::Int(-1)), false) == 2.0;
        let (x, y) = (bytes_of(-2)?, bytes_of(-3)?);
        if p384 {
            if x.len() != 48 || y.len() != 48 {
                return Err("Invalid JWK EC key".into());
            }
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "Invalid JWK EC key".to_string())?;
            return Ok((PubKey::P384(vk), ALG_ES384, kid));
        }
        if x.len() != 32 || y.len() != 32 {
            return Err("Invalid JWK EC key".into());
        }
        // The SEC1 uncompressed point: 0x04, then x and y.
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "Invalid JWK EC key".to_string())?;
        return Ok((PubKey::P256(vk), ALG_ES256, kid));
    }
    if matches!(kty, Some(Value::Int(1))) {
        let x = bytes_of(-2)?;
        let raw: [u8; 32] = x.as_slice().try_into().map_err(|_| "Invalid JWK OKP key".to_string())?;
        return Ok((PubKey::Ed25519(raw), ALG_EDDSA, kid));
    }
    Err(format!("unsupported COSE key type {}", cbor_string(kty, false)))
}

/// A parsed COSE_Sign1 (`ParsedSign1`).
#[derive(Clone, Debug)]
pub struct Sign1 {
    pub raw: Vec<u8>,
    pub protected_bytes: Vec<u8>,
    pub protected: BTreeMap<Key, Value>,
    pub unprotected: BTreeMap<Key, Value>,
    pub payload: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub alg: f64,
    pub kid: String,
    /// The CWT iss claim, `String(claims.get(1) ?? '')`, when the protected header carries CWT claims.
    pub cwt_iss: Option<String>,
}

/// `parseSign1` returns a COSE_Sign1 with its original protected bytes, with or without tag 18.
pub fn parse_sign1(bytes: &[u8]) -> Result<Sign1, String> {
    let mut v = decode(bytes)?;
    if let Value::Tag(tag, inner) = v {
        if tag != 18 {
            return Err(format!("expected COSE_Sign1 tag 18, got {}", number_to_string(tag as f64)));
        }
        v = *inner;
    }
    let Value::Array(items) = v else {
        return Err("COSE_Sign1 must be an array of 4".into());
    };
    if items.len() != 4 {
        return Err("COSE_Sign1 must be an array of 4".into());
    }
    let mut it = items.into_iter();
    let (prot_raw, unprot_raw, payload_raw, sig_raw) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
    let Value::Bytes(protected_bytes) = prot_raw else {
        return Err("protected header must be bstr".into());
    };
    let protected = if protected_bytes.is_empty() {
        BTreeMap::new()
    } else {
        match decode(&protected_bytes)? {
            Value::Map(m) => m,
            _ => return Err("protected header must decode to a map".into()),
        }
    };
    let unprotected = match unprot_raw {
        Value::Map(m) => m,
        _ => BTreeMap::new(),
    };
    let Value::Bytes(signature) = sig_raw else {
        return Err("signature must be bstr".into());
    };
    let payload = match payload_raw {
        Value::Null => None,
        Value::Bytes(b) => Some(b),
        _ => return Err("payload must be bstr or null".into()),
    };
    let cwt_iss = match protected.get(&Key::Int(LABEL_CWT_CLAIMS)) {
        Some(Value::Map(c)) => Some(cbor_string_or_empty(c.get(&Key::Int(1)), false)),
        _ => None,
    };
    Ok(Sign1 {
        raw: bytes.to_vec(),
        alg: cbor_number(protected.get(&Key::Int(LABEL_ALG)), false),
        kid: kid_text(protected.get(&Key::Int(LABEL_KID))),
        protected_bytes,
        protected,
        unprotected,
        payload,
        signature,
        cwt_iss,
    })
}

/// `sigStructure` encodes the context, original protected bytes, external AAD and payload in that order.
pub fn sig_structure(context: &str, protected_bytes: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    encode(&Value::Array(vec![
        Value::Text(context.into()),
        Value::Bytes(protected_bytes.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// `verifySign1` verifies over the caller's detached bytes when the caller supplies them, and then the structure
/// must carry no payload of its own: a structure that carries one is invalid, so a carried payload cannot stand in
/// for the bytes the caller expects. Without detached bytes it verifies over the carried payload. With neither, the
/// result is invalid.
pub fn verify_sign1(parsed: &Sign1, key: &PubKey, detached: Option<&[u8]>) -> SigCheck {
    let payload = match (detached, parsed.payload.as_deref()) {
        (Some(_), Some(_)) => return SigCheck::Invalid,
        (Some(d), None) => d,
        (None, Some(p)) => p,
        (None, None) => return SigCheck::Invalid,
    };
    let to_verify = sig_structure("Signature1", &parsed.protected_bytes, &[], payload);
    verify_with_alg(parsed.alg, key, &to_verify, &parsed.signature)
}

/// `verifyCountersignature`: whether a countersignature in the unprotected header (label 7) by `counter_kid`
/// with `alg` verifies. A countersignature whose protected header does not decode is passed over.
pub fn verify_countersignature(parsed: &Sign1, counter_kid: &str, key: &PubKey, alg: f64) -> SigCheck {
    let Some(Value::Array(entries)) = parsed.unprotected.get(&Key::Int(LABEL_COUNTER_SIGNATURE)) else {
        return SigCheck::Invalid;
    };
    let mut result = SigCheck::Invalid;
    for entry in entries {
        let Value::Array(parts) = entry else { continue };
        if parts.len() != 3 {
            continue;
        }
        let (Value::Bytes(prot_bytes), Value::Bytes(sig)) = (&parts[0], &parts[2]) else { continue };
        let Ok(Value::Map(prot)) = decode(prot_bytes) else { continue };
        let kid = match prot.get(&Key::Int(LABEL_KID)) {
            Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        };
        if kid != counter_kid || cbor_number(prot.get(&Key::Int(LABEL_ALG)), false) != alg {
            continue;
        }
        let to_verify = encode(&Value::Array(vec![
            Value::Text("CounterSignature".into()),
            Value::Bytes(parsed.protected_bytes.clone()),
            Value::Bytes(prot_bytes.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(parsed.signature.clone()),
        ]));
        match verify_with_alg(alg, key, &to_verify, sig) {
            SigCheck::Valid => return SigCheck::Valid,
            SigCheck::Unsupported => result = SigCheck::Unsupported,
            SigCheck::Invalid => {}
        }
    }
    result
}

/// A parsed receipt (`ScittReceipt`).
#[derive(Clone, Debug)]
pub struct Receipt {
    pub bytes: Vec<u8>,
    pub format: u8,
    pub inclusion: InclusionProof,
    pub log_kid: String,
    pub alg: f64,
    pub iss: Option<String>,
    pub iat: Option<f64>,
}

fn safe_uint(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) if *i >= 0 && is_safe_integer(*i as f64) => Some(*i as f64),
        _ => None,
    }
}

/// `typeof v === 'number'` for a decoded value: an integer in the safe range.
fn is_js_number(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(i)) if is_safe_integer(*i as f64))
}

fn parse_inclusion_content(raw: &Value) -> Result<InclusionProof, String> {
    let Value::Bytes(b) = raw else {
        return Err("receipt inclusion proof is not a byte string".into());
    };
    let content = decode(b)?;
    let Value::Array(parts) = content else {
        return Err("receipt inclusion proof is not [tree_size, leaf_index, path]".into());
    };
    if parts.len() != 3 {
        return Err("receipt inclusion proof is not [tree_size, leaf_index, path]".into());
    }
    if !is_js_number(Some(&parts[0])) || !is_js_number(Some(&parts[1])) {
        return Err("receipt tree size and leaf index must be unsigned integers".into());
    }
    let (Some(tree_size), Some(leaf_index)) = (safe_uint(Some(&parts[0])), safe_uint(Some(&parts[1]))) else {
        return Err("receipt tree size and leaf index must be unsigned integers".into());
    };
    if tree_size < 1.0 {
        return Err("receipt tree size and leaf index must be unsigned integers".into());
    }
    if leaf_index >= tree_size {
        return Err("receipt leaf index is not below its tree size".into());
    }
    let Value::Array(path) = &parts[2] else {
        return Err("receipt inclusion path is not an array".into());
    };
    let hashes = path
        .iter()
        .map(|h| match h {
            Value::Bytes(b) if b.len() == 32 => Ok(b.clone()),
            _ => Err("receipt inclusion path holds a value that is not a 32-byte hash".to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(InclusionProof { tree_size, leaf_index, hashes })
}

fn is_format1(p: &Sign1) -> bool {
    matches!(p.protected.get(&Key::Int(LABEL_CONTENT_TYPE)), Some(Value::Text(t)) if t == CONTENT_TYPE_SCITT_RECEIPT)
        || p.protected.contains_key(&Key::Int(LABEL_VDP))
}

fn parse_format2(p: &Sign1) -> Result<(String, f64, InclusionProof), String> {
    if p.raw.first() != Some(&0xd2) {
        return Err("format 2 receipt is not a tagged COSE_Sign1".into());
    }
    for (label, _) in entries_in_order(&p.protected) {
        if !matches!(label, Key::Int(1) | Key::Int(4) | Key::Int(15) | Key::Int(395)) {
            return Err(format!("format 2 receipt protected header carries label {}", key_string(label)));
        }
    }
    if !is_js_number(p.protected.get(&Key::Int(LABEL_ALG))) {
        return Err("format 2 receipt protected header lacks alg".into());
    }
    if !matches!(p.protected.get(&Key::Int(LABEL_KID)), Some(Value::Bytes(k)) if !k.is_empty()) {
        return Err("format 2 receipt protected header lacks kid".into());
    }
    if !matches!(p.protected.get(&Key::Int(LABEL_VDS)), Some(Value::Int(1))) {
        return Err("format 2 receipt protected header lacks vds 1".into());
    }
    let Some(Value::Map(cwt)) = p.protected.get(&Key::Int(LABEL_CWT_CLAIMS)) else {
        return Err("format 2 receipt protected header lacks CWT claims".into());
    };
    if cwt.contains_key(&Key::Int(2)) {
        return Err("format 2 receipt protected header carries sub".into());
    }
    for (claim, _) in entries_in_order(cwt) {
        if !matches!(claim, Key::Int(1) | Key::Int(6)) {
            return Err(format!("format 2 receipt CWT claims carry claim {}", key_string(claim)));
        }
    }
    let iss = match cwt.get(&Key::Int(1)) {
        None => return Err("format 2 receipt protected header lacks iss".into()),
        Some(Value::Text(s)) if !s.is_empty() => s.clone(),
        Some(_) => return Err("format 2 receipt iss is not a non-empty text string".into()),
    };
    let iat = match cwt.get(&Key::Int(6)) {
        None => return Err("format 2 receipt protected header lacks iat".into()),
        v => safe_uint(v).ok_or("format 2 receipt iat is not an unsigned integer")?,
    };
    if p.payload.is_some() {
        return Err("format 2 receipt payload is not detached".into());
    }
    for (label, _) in entries_in_order(&p.unprotected) {
        if *label != Key::Int(LABEL_VDP) {
            return Err(format!("format 2 receipt unprotected header carries label {}", key_string(label)));
        }
    }
    let Some(Value::Map(vdp)) = p.unprotected.get(&Key::Int(LABEL_VDP)) else {
        return Err("format 2 receipt lacks vdp".into());
    };
    for (key, _) in entries_in_order(vdp) {
        if *key != Key::Int(-1) {
            return Err(format!("format 2 receipt vdp carries key {}", key_string(key)));
        }
    }
    match vdp.get(&Key::Int(-1)) {
        Some(Value::Array(inc)) if inc.len() == 1 => Ok((iss, iat, parse_inclusion_content(&inc[0])?)),
        _ => Err("format 2 receipt carries other than one inclusion proof".into()),
    }
}

/// `v[i]` in JavaScript for a decoded value, where reading a property of null throws.
fn js_index(v: &Value, i: usize, what: &str) -> Result<Option<Value>, String> {
    Ok(match v {
        Value::Array(items) => items.get(i).cloned(),
        Value::Bytes(b) => b.get(i).map(|x| Value::Int(*x as i128)),
        Value::Text(s) => s.encode_utf16().nth(i).map(|u| Value::Text(String::from_utf16_lossy(&[u]))),
        Value::Null => return Err(format!("Cannot read properties of null (reading '{}')", what)),
        _ => None,
    })
}

/// `list.map((h) => Buffer.from(h))` for the value a format 1 receipt holds as its path.
fn map_buffers(v: Option<&Value>) -> Result<Vec<Vec<u8>>, String> {
    match v {
        Some(Value::Array(items)) => items.iter().map(|h| buffer_from(Some(h))).collect(),
        Some(Value::Bytes(b)) if b.is_empty() => Ok(Vec::new()),
        Some(Value::Bytes(_)) => Err("The \"string\" argument must be of type string or an instance of Buffer or ArrayBuffer. Received type number".into()),
        None => Err("Cannot read properties of undefined (reading 'map')".into()),
        Some(Value::Null) => Err("Cannot read properties of null (reading 'map')".into()),
        Some(_) => Err("content[2].map is not a function".into()),
    }
}

/// `parseReceipt`: format 2 strictly, format 1 (content type scitt-receipt+cose, or a vdp in the protected
/// header) as the TS core always read it.
pub fn parse_receipt(bytes: &[u8]) -> Result<Receipt, String> {
    let p = parse_sign1(bytes)?;
    if !is_format1(&p) {
        let (iss, iat, inclusion) = parse_format2(&p)?;
        return Ok(Receipt { bytes: bytes.to_vec(), format: 2, inclusion, log_kid: p.kid, alg: p.alg, iss: Some(iss), iat: Some(iat) });
    }
    let vds = p.protected.get(&Key::Int(LABEL_VDS));
    if !matches!(vds, Some(Value::Int(1))) {
        return Err(format!("unsupported VDS {}", cbor_string(vds, false)));
    }
    let vdp = match p.unprotected.get(&Key::Int(LABEL_VDP)) {
        None | Some(Value::Null) => p.protected.get(&Key::Int(LABEL_VDP)),
        some => some,
    };
    let Some(Value::Map(vdp)) = vdp else {
        return Err("receipt missing vdp".into());
    };
    let inc = match vdp.get(&Key::Int(-1)) {
        Some(Value::Array(inc)) if !inc.is_empty() => inc,
        _ => return Err("receipt missing inclusion proof".into()),
    };
    let (tree_size, leaf_index, hashes) = if let Value::Bytes(first) = &inc[0] {
        let content = decode(first)?;
        let a = js_index(&content, 0, "0")?;
        let b = js_index(&content, 1, "1")?;
        let c = js_index(&content, 2, "2")?;
        (cbor_number(a.as_ref(), false), cbor_number(b.as_ref(), false), map_buffers(c.as_ref())?)
    } else {
        let rest: Vec<Value> = inc.iter().skip(2).cloned().collect();
        (cbor_number(inc.first(), false), cbor_number(inc.get(1), false), map_buffers(Some(&Value::Array(rest)))?)
    };
    let claims = match p.protected.get(&Key::Int(LABEL_CWT_CLAIMS)) {
        Some(Value::Map(c)) => Some(c),
        _ => None,
    };
    let iss = match claims.and_then(|c| c.get(&Key::Int(1))) {
        Some(Value::Text(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    let iat = safe_uint(claims.and_then(|c| c.get(&Key::Int(6))));
    Ok(Receipt {
        bytes: bytes.to_vec(),
        format: 1,
        inclusion: InclusionProof { tree_size, leaf_index, hashes },
        log_kid: p.kid,
        alg: p.alg,
        iss,
        iat,
    })
}

/// `verifyReceipt`: the receipt is EdDSA from an Ed25519 log key, its proof leads from the statement's leaf to
/// `root`, and the log signature verifies. The detached payload is `root`, so a format 1 receipt that carries a
/// payload of its own is invalid.
pub fn verify_receipt(receipt_bytes: &[u8], statement_leaf: &[u8], root: &[u8], log_key: &PubKey) -> bool {
    let Ok(receipt) = parse_receipt(receipt_bytes) else {
        return false;
    };
    let Ok(p) = parse_sign1(&receipt.bytes) else {
        return false;
    };
    if !HYPEREUM_OPERATED_ALLOWED_ALGS.contains(&receipt.alg) || p.alg != ALG_EDDSA || !log_key.is_ed25519() {
        return false;
    }
    if !verify_inclusion(&leaf_hash(statement_leaf), &receipt.inclusion, root) {
        return false;
    }
    verify_sign1(&p, log_key, Some(root)) == SigCheck::Valid
}

/// `extractReceipts`: the byte strings in the unprotected receipts array (label 394).
pub fn extract_receipts(parsed: &Sign1) -> Vec<Vec<u8>> {
    match parsed.unprotected.get(&Key::Int(LABEL_RECEIPTS)) {
        Some(Value::Array(items)) => items.iter().filter_map(|r| r.as_bytes().map(|b| b.to_vec())).collect(),
        _ => Vec::new(),
    }
}

/// `statementLeafBytes`: the statement as the log registered it, without its receipts and timestamp token.
pub fn statement_leaf_bytes(parsed: &Sign1) -> Vec<u8> {
    let mut unprot = parsed.unprotected.clone();
    unprot.remove(&Key::Int(LABEL_RECEIPTS));
    unprot.remove(&Key::Int(LABEL_TIMESTAMP_TOKEN));
    encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(parsed.protected_bytes.clone()),
            Value::Map(unprot),
            parsed.payload.clone().map(Value::Bytes).unwrap_or(Value::Null),
            Value::Bytes(parsed.signature.clone()),
        ])),
    ))
}
