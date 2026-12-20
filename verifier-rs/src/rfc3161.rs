//! RFC 3161 TimeStampToken verification. For the TypeScript verifier see `cli/src/core/rfc3161.ts`.
//! - Strict minimal DER length decoding (rejects non-minimal encodings like `0x81 0x05` and deep nesting)
//! - GeneralizedTime (`YYYYMMDDHHMMSS[.f+]Z`, Gregorian calendar checks). Token time can include fractions,
//!   unlike the RFC 5280 certificate validity format.
//! - An empty trusted TSA certificate list prevents verification
//! - SHA-1 rejection (`sha1_forbidden`) for the imprint, digestAlgorithm and signatureAlgorithm,
//!   and rejection of SHA-1 certificate signatures on chain links checked here
//! - Mandatory `SignerInfo.sid` matching (IssuerAndSerialNumber or SubjectKeyIdentifier)
//! - Mandatory `SignerInfo.signatureAlgorithm` consistency with `digestAlgorithm` and key type (RSA / P-256 / P-384)
//! - Unique `contentType` (= `id-ct-TSTInfo`) and `messageDigest` when signed attributes are present.
//!   RFC 5652 Section 5.3 requires those attributes for TSTInfo. This verifier accepts their absence.
//! - Mandatory `id-kp-timeStamping` EKU (`1.3.6.1.5.5.7.3.8`, RFC 3161 Section 2.3) and validity window at `genTime`
//! - Multi-hop X.509 chain verification with CA BasicConstraints, KeyUsage `keyCertSign` when present,
//!   and `pathLenConstraint`. A directly trusted signer needs no further chain links.

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use der::{Decode, Encode};
use p256::ecdsa::{signature::Verifier as _, Signature as P256Sig, VerifyingKey as P256Key};
use p384::ecdsa::{Signature as P384Sig, VerifyingKey as P384Key};
use rsa::pkcs1v15::{Signature as RsaSig, VerifyingKey as RsaVerKey};
use rsa::{BigUint, RsaPublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashSet;
use x509_cert::Certificate;

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE_ATTR: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSA_SHA1: &str = "1.2.840.113549.1.1.5";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_ECDSA_SHA1: &str = "1.2.840.10045.4.3.1";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_EKU_TIMESTAMPING: &str = "1.3.6.1.5.5.7.3.8";
const OID_EXT_SKI: &str = "2.5.29.14";
const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_EXT_EKU: &str = "2.5.29.37";
const MAX_DER_DEPTH: usize = 32;
const MAX_CHAIN_DEPTH: usize = 8;

fn is_sha1_oid(oid: &str) -> bool {
    matches!(oid, OID_SHA1 | OID_RSA_SHA1 | OID_ECDSA_SHA1)
}

fn reject_sha1(oid: &str, context: &str) -> Result<(), String> {
    if is_sha1_oid(oid) {
        return Err(format!("sha1_forbidden: SHA-1 OID {oid} is forbidden in RFC 3161 ({context})"));
    }
    Ok(())
}

// Minimal DER length decoding, as in cli/src/core/asn1.ts.

#[derive(Clone)]
pub struct Node {
    pub tag: u8,
    pub content: Vec<u8>,
    pub raw: Vec<u8>,
    pub children: Vec<Node>,
}

pub fn parse_at(buf: &[u8], offset: usize) -> Result<(Node, usize), String> {
    parse_at_depth(buf, offset, 0)
}

fn parse_at_depth(buf: &[u8], offset: usize, depth: usize) -> Result<(Node, usize), String> {
    if depth > MAX_DER_DEPTH {
        return Err("DER nesting too deep".into());
    }
    let min_end = offset.checked_add(2).ok_or("DER offset overflow")?;
    if min_end > buf.len() {
        return Err("DER truncated".into());
    }
    let tag = *buf.get(offset).ok_or("DER truncated")?;
    let mut i = offset.checked_add(1).ok_or("DER offset overflow")?;
    let mut len = *buf.get(i).ok_or("DER truncated")? as usize;
    i = i.checked_add(1).ok_or("DER offset overflow")?;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 4 {
            return Err("DER bad length".into());
        }
        // X.690 Section 10.1 requires a minimal definite long-form length (no leading 0x00, value >= 128).
        let first_len_byte = *buf.get(i).ok_or("DER truncated length")?;
        if first_len_byte == 0x00 {
            return Err("DER non-minimal length encoding".into());
        }
        len = 0;
        for _ in 0..n {
            let b = *buf.get(i).ok_or("DER truncated length")? as usize;
            len = len
                .checked_mul(256)
                .and_then(|v| v.checked_add(b))
                .ok_or("DER length overflow")?;
            i = i.checked_add(1).ok_or("DER offset overflow")?;
        }
        if len < 128 {
            return Err("DER non-minimal length encoding".into());
        }
    }
    let end = i.checked_add(len).ok_or("DER content overflow")?;
    if end > buf.len() {
        return Err("DER truncated content".into());
    }
    let content = buf[i..end].to_vec();
    let raw = buf[offset..end].to_vec();
    let mut children = Vec::new();
    if tag & 0x20 != 0 {
        let mut c = 0;
        while c < content.len() {
            let (node, next) = parse_at_depth(&content, c, depth + 1)?;
            children.push(node);
            c = next;
        }
    }
    Ok((Node { tag, content, raw, children }, end))
}

pub fn parse_der(buf: &[u8]) -> Result<Node, String> {
    let (node, next) = parse_at(buf, 0)?;
    if next != buf.len() {
        return Err("DER trailing bytes".into());
    }
    Ok(node)
}

pub fn oid_string(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut out = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut v: u64 = 0;
    for &b in &content[1..] {
        v = v.saturating_mul(128).saturating_add((b & 0x7f) as u64);
        if b & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
        if out.len() > 64 {
            break;
        }
    }
    out.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Strict GeneralizedTime parser: exact `YYYYMMDDHHMMSS[.f+]Z` with real Gregorian calendar bounds.
pub fn generalized_time_unix(content: &[u8]) -> Result<i64, String> {
    let s = core::str::from_utf8(content).map_err(|_| "bad GeneralizedTime")?;
    if !s.is_ascii() || s.len() < 15 || !s.ends_with('Z') {
        return Err("bad GeneralizedTime".into());
    }
    let bytes = s.as_bytes();
    if !bytes[..14].iter().all(|b| b.is_ascii_digit()) {
        return Err("bad GeneralizedTime".into());
    }
    if bytes.len() > 15 {
        // Only optional fractional seconds `.<digits>` allowed between index 14 and trailing 'Z'.
        if bytes[14] != b'.' || bytes.len() == 16 || !bytes[15..bytes.len() - 1].iter().all(|b| b.is_ascii_digit()) {
            return Err("bad GeneralizedTime trailing garbage".into());
        }
    }
    let num = |a: usize, b: usize| {
        s.get(a..b)
            .ok_or_else(|| "bad GeneralizedTime".to_string())?
            .parse::<i64>()
            .map_err(|_| "bad GeneralizedTime".to_string())
    };
    let (y, mo, d, h, mi, se) = (num(0, 4)?, num(4, 6)?, num(6, 8)?, num(8, 10)?, num(10, 12)?, num(12, 14)?);
    let max_d = days_in_month(y, mo);
    if !(1..=12).contains(&mo) || d < 1 || d > max_d || !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=60).contains(&se) {
        return Err("bad GeneralizedTime calendar date".into());
    }
    // days-from-civil (Howard Hinnant's algorithm)
    let y_adj = if mo <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok(days * 86400 + h * 3600 + mi * 60 + se)
}

/// Decode a list of PEM certificate strings (each possibly containing multiple PEM blocks) or raw base64 DER strings.
pub fn parse_tsa_certs_pem_or_b64(entries: &[String]) -> Result<Vec<Vec<u8>>, String> {
    let mut ders = Vec::new();
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains(BEGIN) {
            let mut rest = trimmed;
            let mut found = 0usize;
            while let Some(start) = rest.find(BEGIN) {
                let after = &rest[start + BEGIN.len()..];
                let end = after.find(END).ok_or("unterminated PEM certificate block")?;
                let b64: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
                let der = B64_STD.decode(&b64).map_err(|e| format!("bad PEM certificate base64: {e}"))?;
                ders.push(der);
                found += 1;
                rest = &after[end + END.len()..];
            }
            if found == 0 {
                return Err("no PEM certificate block found".into());
            }
        } else {
            let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let der = B64_STD.decode(&clean).map_err(|e| format!("bad base64 TSA certificate: {e}"))?;
            ders.push(der);
        }
    }
    Ok(ders)
}

// RFC 3161 verification returns the generation time, policy and serial only for a valid timestamp.

#[derive(Clone, Debug)]
pub struct TimestampVerdict {
    pub valid: bool,
    pub gen_time_unix: Option<i64>,
    pub policy: Option<String>,
    pub serial_hex: Option<String>,
    pub detail: String,
}

fn fail(detail: impl Into<String>) -> TimestampVerdict {
    TimestampVerdict { valid: false, gen_time_unix: None, policy: None, serial_hex: None, detail: detail.into() }
}

enum Pub {
    Rsa(RsaPublicKey),
    EcP256(P256Key),
    EcP384(P384Key),
}

impl Pub {
    fn is_rsa(&self) -> bool {
        matches!(self, Pub::Rsa(_))
    }
    fn is_ec(&self) -> bool {
        matches!(self, Pub::EcP256(_) | Pub::EcP384(_))
    }
}

fn cert_pub(cert: &Certificate) -> Result<Pub, String> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let alg = spki.algorithm.oid.to_string();
    let bytes = spki.subject_public_key.as_bytes().ok_or("spki bitstring unaligned")?;
    match alg.as_str() {
        OID_RSA_ENCRYPTION => {
            let node = parse_der(bytes)?;
            let mod_node = node.children.first().ok_or("RSAPublicKey missing modulus")?;
            let exp_node = node.children.get(1).ok_or("RSAPublicKey missing exponent")?;
            let n = BigUint::from_bytes_be(mod_node.content.trim_ascii_start0());
            let e = BigUint::from_bytes_be(exp_node.content.trim_ascii_start0());
            RsaPublicKey::new(n, e).map(Pub::Rsa).map_err(|e| e.to_string())
        }
        OID_EC_PUBLIC_KEY => {
            if let Ok(k) = P256Key::from_sec1_bytes(bytes) {
                Ok(Pub::EcP256(k))
            } else if let Ok(k) = P384Key::from_sec1_bytes(bytes) {
                Ok(Pub::EcP384(k))
            } else {
                Err("unsupported EC public key curve (expected P-256 or P-384)".into())
            }
        }
        other => Err(format!("unsupported cert key alg {other}")),
    }
}

trait Trim0 {
    fn trim_ascii_start0(&self) -> &[u8];
}
impl Trim0 for [u8] {
    fn trim_ascii_start0(&self) -> &[u8] {
        let mut s = self;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    }
}

fn compute_digest(digest_alg_oid: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    reject_sha1(digest_alg_oid, "digest")?;
    match digest_alg_oid {
        OID_SHA256 => Ok(Sha256::digest(data).to_vec()),
        OID_SHA384 => Ok(Sha384::digest(data).to_vec()),
        OID_SHA512 => Ok(Sha512::digest(data).to_vec()),
        other => Err(format!("unsupported digest algorithm OID {other}")),
    }
}

fn validate_signer_sig_alg(sig_alg_oid: &str, digest_alg_oid: &str, pubkey: &Pub) -> Result<(), String> {
    reject_sha1(sig_alg_oid, "SignerInfo.signatureAlgorithm")?;
    reject_sha1(digest_alg_oid, "SignerInfo.digestAlgorithm")?;
    match sig_alg_oid {
        OID_RSA_ENCRYPTION => {
            if !pubkey.is_rsa() {
                return Err("RSA signatureAlgorithm does not match certificate key type".into());
            }
            Ok(())
        }
        OID_RSA_SHA256 => {
            if !pubkey.is_rsa() || digest_alg_oid != OID_SHA256 {
                return Err("sha256WithRSAEncryption mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        OID_RSA_SHA384 => {
            if !pubkey.is_rsa() || digest_alg_oid != OID_SHA384 {
                return Err("sha384WithRSAEncryption mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        OID_RSA_SHA512 => {
            if !pubkey.is_rsa() || digest_alg_oid != OID_SHA512 {
                return Err("sha512WithRSAEncryption mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        OID_EC_PUBLIC_KEY => {
            if !pubkey.is_ec() {
                return Err("EC signatureAlgorithm does not match certificate key type".into());
            }
            Ok(())
        }
        OID_ECDSA_SHA256 => {
            if !pubkey.is_ec() || digest_alg_oid != OID_SHA256 {
                return Err("ecdsa-with-SHA256 mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        OID_ECDSA_SHA384 => {
            if !pubkey.is_ec() || digest_alg_oid != OID_SHA384 {
                return Err("ecdsa-with-SHA384 mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        OID_ECDSA_SHA512 => {
            if !pubkey.is_ec() || digest_alg_oid != OID_SHA512 {
                return Err("ecdsa-with-SHA512 mismatch with key type or digestAlgorithm".into());
            }
            Ok(())
        }
        other => Err(format!("unsupported SignerInfo.signatureAlgorithm OID {other}")),
    }
}

fn verify_sig(pubkey: &Pub, digest_alg_oid: &str, signed: &[u8], sig: &[u8]) -> bool {
    match pubkey {
        Pub::Rsa(k) => {
            let Ok(s) = RsaSig::try_from(sig) else { return false };
            match digest_alg_oid {
                OID_SHA256 => RsaVerKey::<Sha256>::new(k.clone()).verify(signed, &s).is_ok(),
                OID_SHA384 => RsaVerKey::<Sha384>::new(k.clone()).verify(signed, &s).is_ok(),
                OID_SHA512 => RsaVerKey::<Sha512>::new(k.clone()).verify(signed, &s).is_ok(),
                _ => false,
            }
        }
        Pub::EcP256(k) => {
            if digest_alg_oid != OID_SHA256 {
                return false;
            }
            P256Sig::from_der(sig).map(|s| k.verify(signed, &s).is_ok()).unwrap_or(false)
        }
        Pub::EcP384(k) => {
            if digest_alg_oid != OID_SHA384 {
                return false;
            }
            P384Sig::from_der(sig).map(|s| k.verify(signed, &s).is_ok()).unwrap_or(false)
        }
    }
}

fn cert_has_timestamping_eku(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else { return false };
    for ext in exts {
        if ext.extn_id.to_string() == OID_EXT_EKU {
            if let Ok(node) = parse_der(ext.extn_value.as_bytes()) {
                return node.children.iter().any(|c| c.tag == 0x06 && oid_string(&c.content) == OID_EKU_TIMESTAMPING);
            }
        }
    }
    false
}

fn cert_ski(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    for ext in exts {
        if ext.extn_id.to_string() == OID_EXT_SKI {
            if let Ok(node) = parse_der(ext.extn_value.as_bytes()) {
                if node.tag == 0x04 {
                    return Some(node.content);
                }
            }
        }
    }
    None
}

fn cert_valid_at(cert: &Certificate, unix_secs: i64) -> bool {
    let nb = cert.tbs_certificate.validity.not_before.to_unix_duration().as_secs() as i64;
    let na = cert.tbs_certificate.validity.not_after.to_unix_duration().as_secs() as i64;
    unix_secs >= nb && unix_secs <= na
}

fn cert_ca_info(cert: &Certificate) -> (bool, Option<usize>) {
    let Some(exts) = &cert.tbs_certificate.extensions else { return (false, None) };
    let mut is_ca = false;
    let mut path_len: Option<usize> = None;
    let mut key_usage_ok = true;
    for ext in exts {
        let oid = ext.extn_id.to_string();
        if oid == OID_EXT_BASIC_CONSTRAINTS {
            if let Ok(node) = parse_der(ext.extn_value.as_bytes()) {
                if let Some(first) = node.children.first() {
                    if first.tag == 0x01 && first.content.first().copied().unwrap_or(0) != 0 {
                        is_ca = true;
                        if let Some(pl) = node.children.get(1) {
                            if pl.tag == 0x02 && !pl.content.is_empty() && pl.content.len() <= 4 {
                                let mut v = 0usize;
                                for &b in &pl.content {
                                    v = (v << 8) | (b as usize);
                                }
                                path_len = Some(v);
                            }
                        }
                    }
                }
            }
        } else if oid == OID_EXT_KEY_USAGE {
            key_usage_ok = false;
            if let Ok(node) = parse_der(ext.extn_value.as_bytes()) {
                if node.tag == 0x03 && node.content.len() >= 2 {
                    let unused = node.content[0];
                    let b0 = node.content[1];
                    let valid_bits = if node.content.len() == 2 { 8u8.saturating_sub(unused) } else { 8 };
                    if valid_bits >= 6 && (b0 & 0x04) != 0 {
                        key_usage_ok = true;
                    }
                }
            }
        }
    }
    (is_ca && key_usage_ok, path_len)
}

fn sig_alg_digest_oid(sig_alg_oid: &str) -> Option<&'static str> {
    match sig_alg_oid {
        OID_RSA_SHA256 | OID_ECDSA_SHA256 => Some(OID_SHA256),
        OID_RSA_SHA384 | OID_ECDSA_SHA384 => Some(OID_SHA384),
        OID_RSA_SHA512 | OID_ECDSA_SHA512 => Some(OID_SHA512),
        _ => None,
    }
}

enum SignerSid {
    IssuerAndSerial { issuer_der: Vec<u8>, serial: Vec<u8> },
    SubjectKeyIdentifier(Vec<u8>),
}

fn cert_matches_sid(cert: &Certificate, sid: &SignerSid) -> bool {
    match sid {
        SignerSid::IssuerAndSerial { issuer_der, serial } => {
            let Ok(cert_issuer_der) = cert.tbs_certificate.issuer.to_der() else {
                return false;
            };
            let cert_serial = cert.tbs_certificate.serial_number.as_bytes();
            cert_issuer_der == *issuer_der && cert_serial.trim_ascii_start0() == serial.trim_ascii_start0()
        }
        SignerSid::SubjectKeyIdentifier(want_ski) => {
            cert_ski(cert).is_some_and(|ski| ski == *want_ski)
        }
    }
}

fn verify_chain_to_trusted(
    leaf_der: &[u8],
    leaf: &Certificate,
    all_certs: &[(Vec<u8>, Certificate)],
    trusted_ders: &[Vec<u8>],
    gen_time: i64,
) -> bool {
    if trusted_ders.iter().any(|t| t.as_slice() == leaf_der) {
        return true;
    }
    let mut visited = HashSet::new();
    visited.insert(leaf_der.to_vec());
    walk_chain(leaf, all_certs, trusted_ders, gen_time, &mut visited, 0)
}

fn walk_chain(
    current: &Certificate,
    all_certs: &[(Vec<u8>, Certificate)],
    trusted_ders: &[Vec<u8>],
    gen_time: i64,
    visited: &mut HashSet<Vec<u8>>,
    intermediates_below: usize,
) -> bool {
    if intermediates_below > MAX_CHAIN_DEPTH {
        return false;
    }
    let child_sig_oid = current.signature_algorithm.oid.to_string();
    if is_sha1_oid(&child_sig_oid) {
        return false;
    }
    for (cand_der, cand) in all_certs {
        if cand.tbs_certificate.subject != current.tbs_certificate.issuer {
            continue;
        }
        if !cert_valid_at(cand, gen_time) {
            continue;
        }
        let (is_ca, path_len) = cert_ca_info(cand);
        if !is_ca {
            continue;
        }
        if let Some(pl) = path_len {
            if intermediates_below > pl {
                continue;
            }
        }
        if visited.contains(cand_der) {
            continue;
        }
        if !cert_signature_ok(current, cand) {
            continue;
        }
        if trusted_ders.iter().any(|t| t == cand_der) {
            return true;
        }
        visited.insert(cand_der.clone());
        let self_issued = cand.tbs_certificate.subject == cand.tbs_certificate.issuer;
        let next_below = if self_issued { intermediates_below } else { intermediates_below + 1 };
        if walk_chain(cand, all_certs, trusted_ders, gen_time, visited, next_below) {
            return true;
        }
        visited.remove(cand_der);
    }
    false
}

/// Verify a TimeStampToken (ContentInfo DER or TimeStampResp DER) over `expected_imprint`
/// (the 32-byte SHA-256 digest that was time-stamped). `trusted_tsa_certs_der` anchors trust.
/// Fails closed if `trusted_tsa_certs_der` is empty and explicitly rejects SHA-1.
pub fn verify_timestamp_token(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    trusted_tsa_certs_der: &[Vec<u8>],
) -> TimestampVerdict {
    match verify_inner(token_der, expected_imprint, trusted_tsa_certs_der) {
        Ok(v) => v,
        Err(e) => fail(e),
    }
}

fn verify_inner(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    trusted_tsa_certs_der: &[Vec<u8>],
) -> Result<TimestampVerdict, String> {
    if trusted_tsa_certs_der.is_empty() {
        return Err("no trusted TSA certificates configured".into());
    }

    let mut ci = parse_der(token_der)?;
    if ci.tag != 0x30 {
        return Err("ContentInfo is not a SEQUENCE".into());
    }
    // Auto-unwrap TimeStampResp (first child is PKIStatusInfo SEQUENCE 0x30).
    if ci.children.first().is_some_and(|n| n.tag == 0x30) {
        let status_info = &ci.children[0];
        let status_node = status_info.children.first().ok_or("PKIStatusInfo missing status")?;
        if status_node.tag != 0x02 || status_node.content.is_empty() {
            return Err("malformed PKIStatus".into());
        }
        let mut status = 0u32;
        for &b in status_node.content.iter().take(4) {
            status = (status << 8) | (b as u32);
        }
        if status != 0 && status != 1 {
            return Err(format!("TSA refused with PKIStatus {status}"));
        }
        let inner = ci.children.get(1).ok_or("TimeStampResp missing token")?;
        ci = parse_der(&inner.raw)?;
    }

    let ci_oid = ci.children.first().ok_or("ContentInfo missing contentType")?;
    let ci_body = ci.children.get(1).ok_or("ContentInfo missing content")?;
    if ci.children.len() != 2 || ci_oid.tag != 0x06 || oid_string(&ci_oid.content) != OID_SIGNED_DATA {
        return Err("not a CMS SignedData ContentInfo".into());
    }
    let signed_data = ci_body.children.first().ok_or("SignedData missing")?;
    if signed_data.tag != 0x30 {
        return Err("SignedData is not a SEQUENCE".into());
    }
    let encap = signed_data.children.get(2).ok_or("SignedData missing encapContentInfo")?;
    let encap_oid = encap.children.first().ok_or("encapContentInfo missing eContentType")?;
    if encap_oid.tag != 0x06 || oid_string(&encap_oid.content) != OID_TST_INFO {
        return Err("encapsulated content is not TSTInfo".into());
    }
    let tst_octet = encap
        .children
        .get(1)
        .and_then(|n| n.children.first())
        .ok_or("encapContentInfo missing eContent OCTET STRING")?;
    if tst_octet.tag != 0x04 {
        return Err("encapContentInfo eContent is not OCTET STRING".into());
    }
    let tst_info_der = tst_octet.content.clone();
    let tst = parse_der(&tst_info_der)?;
    let policy_node = tst.children.get(1).ok_or("TSTInfo missing policy")?;
    let imprint = tst.children.get(2).ok_or("TSTInfo missing messageImprint")?;
    let serial_node = tst.children.get(3).ok_or("TSTInfo missing serialNumber")?;
    let gen_time_node = tst.children.get(4).ok_or("TSTInfo missing genTime")?;

    let policy = oid_string(&policy_node.content);
    let imprint_alg_oid_node = imprint
        .children
        .first()
        .and_then(|n| n.children.first())
        .ok_or("messageImprint missing hashAlgorithm OID")?;
    let imprint_alg_oid = oid_string(&imprint_alg_oid_node.content);
    reject_sha1(&imprint_alg_oid, "MessageImprint.hashAlgorithm")?;
    if imprint_alg_oid != OID_SHA256 {
        return Err("messageImprint is not SHA-256".into());
    }
    let imprint_digest = imprint.children.get(1).ok_or("messageImprint missing hashedMessage")?;
    if imprint_digest.tag != 0x04 || imprint_digest.content.as_slice() != expected_imprint {
        return Err("messageImprint digest mismatch".into());
    }
    let serial_hex = hex(&serial_node.content);
    let gen_time = generalized_time_unix(&gen_time_node.content)?;

    // CMS SignedData uses tag [0] for certificates and ends with the signerInfos set.
    let mut cert_ders: Vec<Vec<u8>> = Vec::new();
    if let Some(rest) = signed_data.children.get(3..) {
        for child in rest {
            if child.tag == 0xa0 {
                for c in &child.children {
                    if c.tag == 0x30 {
                        cert_ders.push(c.raw.clone());
                    }
                }
            }
        }
    }
    let signer_infos = signed_data.children.last().ok_or("no signerInfos")?;
    if signer_infos.tag != 0x31 {
        return Err("signerInfos is not a SET".into());
    }
    let si = signer_infos.children.first().ok_or("empty signerInfos")?;
    let sid_node = si.children.get(1).ok_or("SignerInfo missing sid")?;
    let sid = if sid_node.tag == 0x30 && sid_node.children.len() == 2 {
        let issuer_node = &sid_node.children[0];
        let serial_node = &sid_node.children[1];
        if issuer_node.tag != 0x30 || serial_node.tag != 0x02 {
            return Err("malformed IssuerAndSerialNumber".into());
        }
        SignerSid::IssuerAndSerial { issuer_der: issuer_node.raw.clone(), serial: serial_node.content.clone() }
    } else if sid_node.tag == 0x80 && !sid_node.content.is_empty() {
        SignerSid::SubjectKeyIdentifier(sid_node.content.clone())
    } else {
        return Err("malformed SignerInfo.sid".into());
    };

    let mut idx = 2usize;
    let digest_alg_node = si
        .children
        .get(idx)
        .and_then(|n| n.children.first())
        .ok_or("SignerInfo missing digestAlgorithm")?;
    let digest_alg_oid = oid_string(&digest_alg_node.content);
    reject_sha1(&digest_alg_oid, "SignerInfo.digestAlgorithm")?;
    idx += 1;

    let mut signed_attrs_der: Option<Vec<u8>> = None;
    let mut message_digest_attr: Option<Vec<u8>> = None;
    let mut md_count = 0usize;
    let mut content_type_attr: Option<String> = None;
    let mut ct_count = 0usize;
    let next_child = si.children.get(idx).ok_or("SignerInfo truncated before signatureAlgorithm")?;
    if next_child.tag == 0xa0 {
        let mut der_set = next_child.raw.clone();
        if der_set.is_empty() {
            return Err("empty signedAttrs".into());
        }
        der_set[0] = 0x31; // [0] IMPLICIT -> SET OF tag for signature input
        signed_attrs_der = Some(der_set);
        for attr in &next_child.children {
            let Some(attr_oid) = attr.children.first() else {
                return Err("malformed signedAttr".into());
            };
            if attr_oid.tag != 0x06 {
                return Err("malformed signedAttr OID".into());
            }
            let oid = oid_string(&attr_oid.content);
            if oid == OID_MESSAGE_DIGEST {
                md_count += 1;
                let set = attr.children.get(1).ok_or("malformed messageDigest attribute")?;
                if set.tag != 0x31 || set.children.len() != 1 || set.children[0].tag != 0x04 {
                    return Err("malformed messageDigest attribute".into());
                }
                message_digest_attr = Some(set.children[0].content.clone());
            } else if oid == OID_CONTENT_TYPE_ATTR {
                ct_count += 1;
                let set = attr.children.get(1).ok_or("malformed contentType attribute")?;
                if set.tag != 0x31 || set.children.len() != 1 || set.children[0].tag != 0x06 {
                    return Err("malformed contentType attribute".into());
                }
                content_type_attr = Some(oid_string(&set.children[0].content));
            }
        }
        idx += 1;
    }
    let sig_alg_node = si
        .children
        .get(idx)
        .and_then(|n| n.children.first())
        .ok_or("SignerInfo missing signatureAlgorithm")?;
    if sig_alg_node.tag != 0x06 {
        return Err("SignerInfo missing signatureAlgorithm OID".into());
    }
    let sig_alg_oid = oid_string(&sig_alg_node.content);
    reject_sha1(&sig_alg_oid, "SignerInfo.signatureAlgorithm")?;
    idx += 1;
    let sig_node = si.children.get(idx).ok_or("SignerInfo missing signature")?;
    if sig_node.tag != 0x04 {
        return Err("SignerInfo signature is not OCTET STRING".into());
    }
    let signature_bytes = sig_node.content.clone();

    // RFC 5652 Section 5.3 requires signedAttrs for TSTInfo. When supplied, both messageDigest
    // and contentType (= id-ct-TSTInfo) must be unique. Otherwise this code verifies TSTInfo directly.
    if signed_attrs_der.is_some() {
        if md_count != 1 {
            return Err("signedAttrs missing unique messageDigest attribute".into());
        }
        if ct_count != 1 || content_type_attr.as_deref() != Some(OID_TST_INFO) {
            return Err("signedAttrs contentType is not id-ct-TSTInfo".into());
        }
        let md = message_digest_attr.as_deref().ok_or("signedAttrs missing messageDigest")?;
        let expected_md = compute_digest(&digest_alg_oid, &tst_info_der)?;
        if md != expected_md.as_slice() {
            return Err("signed messageDigest attribute does not cover the TSTInfo".into());
        }
    }

    // Candidate certs: trusted + embedded (deduplicated).
    let mut all_certs: Vec<(Vec<u8>, Certificate)> = Vec::new();
    let mut seen_ders: HashSet<Vec<u8>> = HashSet::new();
    for der_bytes in trusted_tsa_certs_der.iter().chain(cert_ders.iter()) {
        if seen_ders.insert(der_bytes.clone()) {
            if let Ok(c) = Certificate::from_der(der_bytes) {
                all_certs.push((der_bytes.clone(), c));
            }
        }
    }

    // SignerInfo.sid binding excludes unmatched certificates from signature checks.
    let sid_matched: Vec<&(Vec<u8>, Certificate)> = all_certs.iter().filter(|(_, c)| cert_matches_sid(c, &sid)).collect();
    if sid_matched.is_empty() {
        return Err("no certificate matches SignerInfo.sid".into());
    }

    let signed_input = signed_attrs_der.unwrap_or_else(|| tst_info_der.clone());
    let mut last_err = "no valid timeStamping-EKU certificate verifies the token signature".to_string();
    for (der_bytes, cert) in sid_matched {
        if !cert_has_timestamping_eku(cert) {
            last_err = "TSA signer certificate lacks id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8)".into();
            continue;
        }
        if !cert_valid_at(cert, gen_time) {
            last_err = "TSA signer certificate is not valid at token genTime".into();
            continue;
        }
        let pubkey = match cert_pub(cert) {
            Ok(pk) => pk,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if let Err(e) = validate_signer_sig_alg(&sig_alg_oid, &digest_alg_oid, &pubkey) {
            last_err = e;
            continue;
        }
        if !verify_sig(&pubkey, &digest_alg_oid, &signed_input, &signature_bytes) {
            last_err = "CMS signature does not verify".into();
            continue;
        }
        if !verify_chain_to_trusted(der_bytes, cert, &all_certs, trusted_tsa_certs_der, gen_time) {
            last_err = "TSA certificate chain does not anchor at a trusted TSA certificate".into();
            continue;
        }
        return Ok(TimestampVerdict {
            valid: true,
            gen_time_unix: Some(gen_time),
            policy: Some(policy),
            serial_hex: Some(serial_hex),
            detail: format!("TSA token verified, genTime {}", crate::js::utc_text(gen_time as f64)),
        });
    }

    Err(last_err)
}

fn cert_signature_ok(child: &Certificate, issuer: &Certificate) -> bool {
    let Ok(tbs_der) = child.tbs_certificate.to_der() else { return false };
    let Ok(pubkey) = cert_pub(issuer) else { return false };
    let Some(sig) = child.signature.as_bytes() else { return false };
    let sig_alg_oid = child.signature_algorithm.oid.to_string();
    if is_sha1_oid(&sig_alg_oid) {
        return false;
    }
    let Some(digest_oid) = sig_alg_digest_oid(&sig_alg_oid) else { return false };
    verify_sig(&pubkey, digest_oid, &tbs_der, sig)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
