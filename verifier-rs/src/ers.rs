//! Evidence Records (RFC 4998 ERS) in standard ASN.1/DER: encodes the same
//! renewal-chain data as the TS profile (Merkle root + chain of RFC 3161
//! tokens, where token[0] covers `root` and token[i] covers
//! `sha256(sha256(token[i-1]) || root)`) as an `EvidenceRecord ::= SEQUENCE {
//! version, digestAlgorithms, archiveTimeStampSequence }` so generic ASN.1
//! tooling (`openssl asn1parse`, Bouncy Castle) can read the structure.
//! The decoder strictly validates `version == 1`, non-empty `digestAlgorithms`
//! (rejecting SHA-1 and requiring SHA-256), ordered optional `[0]/[1]/[2]`
//! fields in `ArchiveTimeStamp`. Chain verification separately checks monotonically non-decreasing
//! `genTime` across renewal links.

use sha2::{Digest, Sha256};

use crate::rfc3161::{oid_string, parse_der as der_parse, verify_timestamp_token};

pub const OID_SHA256_STR: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA1_STR: &str = "1.3.14.3.2.26";

/// The logical record, shape-compatible with the TS profile.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceRecordData {
    pub root: [u8; 32],
    pub leaf_count: u64,
    /// RFC 3161 tokens (ContentInfo DER) in renewal order.
    pub timestamp_tokens: Vec<Vec<u8>>,
}

// RFC 4998 structures (subset emitted/accepted):
// EvidenceRecord ::= SEQUENCE {
//   version INTEGER { v1(1) },
//   digestAlgorithms SEQUENCE OF AlgorithmIdentifier,
//   archiveTimeStampSequence ArchiveTimeStampSequence }
// ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
// ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp
// ArchiveTimeStamp ::= SEQUENCE {
//   digestAlgorithm [0] AlgorithmIdentifier OPTIONAL,
//   attributes [1] SEQUENCE OF Attribute OPTIONAL,
//   reducedHashtree [2] SEQUENCE OF PartialHashtree OPTIONAL,
//   timeStamp ContentInfo }

fn sha256_alg_id_der() -> Vec<u8> {
    tlv(0x30, &tlv(0x06, &[96, 134, 72, 1, 101, 3, 4, 2, 1]))
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut v = len;
        while v > 0 {
            bytes.push((v & 0xff) as u8);
            v >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend(*p);
    }
    tlv(0x30, &content)
}

/// Encode the record as DER EvidenceRecord (RFC 4998). The reducedHashtree
/// is omitted. The record covers one Merkle root. The caller supplies the root and leaf count
/// separately when decoding.
pub fn encode_ers(rec: &EvidenceRecordData) -> Result<Vec<u8>, String> {
    if rec.timestamp_tokens.is_empty() {
        return Err("evidence record needs at least one timestamp".into());
    }
    for token in &rec.timestamp_tokens {
        der_parse(token)?;
    }
    let version = tlv(0x02, &[1]);
    let algs = seq(&[&sha256_alg_id_der()]);
    let stamps: Vec<Vec<u8>> = rec.timestamp_tokens.iter().map(|t| seq(&[t])).collect();
    let stamp_refs: Vec<&[u8]> = stamps.iter().map(Vec::as_slice).collect();
    let chain = seq(&stamp_refs);
    let sequence = seq(&[&chain]);
    Ok(seq(&[&version, &algs, &sequence]))
}

/// Decode DER EvidenceRecord bytes with strict validation of:
/// - outer SEQUENCE tag (`0x30`),
/// - `version == 1` (INTEGER),
/// - `digestAlgorithms` non-empty SEQUENCE of AlgorithmIdentifier containing SHA-256 and no SHA-1,
/// - `archiveTimeStampSequence` containing valid ArchiveTimeStamp elements (accepting optional
///   RFC 4998 `[0]`, `[1]`, `[2]` fields in ascending tag order before the mandatory `timeStamp` SEQUENCE).
pub fn decode_ers(der_bytes: &[u8], root: [u8; 32], leaf_count: u64) -> Result<EvidenceRecordData, String> {
    let top = der_parse(der_bytes)?;
    if top.tag != 0x30 {
        return Err("EvidenceRecord is not a SEQUENCE".into());
    }
    if top.children.len() < 3 {
        return Err("EvidenceRecord has too few fields".into());
    }
    // 1. Validate version == 1 (RFC 4998 Section 3: version INTEGER { v1(1) })
    let ver = &top.children[0];
    if ver.tag != 0x02 || ver.content != [1] {
        return Err("EvidenceRecord version must be 1".into());
    }
    // 2. Validate digestAlgorithms (non-empty SEQUENCE OF AlgorithmIdentifier, SHA-256 present, no SHA-1)
    let digest_algs = &top.children[1];
    if digest_algs.tag != 0x30 || digest_algs.children.is_empty() {
        return Err("EvidenceRecord digestAlgorithms must be a non-empty SEQUENCE".into());
    }
    let mut has_sha256 = false;
    for alg_node in &digest_algs.children {
        if alg_node.tag != 0x30 {
            return Err("EvidenceRecord digestAlgorithms entry is not an AlgorithmIdentifier SEQUENCE".into());
        }
        let oid_node = alg_node.children.first().ok_or("EvidenceRecord AlgorithmIdentifier missing OID")?;
        if oid_node.tag != 0x06 {
            return Err("EvidenceRecord AlgorithmIdentifier OID has wrong tag".into());
        }
        let oid = oid_string(&oid_node.content);
        if oid == OID_SHA1_STR {
            return Err("sha1_forbidden: EvidenceRecord digestAlgorithms forbids SHA-1".into());
        }
        if oid == OID_SHA256_STR {
            has_sha256 = true;
        }
    }
    if !has_sha256 {
        return Err("EvidenceRecord digestAlgorithms must include SHA-256".into());
    }
    // 3. Locate archiveTimeStampSequence (child 2, or after optional cryptoInfos [0] / encryptionInfo [1])
    let mut seq_idx = 2usize;
    while seq_idx < top.children.len() && matches!(top.children[seq_idx].tag, 0xa0 | 0xa1) {
        seq_idx += 1;
    }
    let seq_node = top.children.get(seq_idx).ok_or("EvidenceRecord missing archiveTimeStampSequence")?;
    if seq_node.tag != 0x30 {
        return Err("EvidenceRecord archiveTimeStampSequence is not a SEQUENCE".into());
    }
    let mut tokens = Vec::new();
    for chain_node in &seq_node.children {
        if chain_node.tag != 0x30 || chain_node.children.is_empty() {
            return Err("EvidenceRecord ArchiveTimeStampChain is not a non-empty SEQUENCE".into());
        }
        for ats in &chain_node.children {
            if ats.tag != 0x30 || ats.children.is_empty() {
                return Err("empty or malformed ArchiveTimeStamp".into());
            }
            // Validate optional [0], [1], [2] tags appear strictly in order before final ContentInfo (0x30).
            let mut last_opt_tag: u8 = 0;
            let last_idx = ats.children.len() - 1;
            for child in &ats.children[..last_idx] {
                if !matches!(child.tag, 0xa0 | 0xa1 | 0xa2) || child.tag <= last_opt_tag {
                    return Err("ArchiveTimeStamp contains unexpected or out-of-order optional field".into());
                }
                last_opt_tag = child.tag;
            }
            let ts = &ats.children[last_idx];
            if ts.tag != 0x30 {
                return Err("ArchiveTimeStamp timeStamp is not a ContentInfo SEQUENCE".into());
            }
            tokens.push(ts.raw.clone());
        }
    }
    if tokens.is_empty() {
        return Err("no timestamps in EvidenceRecord".into());
    }
    Ok(EvidenceRecordData { root, leaf_count, timestamp_tokens: tokens })
}

/// Verify the renewal chain: token[0] covers `rec.root`; token[i] covers
/// `sha256(sha256(token[i-1]) || rec.root)`. Every token must verify via
/// RFC 3161 against trusted TSA certs and carry monotonically non-decreasing `genTime`.
pub fn verify_ers_chain(
    rec: &EvidenceRecordData,
    trusted_tsa_certs_der: &[Vec<u8>],
) -> Result<Vec<i64>, String> {
    if rec.timestamp_tokens.is_empty() {
        return Err("evidence record has no timestamp tokens".into());
    }
    let mut covers = rec.root;
    let mut times = Vec::with_capacity(rec.timestamp_tokens.len());
    let mut prev_time: Option<i64> = None;
    for (i, token) in rec.timestamp_tokens.iter().enumerate() {
        let v = verify_timestamp_token(token, &covers, trusted_tsa_certs_der);
        if !v.valid {
            return Err(format!("timestamp {i} invalid: {}", v.detail));
        }
        let gen_time = v.gen_time_unix.ok_or("token without genTime")?;
        if let Some(prev) = prev_time {
            if gen_time < prev {
                return Err(format!("timestamp {i} genTime ({gen_time}) regressed below previous genTime ({prev})"));
            }
        }
        prev_time = Some(gen_time);
        times.push(gen_time);
        let prev_digest = Sha256::digest(token);
        let mut h = Sha256::new();
        h.update(prev_digest);
        h.update(rec.root);
        covers = h.finalize().into();
    }
    Ok(times)
}
