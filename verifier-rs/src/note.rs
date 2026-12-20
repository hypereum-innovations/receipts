//! Signed notes and checkpoints, decoded strictly (c2sp.org/signed-note, tlog-checkpoint,
//! tlog-cosignature), as `cli/src/core/checkpoint.ts` and `cli/src/core/strict.ts` decode them:
//! - the note is valid UTF-8 (a `&str` always is) with no character below U+0020 except newline,
//! - its text ends at the last empty line, and the signature lines follow, each ending with a newline,
//! - a key name is non-empty, with no Unicode space (the White_Space property) and no plus sign;
//! - base64 is the standard alphabet with padding, in its one canonical form;
//! - the tree size is an ASCII decimal with no leading zero, at most 2^53 - 1 (the TS bound);
//! - a checkpoint has at least three lines (origin, tree size, root hash), none of them empty;
//! - key type 0x04 is a timestamped Ed25519 cosignature: a 32-byte key, an 8-byte time and a
//!   64-byte signature. A P-256 key there is refused.
//!
//! Every rule reads bytes, code points and Unicode properties, never words. Nothing is repaired.
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

pub const NOTE_KEY_ED25519: u8 = 0x01;
pub const NOTE_KEY_ECDSA_P256: u8 = 0x02;
pub const NOTE_KEY_COSIGNATURE: u8 = 0x04;

/// The largest tree size both verifiers read (`Number.MAX_SAFE_INTEGER` in TS).
pub const MAX_TREE_SIZE: u64 = 9_007_199_254_740_991;

/// One signature line: the key name, the 4-byte key id and the signature bytes after it.
#[derive(Clone, Debug, PartialEq)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: [u8; 4],
    pub signature: Vec<u8>,
}

/// A parsed checkpoint: the origin, the tree size, the root hash, the signed body (with its final newline) and
/// the signature lines.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root: [u8; 32],
    pub body: String,
    pub signatures: Vec<NoteSignature>,
}

/// A note verifier key "name+id+base64(type || key)".
#[derive(Clone, Debug, PartialEq)]
pub struct NoteVerifier {
    pub name: String,
    pub key_id: [u8; 4],
    pub key_type: u8,
    pub public_key: Vec<u8>,
}

/// One cosignature line from a known witness: its name, its time and whether it verifies.
#[derive(Clone, Debug, PartialEq)]
pub struct Cosignature {
    pub name: String,
    pub timestamp: u64,
    pub valid: bool,
}

/// Decode standard base64 with padding, refusing every non-canonical form (the `STANDARD` engine requires
/// canonical padding and zero trailing bits, and refuses any byte outside the alphabet).
pub fn decode_base64_strict(text: &str, what: &str) -> Result<Vec<u8>, String> {
    // As in strict.ts, the standard alphabet forms groups of four. Only the last group can carry padding.
    let b = text.as_bytes();
    let symbol = |c: &u8| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/';
    let shaped = b.len() % 4 == 0
        && b.chunks(4).enumerate().all(|(i, g)| {
            let last = i == b.len() / 4 - 1;
            match (g[2], g[3]) {
                (b'=', b'=') if last => symbol(&g[0]) && symbol(&g[1]),
                (_, b'=') if last => g[..3].iter().all(symbol),
                _ => g.iter().all(symbol),
            }
        });
    if !shaped {
        return Err(format!("{} is not canonical base64 (the standard alphabet with padding)", what));
    }
    STANDARD
        .decode(text)
        .map_err(|_| format!("{} is not canonical base64 (the unused bits of its last symbol are not zero)", what))
}

/// Parse a tree size: ASCII digits, no sign, no prefix, no leading zero, at most 2^53 - 1.
pub fn parse_tree_size(text: &str, what: &str) -> Result<u64, String> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return Err(format!("{} is not an ASCII decimal without leading zeros", what));
    }
    match text.parse::<u64>() {
        Ok(n) if n <= MAX_TREE_SIZE => Ok(n),
        _ => Err(format!("{} is out of range", what)),
    }
}

/// Reject code points below U+0020 except LF.
pub fn check_note_text(text: &str, what: &str) -> Result<(), String> {
    if text.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return Err(format!("{} holds an ASCII control character other than newline", what));
    }
    Ok(())
}

/// Decode the bytes of a signed note: valid UTF-8, then the text rule.
pub fn note_text_from_bytes(bytes: &[u8], what: &str) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", what))?;
    check_note_text(text, what)?;
    Ok(text.to_string())
}

/// A signed-note key name: non-empty, with no Unicode space and no plus sign.
pub fn is_key_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c == '+')
}

/// Parse a signed note into its text (ending with its newline) and its signature lines.
pub fn parse_signed_note(text: &str) -> Result<(String, Vec<NoteSignature>), String> {
    check_note_text(text, "signed note")?;
    // The text may itself hold empty lines: it ends at the last one, and the signature lines follow.
    let sep = text.rfind("\n\n").ok_or("signed note has no signature block")?;
    let body = &text[..sep + 1];
    let sig_block = &text[sep + 2..];
    let Some(lines) = sig_block.strip_suffix('\n') else {
        return Err("signed note: the signature lines must end with a newline".into());
    };
    let mut signatures = Vec::new();
    for line in lines.split('\n') {
        let rest = line.strip_prefix("— ").ok_or("bad signature line")?;
        let (name, b64) = rest.split_once(' ').ok_or("bad signature line")?;
        if !is_key_name(name) {
            return Err("signature line: the key name holds a Unicode space or is empty".into());
        }
        let raw = decode_base64_strict(b64, "signature line")?;
        if raw.len() < 5 {
            return Err("signature too short".into());
        }
        let mut key_id = [0u8; 4];
        key_id.copy_from_slice(&raw[..4]);
        signatures.push(NoteSignature { name: name.to_string(), key_id, signature: raw[4..].to_vec() });
    }
    Ok((body.to_string(), signatures))
}

/// Parse a checkpoint: a strict signed note whose text is the origin, the tree size, the root hash and extension
/// lines, none of them empty.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, String> {
    let (body, signatures) = parse_signed_note(text)?;
    let lines: Vec<&str> = body[..body.len() - 1].split('\n').collect();
    if lines.len() < 3 {
        return Err("checkpoint body too short".into());
    }
    if lines.iter().any(|l| l.is_empty()) {
        return Err("checkpoint body holds an empty line".into());
    }
    let tree_size = parse_tree_size(lines[1], "checkpoint tree size")?;
    let root_vec = decode_base64_strict(lines[2], "checkpoint root hash")?;
    if root_vec.len() != 32 {
        return Err("bad checkpoint root length".into());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_vec);
    Ok(Checkpoint { origin: lines[0].to_string(), tree_size, root, body, signatures })
}

/// Parse a note verifier key strictly. Types 0x01 and 0x04 carry a 32-byte Ed25519 key.
pub fn parse_note_verifier(s: &str) -> Result<NoteVerifier, String> {
    // The base64 key may itself hold '+', so split on the first two '+' only.
    let first = s.find('+').filter(|&i| i > 0).ok_or("bad note verifier string")?;
    let second = s[first + 1..].find('+').map(|i| i + first + 1).ok_or("bad note verifier string")?;
    let name = &s[..first];
    let id_hex = &s[first + 1..second];
    if !is_key_name(name) {
        return Err("note verifier: the key name holds a Unicode space or is empty".into());
    }
    if id_hex.len() != 8 || !id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("note verifier: the key id is not 8 hex digits".into());
    }
    let mut key_id = [0u8; 4];
    for (i, chunk) in id_hex.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        key_id[i] = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
    }
    let key = decode_base64_strict(&s[second + 1..], "note verifier key")?;
    if key.len() < 2 {
        return Err("note verifier: no key after the type byte".into());
    }
    let key_type = key[0];
    let public_key = key[1..].to_vec();
    if (key_type == NOTE_KEY_ED25519 || key_type == NOTE_KEY_COSIGNATURE) && public_key.len() != 32 {
        return Err(format!(
            "note verifier: key type 0x0{:x} takes a 32-byte Ed25519 key, not {} bytes",
            key_type,
            public_key.len()
        ));
    }
    Ok(NoteVerifier { name: name.to_string(), key_id, key_type, public_key })
}

/// The key id C2SP recommends: SHA-256(name || 0x0A || type || key)[:4].
pub fn note_key_id(name: &str, key_type: u8, public_key: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0a, key_type]);
    h.update(public_key);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

fn ed25519_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let (Ok(kb), Ok(sb)) = (<[u8; 32]>::try_from(key), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    match VerifyingKey::from_bytes(&kb) {
        Ok(vk) => vk.verify(msg, &Signature::from_bytes(&sb)).is_ok(),
        Err(_) => false,
    }
}

fn p256_verify(point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_sec1_bytes(point) else {
        return false;
    };
    // A 64-byte signature is r || s; anything else is DER, as a KMS returns it.
    let parsed = if sig.len() == 64 { Signature::from_slice(sig) } else { Signature::from_der(sig) };
    match parsed {
        Ok(s) => vk.verify(msg, &s).is_ok(),
        Err(_) => false,
    }
}

/// Verify a checkpoint's signature lines against note verifier keys, returning the parsed checkpoint,
/// whether a known origin-bound log key signed the body, the hex key IDs of valid origin-bound log
/// signers, and each cosignature line from a known witness (0x04).
pub fn verify_checkpoint_signatures_detailed(
    text: &str,
    verifiers: &[NoteVerifier],
) -> Result<(Checkpoint, bool, Vec<String>, Vec<Cosignature>), String> {
    let cp = parse_checkpoint(text)?;
    let mut log_valid = false;
    let mut log_signer_key_ids: Vec<String> = Vec::new();
    let mut cosignatures = Vec::new();
    for sig in &cp.signatures {
        let Some(v) = verifiers.iter().find(|v| v.name == sig.name && v.key_id == sig.key_id) else {
            continue;
        };
        match v.key_type {
            NOTE_KEY_ED25519 => {
                // Both Ed25519 and P-256 log signatures must bind to cp.origin to prevent cross-log origin confusion.
                if v.name != cp.origin || sig.name != cp.origin {
                    continue;
                }
                if ed25519_verify(&v.public_key, cp.body.as_bytes(), &sig.signature) {
                    log_valid = true;
                    let hex_id: String = sig.key_id.iter().map(|b| format!("{:02x}", b)).collect();
                    if !log_signer_key_ids.contains(&hex_id) {
                        log_signer_key_ids.push(hex_id);
                    }
                }
            }
            NOTE_KEY_ECDSA_P256 => {
                if v.name != cp.origin || sig.name != cp.origin {
                    continue;
                }
                if p256_verify(&v.public_key, cp.body.as_bytes(), &sig.signature) {
                    log_valid = true;
                    let hex_id: String = sig.key_id.iter().map(|b| format!("{:02x}", b)).collect();
                    if !log_signer_key_ids.contains(&hex_id) {
                        log_signer_key_ids.push(hex_id);
                    }
                }
            }
            NOTE_KEY_COSIGNATURE => {
                if sig.signature.len() != 72 {
                    cosignatures.push(Cosignature { name: sig.name.clone(), timestamp: 0, valid: false });
                    continue;
                }
                let mut ts = [0u8; 8];
                ts.copy_from_slice(&sig.signature[..8]);
                let ts = u64::from_be_bytes(ts);
                let msg = format!("cosignature/v1\ntime {}\n{}", ts, cp.body);
                let valid = ed25519_verify(&v.public_key, msg.as_bytes(), &sig.signature[8..]);
                cosignatures.push(Cosignature { name: sig.name.clone(), timestamp: ts, valid });
            }
            _ => {}
        }
    }
    Ok((cp, log_valid, log_signer_key_ids, cosignatures))
}

/// Verify a checkpoint's signature lines against note verifier keys, as `verifyCheckpointSignatures` does in TS:
/// whether a known origin-bound log key (0x01 Ed25519 or 0x02 ECDSA P-256) signed the body, and each cosignature
/// line from a known witness (0x04) with its time and whether it verifies. Lines from unknown keys are ignored.
pub fn verify_checkpoint_signatures(
    text: &str,
    verifiers: &[NoteVerifier],
) -> Result<(Checkpoint, bool, Vec<Cosignature>), String> {
    let (cp, log_valid, _, cosignatures) = verify_checkpoint_signatures_detailed(text, verifiers)?;
    Ok((cp, log_valid, cosignatures))
}
