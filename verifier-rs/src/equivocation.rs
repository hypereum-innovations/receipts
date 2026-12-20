//! Cryptographic Equivocation Proof Verification for C2SP transparency logs,
//! mirroring `cli/src/core/equivocation.ts`.

use crate::merkle::{classify_consistency, sha256, ConsistencyProof, ConsistencyResult};
use crate::note::{
    note_key_id, parse_checkpoint, verify_checkpoint_signatures_detailed, NoteVerifier, NOTE_KEY_ECDSA_P256,
    NOTE_KEY_ED25519,
};
use crate::shard::parse_log_origin;
use crate::trust::TrustRoots;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EquivocationCheckpointSummary {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub signer_key_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EquivocationReport {
    pub verdict: &'static str,
    pub equivocation_proven: bool,
    pub origin: Option<String>,
    pub checkpoint_a: Option<EquivocationCheckpointSummary>,
    pub checkpoint_b: Option<EquivocationCheckpointSummary>,
    pub reason: String,
}

impl EquivocationReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|e| format!("{{\"error\":{}}}", crate::js::json_quote(&e.to_string())))
    }
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn log_verifiers_for_origin(trust: &TrustRoots, origin: &str) -> Vec<NoteVerifier> {
    let direct: Vec<NoteVerifier> = trust
        .note_verifiers
        .iter()
        .filter(|v| v.name == origin && (v.key_type == NOTE_KEY_ED25519 || v.key_type == NOTE_KEY_ECDSA_P256))
        .cloned()
        .collect();
    if !direct.is_empty() {
        return direct;
    }
    if let Ok(parsed) = parse_log_origin(origin) {
        if parsed.is_shard() {
            return trust
                .note_verifiers
                .iter()
                .filter(|v| v.name == parsed.anchor && v.key_type == NOTE_KEY_ED25519 && v.public_key.len() == 32)
                .map(|v| NoteVerifier {
                    name: origin.to_string(),
                    key_id: note_key_id(origin, NOTE_KEY_ED25519, &v.public_key),
                    key_type: NOTE_KEY_ED25519,
                    public_key: v.public_key.clone(),
                })
                .collect();
        }
    }
    Vec::new()
}

/// Compare two signed checkpoints from the same log for cryptographic equivocation.
/// `EQUIVOCATION_PROVEN` only when the checkpoints and the supplied nodes prove it: the same size with different
/// roots, a signed empty tree whose root is not the empty-tree root, or, at unequal nonzero sizes, a proof for
/// exactly those sizes whose nodes rebuild the larger root and give another root at the smaller size
/// (`classify_consistency` gives `Conflict`). Any other proof that does not verify, and a proof for other sizes, is
/// `INVALID_INPUT`. When the smaller size is a power of two, a standard proof cannot show a conflict.
pub fn verify_equivocation(
    checkpoint_a: &str,
    checkpoint_b: &str,
    trust: &TrustRoots,
    consistency_proof: Option<&ConsistencyProof>,
) -> EquivocationReport {
    let empty_root = sha256(&[]);
    let cp_a = match parse_checkpoint(checkpoint_a) {
        Ok(c) => c,
        Err(e) => {
            return EquivocationReport {
                verdict: "INVALID_INPUT",
                equivocation_proven: false,
                origin: None,
                checkpoint_a: None,
                checkpoint_b: None,
                reason: format!("checkpoint A failed to parse: {}", e),
            }
        }
    };
    let mut summary_a = EquivocationCheckpointSummary {
        origin: cp_a.origin.clone(),
        tree_size: cp_a.tree_size,
        root_hash: hex_bytes(&cp_a.root),
        signer_key_ids: Vec::new(),
    };
    let cp_b = match parse_checkpoint(checkpoint_b) {
        Ok(c) => c,
        Err(e) => {
            return EquivocationReport {
                verdict: "INVALID_INPUT",
                equivocation_proven: false,
                origin: None,
                checkpoint_a: Some(summary_a),
                checkpoint_b: None,
                reason: format!("checkpoint B failed to parse: {}", e),
            }
        }
    };
    let mut summary_b = EquivocationCheckpointSummary {
        origin: cp_b.origin.clone(),
        tree_size: cp_b.tree_size,
        root_hash: hex_bytes(&cp_b.root),
        signer_key_ids: Vec::new(),
    };

    if cp_a.origin != cp_b.origin {
        return EquivocationReport {
            verdict: "INVALID_INPUT",
            equivocation_proven: false,
            origin: None,
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("checkpoints have different origins: {} vs {}", cp_a.origin, cp_b.origin),
        };
    }

    let origin = cp_a.origin.clone();
    let verifiers = log_verifiers_for_origin(trust, &origin);
    if verifiers.is_empty() {
        return EquivocationReport {
            verdict: "CANNOT_CHECK",
            equivocation_proven: false,
            origin: Some(origin.clone()),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("no trusted log key pinned for origin {}", origin),
        };
    }

    let (_, valid_a, kids_a, _) = match verify_checkpoint_signatures_detailed(checkpoint_a, &verifiers) {
        Ok(v) => v,
        Err(e) => {
            return EquivocationReport {
                verdict: "INVALID_INPUT",
                equivocation_proven: false,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: e,
            }
        }
    };
    let (_, valid_b, kids_b, _) = match verify_checkpoint_signatures_detailed(checkpoint_b, &verifiers) {
        Ok(v) => v,
        Err(e) => {
            return EquivocationReport {
                verdict: "INVALID_INPUT",
                equivocation_proven: false,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: e,
            }
        }
    };
    summary_a.signer_key_ids = kids_a;
    summary_b.signer_key_ids = kids_b;

    if !valid_a {
        return EquivocationReport {
            verdict: "INVALID_INPUT",
            equivocation_proven: false,
            origin: Some(origin.clone()),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("checkpoint A does not carry a valid origin-bound log signature for {}", origin),
        };
    }
    if !valid_b {
        return EquivocationReport {
            verdict: "INVALID_INPUT",
            equivocation_proven: false,
            origin: Some(origin.clone()),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("checkpoint B does not carry a valid origin-bound log signature for {}", origin),
        };
    }

    if cp_a.tree_size == cp_b.tree_size {
        if cp_a.root != cp_b.root {
            let ra = summary_a.root_hash.clone();
            let rb = summary_b.root_hash.clone();
            return EquivocationReport {
                verdict: "EQUIVOCATION_PROVEN",
                equivocation_proven: true,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: format!("direct split-view fork at tree size {}: root {} != {}", cp_a.tree_size, ra, rb),
            };
        }
        if cp_a.tree_size == 0 && cp_a.root.as_slice() != empty_root.as_slice() {
            let ra = summary_a.root_hash.clone();
            return EquivocationReport {
                verdict: "EQUIVOCATION_PROVEN",
                equivocation_proven: true,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: format!("signed empty tree (size 0) carries invalid root hash {}", ra),
            };
        }
        return EquivocationReport {
            verdict: "CONSISTENT",
            equivocation_proven: false,
            origin: Some(origin),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("checkpoints are identical at tree size {}", cp_a.tree_size),
        };
    }

    let (smaller, larger) = if cp_a.tree_size < cp_b.tree_size { (&cp_a, &cp_b) } else { (&cp_b, &cp_a) };

    if smaller.tree_size == 0 {
        if smaller.root.as_slice() != empty_root.as_slice() {
            return EquivocationReport {
                verdict: "EQUIVOCATION_PROVEN",
                equivocation_proven: true,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: format!(
                    "signed empty tree (size 0) carries invalid root hash {} (expected {})",
                    hex_bytes(&smaller.root),
                    hex_bytes(&empty_root)
                ),
            };
        }
        if let Some(p) = consistency_proof {
            if p.first_size != 0.0 || p.second_size != larger.tree_size as f64 || !p.hashes.is_empty() {
                return EquivocationReport {
                    verdict: "INVALID_INPUT",
                    equivocation_proven: false,
                    origin: Some(origin),
                    checkpoint_a: Some(summary_a),
                    checkpoint_b: Some(summary_b),
                    reason: format!("malformed consistency proof from empty tree size 0 to {}", larger.tree_size),
                };
            }
        }
        return EquivocationReport {
            verdict: "CONSISTENT",
            equivocation_proven: false,
            origin: Some(origin),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("valid empty tree (size 0) is consistent with tree size {}", larger.tree_size),
        };
    }

    let Some(proof) = consistency_proof else {
        return EquivocationReport {
            verdict: "CANNOT_CHECK",
            equivocation_proven: false,
            origin: Some(origin),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!("tree sizes differ ({} vs {}) and no consistency proof was supplied", smaller.tree_size, larger.tree_size),
        };
    };

    if proof.first_size != smaller.tree_size as f64 || proof.second_size != larger.tree_size as f64 {
        return EquivocationReport {
            verdict: "INVALID_INPUT",
            equivocation_proven: false,
            origin: Some(origin),
            checkpoint_a: Some(summary_a),
            checkpoint_b: Some(summary_b),
            reason: format!(
                "consistency proof is for tree sizes {} -> {}, expected {} -> {}",
                crate::js::number_to_string(proof.first_size),
                crate::js::number_to_string(proof.second_size),
                smaller.tree_size,
                larger.tree_size
            ),
        };
    }

    match classify_consistency(proof, &smaller.root, &larger.root) {
        ConsistencyResult::Conflict => {
            return EquivocationReport {
                verdict: "EQUIVOCATION_PROVEN",
                equivocation_proven: true,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: format!(
                    "RFC 9162 consistency proof nodes rebuild the signed root at tree size {} and give another root at tree size {}",
                    larger.tree_size, smaller.tree_size
                ),
            };
        }
        ConsistencyResult::Unbound => {
            return EquivocationReport {
                verdict: "INVALID_INPUT",
                equivocation_proven: false,
                origin: Some(origin),
                checkpoint_a: Some(summary_a),
                checkpoint_b: Some(summary_b),
                reason: format!(
                    "RFC 9162 consistency proof nodes do not rebuild the signed root at tree size {}, which shows nothing about the log between tree sizes {} and {}",
                    larger.tree_size, smaller.tree_size, larger.tree_size
                ),
            };
        }
        ConsistencyResult::Consistent => {}
    }

    EquivocationReport {
        verdict: "CONSISTENT",
        equivocation_proven: false,
        origin: Some(origin),
        checkpoint_a: Some(summary_a),
        checkpoint_b: Some(summary_b),
        reason: format!(
            "RFC 9162 consistency proof verifies from tree size {} to {}",
            smaller.tree_size, larger.tree_size
        ),
    }
}
