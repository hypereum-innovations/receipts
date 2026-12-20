//! RFC 9162 Merkle proofs, as in `cli/src/core/merkle.ts`. Indices and sizes are the numbers the TS core holds (f64), halved
//! with a floor division as merkle.ts does, so a size past 32 bits and a size no decoder should give (a fraction,
//! an infinity) take the same path in both verifiers. Path hashes keep their length: a format 1 receipt may
//! carry hashes of any length, and they are hashed as they are.
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// The leaf hash: SHA-256 over 0x00 and the leaf bytes.
pub fn leaf_hash(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().to_vec()
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().to_vec()
}

fn half(n: f64) -> f64 {
    (n / 2.0).floor()
}

fn is_power_of_two(n: f64) -> bool {
    let mut k = 1.0f64;
    while k < n {
        k *= 2.0;
    }
    k == n
}

#[derive(Clone, Debug, PartialEq)]
pub struct InclusionProof {
    pub tree_size: f64,
    pub leaf_index: f64,
    pub hashes: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConsistencyProof {
    pub first_size: f64,
    pub second_size: f64,
    pub hashes: Vec<Vec<u8>>,
}

/// `verifyInclusion` checks that the path takes the leaf hash to the root and ends at the reported tree size.
pub fn verify_inclusion(leaf: &[u8], proof: &InclusionProof, root: &[u8]) -> bool {
    let (tree_size, leaf_index) = (proof.tree_size, proof.leaf_index);
    let integer = |x: f64| x.is_finite() && x.fract() == 0.0;
    if !integer(leaf_index) || !integer(tree_size) || leaf_index < 0.0 || leaf_index >= tree_size || tree_size < 1.0 {
        return false;
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1.0;
    let mut r = leaf.to_vec();
    for p in &proof.hashes {
        if sn == 0.0 {
            return false;
        }
        if fn_ % 2.0 == 1.0 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ % 2.0 == 0.0 && fn_ != 0.0 {
                fn_ = half(fn_);
                sn = half(sn);
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ = half(fn_);
        sn = half(sn);
    }
    sn == 0.0 && r == root
}

/// What a consistency proof shows about two roots: see `classify_consistency`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsistencyResult {
    Consistent,
    Conflict,
    Unbound,
}

/// Classifies a consistency proof against two signed roots under RFC 9162 Section 2.1.4.2, as `classifyConsistency`
/// in merkle.ts does.
///
/// - `Consistent`: for 0 < first size < second size, the path has the length the two sizes require and its nodes
///   rebuild both roots. For equal sizes, the path is empty and the two roots are equal.
/// - `Conflict`: for 0 < first size < second size, the path has the right length and its nodes rebuild the second
///   root, but the root they give for the first size is not the first root.
/// - `Unbound`: anything else.
///
/// Why `Conflict` is a proof and `Unbound` is not. A leaf is hashed with the prefix 0x00 and an interior node with
/// 0x01 (RFC 9162 Section 2.1.1), and the two sizes fix the shape of the path: which node joins on which side at
/// each step. If the nodes rebuild the second root along that shape, they are the nodes of the tree that the second
/// root signs, unless SHA-256 collides. The root they give for the first size is then the root of the first entries
/// of that tree. If it differs from the first root, the two signed roots cover two histories that cannot both be one
/// append-only log, and anyone can check it from the two roots and the nodes. If the nodes do not rebuild the second
/// root, nothing ties them to that tree, so a changed, shortened or lengthened path, a proof for other sizes and a
/// fork all look alike and none of them shows anything about the log.
///
/// When the first size is a power of two, Section 2.1.4.2 starts the computation from the first root itself and the
/// root for the first size is never recomputed, so the path carries no node that could contradict the first root.
/// Such a pair gives `Consistent` or `Unbound`, never `Conflict`.
pub fn classify_consistency(proof: &ConsistencyProof, first_root: &[u8], second_root: &[u8]) -> ConsistencyResult {
    let (first_size, second_size) = (proof.first_size, proof.second_size);
    let mut hashes: Vec<Vec<u8>> = proof.hashes.clone();
    if first_size == second_size {
        return if hashes.is_empty() && first_root == second_root {
            ConsistencyResult::Consistent
        } else {
            ConsistencyResult::Unbound
        };
    }
    if first_size < 1.0 || first_size >= second_size {
        return ConsistencyResult::Unbound;
    }
    if is_power_of_two(first_size) {
        hashes.insert(0, first_root.to_vec());
    }
    if hashes.is_empty() {
        return ConsistencyResult::Unbound;
    }
    let mut fn_ = first_size - 1.0;
    let mut sn = second_size - 1.0;
    while fn_ % 2.0 == 1.0 {
        fn_ = half(fn_);
        sn = half(sn);
    }
    let mut fr = hashes[0].clone();
    let mut sr = hashes[0].clone();
    for c in &hashes[1..] {
        // A node left over after the path reached the top: the path is longer than the sizes allow.
        if sn == 0.0 {
            return ConsistencyResult::Unbound;
        }
        if fn_ % 2.0 == 1.0 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fn_ % 2.0 == 0.0 && fn_ != 0.0 {
                fn_ = half(fn_);
                sn = half(sn);
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ = half(fn_);
        sn = half(sn);
    }
    // The path ended below the top: it is shorter than the sizes require.
    if sn != 0.0 || sr != second_root {
        return ConsistencyResult::Unbound;
    }
    if fr == first_root {
        ConsistencyResult::Consistent
    } else {
        ConsistencyResult::Conflict
    }
}

/// `verifyConsistency` checks both roots from one path: `classify_consistency` gives `Consistent`. For a power-of-two
/// first size, the old root seeds the path.
pub fn verify_consistency(proof: &ConsistencyProof, first_root: &[u8], second_root: &[u8]) -> bool {
    classify_consistency(proof, first_root, second_root) == ConsistencyResult::Consistent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_past_32_bits_are_not_truncated() {
        // A one-leaf tree's proof must not verify against a tree of 2^32 + 1 leaves, whose index 2^32 a 32-bit
        // shift reads as 0.
        let leaf = leaf_hash(b"x");
        let p = InclusionProof { tree_size: 4_294_967_297.0, leaf_index: 4_294_967_296.0, hashes: vec![] };
        assert!(!verify_inclusion(&leaf, &p, &leaf));
        let one = InclusionProof { tree_size: 1.0, leaf_index: 0.0, hashes: vec![] };
        assert!(verify_inclusion(&leaf, &one, &leaf));
    }
}
