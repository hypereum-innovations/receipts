//! Tree sizes past 32 bits ("RFC 9162 merkle"). A 32-bit shift for halving or a bitwise power-of-two
//! test truncates large sizes. Rust and the TypeScript verifier must agree beyond that boundary.
use hivemind_receipts_verify::merkle::{leaf_hash, verify_consistency, verify_inclusion, ConsistencyProof, InclusionProof};
use sha2::{Digest, Sha256};

const TWO_32: f64 = 4_294_967_296.0;

fn node(l: &[u8], r: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().to_vec()
}

#[test]
// A path for leaf 2 of 3 cannot prove leaf 2^32 + 2 of 2^32 + 3.
fn inclusion_rejects_truncated_index() {
    let leaves: Vec<Vec<u8>> = (0..3).map(|i| leaf_hash(format!("leaf-{}", i).as_bytes())).collect();
    let root = node(&node(&leaves[0], &leaves[1]), &leaves[2]);
    let proof = InclusionProof { tree_size: 3.0, leaf_index: 2.0, hashes: vec![node(&leaves[0], &leaves[1])] };
    assert!(verify_inclusion(&leaves[2], &proof, &root), "the path verifies for the tree it was made for");
    let claimed = InclusionProof { tree_size: TWO_32 + 3.0, leaf_index: TWO_32 + 2.0, ..proof };
    assert!(!verify_inclusion(&leaves[2], &claimed, &root), "a size past 32 bits was read as its low 32 bits");
}

#[test]
// A consistency path cannot treat the old size 2^32 + 1 as a power of two.
fn consistency_rejects_truncated_size() {
    let (first, c1, c2) = (vec![1u8; 32], vec![2u8; 32], vec![3u8; 32]);
    let second = node(&node(&first, &c1), &c2);
    let proof = ConsistencyProof { first_size: TWO_32 + 1.0, second_size: TWO_32 + 3.0, hashes: vec![c1, c2] };
    assert!(!verify_consistency(&proof, &first, &second));
}

#[test]
// An RFC 9162 consistency proof from 2^32 + 1 to 2^32 + 3 verifies.
fn rfc9162_consistency_above_32_bits() {
    let (left, l0, l1, l2) = (vec![4u8; 32], vec![5u8; 32], vec![6u8; 32], vec![7u8; 32]);
    let first = node(&left, &l0);
    let second = node(&left, &node(&node(&l0, &l1), &l2));
    let proof = ConsistencyProof {
        first_size: TWO_32 + 1.0,
        second_size: TWO_32 + 3.0,
        hashes: vec![l0.clone(), l1.clone(), l2.clone(), left.clone()],
    };
    assert!(verify_consistency(&proof, &first, &second));
    let changed = ConsistencyProof { hashes: vec![l0.clone(), l1, l2, l0], ..proof };
    assert!(!verify_consistency(&changed, &first, &second));
}
