//! A sweep of `classify_consistency` over every pair of tree sizes up to 48: what an honest log, a fork, a changed
//! node and a path of the wrong length each prove. The TypeScript verifier runs the same sweep in a test that is not
//! published.
use hivemind_receipts_verify::merkle::{classify_consistency, leaf_hash, ConsistencyProof, ConsistencyResult};
use sha2::{Digest, Sha256};

fn node(l: &[u8], r: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().to_vec()
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// The Merkle tree hash over leaf hashes (RFC 9162 section 2.1.1). The crate verifies proofs and builds no tree,
/// so the test builds its own.
fn mth(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => Sha256::digest([]).to_vec(),
        1 => leaves[0].clone(),
        n => {
            let k = split(n);
            node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// SUBPROOF of RFC 9162 section 2.1.4.1.
fn subproof(m: usize, leaves: &[Vec<u8>], complete: bool) -> Vec<Vec<u8>> {
    let n = leaves.len();
    if m == n {
        return if complete { vec![] } else { vec![mth(leaves)] };
    }
    let k = split(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k], complete);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(mth(&leaves[..k]));
        p
    }
}

fn proof(m: usize, leaves: &[Vec<u8>]) -> ConsistencyProof {
    ConsistencyProof { first_size: m as f64, second_size: leaves.len() as f64, hashes: subproof(m, leaves, true) }
}

#[derive(Default, Debug, PartialEq)]
struct Counts {
    consistent: usize,
    conflict: usize,
    unbound: usize,
}

impl Counts {
    fn add(&mut self, r: ConsistencyResult) {
        match r {
            ConsistencyResult::Consistent => self.consistent += 1,
            ConsistencyResult::Conflict => self.conflict += 1,
            ConsistencyResult::Unbound => self.unbound += 1,
        }
    }
}

#[test]
// Every pair of sizes, second from 2 to 48 and first below it: an honest log, a log that rewrote entry 0 and the
// last entry below the first size, one bit changed in each node, and paths one node short, long or without the first.
fn consistency_sweep_up_to_48() {
    let (mut honest_c, mut fork_c, mut fork_pow2_c, mut bit_c, mut len_c) =
        (Counts::default(), Counts::default(), Counts::default(), Counts::default(), Counts::default());
    for n in 2..=48usize {
        let honest: Vec<Vec<u8>> = (0..n).map(|i| leaf_hash(format!("entry-{i}").as_bytes())).collect();
        let root = mth(&honest);
        for m in 1..n {
            let first = mth(&honest[..m]);
            let p = proof(m, &honest);
            honest_c.add(classify_consistency(&p, &first, &root));

            let mut rewritten = vec![0usize];
            if m - 1 != 0 {
                rewritten.push(m - 1);
            }
            for idx in rewritten {
                let mut forked = honest.clone();
                forked[idx] = leaf_hash(format!("rewritten-{idx}").as_bytes());
                let r = classify_consistency(&proof(m, &forked), &first, &mth(&forked));
                if m.is_power_of_two() {
                    fork_pow2_c.add(r);
                } else {
                    fork_c.add(r);
                }
            }

            for j in 0..p.hashes.len() {
                for (byte, bit) in [(0usize, 0x80u8), (31, 0x01)] {
                    let mut changed = p.clone();
                    changed.hashes[j][byte] ^= bit;
                    bit_c.add(classify_consistency(&changed, &first, &root));
                }
            }

            let last = p.hashes.len() - 1;
            let short = ConsistencyProof { hashes: p.hashes[..last].to_vec(), ..p.clone() };
            let mut long = p.clone();
            long.hashes.push(p.hashes[last].clone());
            let headless = ConsistencyProof { hashes: p.hashes[1..].to_vec(), ..p.clone() };
            for q in [short, long, headless] {
                len_c.add(classify_consistency(&q, &first, &root));
            }
        }
    }
    assert_eq!(honest_c, Counts { consistent: 1128, conflict: 0, unbound: 0 }, "honest log, its own proof");
    assert_eq!(fork_c, Counts { consistent: 0, conflict: 1806, unbound: 0 }, "rewritten entry, first size not a power of two");
    assert_eq!(fork_pow2_c, Counts { consistent: 0, conflict: 0, unbound: 403 }, "rewritten entry, first size a power of two");
    assert_eq!(bit_c, Counts { consistent: 0, conflict: 0, unbound: 11606 }, "one bit changed in one node");
    assert_eq!(len_c, Counts { consistent: 0, conflict: 0, unbound: 3384 }, "paths of the wrong length");
}
