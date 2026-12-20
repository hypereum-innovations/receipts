// The comparison used for the salt commitment and every field commitment of a capsule.
use hivemind_receipts_verify::capsule::commitment_text_equal;

#[test]
fn commitment_comparison_cases() {
    let a = "sha256:3f0a0c5bd1e2a4f6c8b0d2e4f6a8c0b2d4e6f8a0c2b4d6e8f0a2c4b6d8e0f2a4";
    let mut changed = a.to_string();
    changed.pop();
    changed.push('5');
    // Equal.
    assert!(commitment_text_equal(a, a));
    // Unequal at equal length: the last character differs.
    assert_eq!(changed.len(), a.len());
    assert!(!commitment_text_equal(a, &changed));
    // Unequal length: a prefix, and the same string with one more character.
    assert!(!commitment_text_equal(a, &a[..a.len() - 1]));
    assert!(!commitment_text_equal(a, &format!("{a}0")));
    // Empty.
    assert!(commitment_text_equal("", ""));
    assert!(!commitment_text_equal("", a));
    assert!(!commitment_text_equal(a, ""));
}
