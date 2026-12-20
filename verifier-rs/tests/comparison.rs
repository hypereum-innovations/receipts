//! Comparisons of two signed checkpoints (`spec/conformance/checkpoint-comparison.json`, written for the TypeScript
//! verifier). A report that differs from the file in any field is a release-blocking bug.
use hivemind_receipts_verify::request::verify_equivocation_json;
use serde_json::{json, Value as Json};

fn suite() -> Json {
    let path = format!("{}/../spec/conformance/checkpoint-comparison.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect("checkpoint-comparison.json")).unwrap()
}

#[test]
// Every case gives the whole report the file expects, through the same JSON request the WebAssembly build reads.
fn comparison_cases_give_the_expected_reports() {
    let suite = suite();
    let cases = suite["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 40, "cases in the file");
    let mut failures = Vec::new();
    for case in cases {
        let mut request = json!({
            "checkpoint_a": case["checkpoint_a"],
            "checkpoint_b": case["checkpoint_b"],
            "trust": case["trust"],
            "trust_roots": case["trust_roots"],
        });
        if let Some(p) = case.get("consistency_proof") {
            request["consistency_proof"] = p.clone();
        }
        let got: Json = serde_json::from_str(&verify_equivocation_json(&request.to_string())).unwrap();
        if got != case["expect"] {
            failures.push(format!("{}: expected {}, got {}", case["name"], case["expect"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
