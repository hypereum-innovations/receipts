//! The TypeScript generator produces `spec/conformance/action-lines.json`. Each record gives the line,
//! the state with its reason, or the error the TypeScript verifier gives. Methods in five scripts
//! are shown exactly as signed.
use hivemind_receipts_verify::action_line::{action_line, action_line_json};
use hivemind_receipts_verify::ojson;
use serde_json::Value;

fn text() -> String {
    let path = format!("{}/../spec/conformance/action-lines.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).expect("action-lines.json")
}

#[test]
fn every_record_reads_as_the_file_says() {
    let text = text();
    // The records as the verifier reads them, and the expectations as plain JSON values.
    let records = ojson::parse(&text).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let cases = file["cases"].as_array().unwrap();
    let records = records.get("cases").and_then(|c| c.as_arr()).unwrap();
    assert_eq!(cases.len(), records.len());
    let mut states = std::collections::BTreeMap::<String, usize>::new();
    for (case, rec) in cases.iter().zip(records) {
        let name = case["name"].as_str().unwrap();
        let record = rec.get("record").unwrap();
        let got = action_line(record);
        match (case.get("expect"), case.get("error")) {
            (Some(expect), None) => {
                let line = got.unwrap_or_else(|e| panic!("{}: error {}", name, e));
                assert_eq!(&serde_json::to_value(&line).unwrap(), expect, "{}", name);
                *states.entry(expect["state"].as_str().unwrap().to_string()).or_default() += 1;
            }
            (None, Some(error)) => {
                assert_eq!(got.as_ref().err().map(|e| e.as_str()), error.as_str(), "{}", name);
                *states.entry("error".into()).or_default() += 1;
            }
            _ => panic!("{}: a case holds expect or error", name),
        }
        // Compare the JSON entry point shared with the WebAssembly build, called here in native Rust.
        let answer: Value = serde_json::from_str(&action_line_json(&serde_json::to_string(&case["record"]).unwrap())).unwrap();
        let want = case.get("expect").cloned().unwrap_or_else(|| serde_json::json!({ "error": case["error"] }));
        assert_eq!(answer, want, "{} (JSON)", name);
    }
    // The suite must exercise all three outcomes, including errors.
    assert!(states["line"] >= 30 && states["no_line"] >= 20 && states["error"] >= 5, "{:?}", states);
}

#[test]
fn a_text_that_is_not_json_is_an_error() {
    let answer: Value = serde_json::from_str(&action_line_json("{")).unwrap();
    assert!(answer["error"].is_string(), "{}", answer);
    assert!(ojson::parse("{").is_err());
}
