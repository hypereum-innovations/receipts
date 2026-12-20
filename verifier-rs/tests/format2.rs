//! Receipt format 2 uses `spec/conformance/format2/vectors.json` and the decoder cases in
//! `spec/conformance/format2/codec.json`. Both verifiers must match these expectations.
//! Any divergence here is a release-blocking bug.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hivemind_receipts_verify::bundle::{decode_bundle, decode_bundle_any_format};
use hivemind_receipts_verify::capsule::verify_commitment;
use hivemind_receipts_verify::cbor::Value;
use hivemind_receipts_verify::cose::{extract_receipts, parse_receipt, parse_sign1, verify_sign1, SigCheck};
use hivemind_receipts_verify::note::parse_checkpoint;
use hivemind_receipts_verify::ojson::{parse, OJson};
use hivemind_receipts_verify::shard::{parse_anchor_entry, parse_log_origin};
use hivemind_receipts_verify::trust::{
    parse_trust_file_v2, trust_from_value, trust_root_key_from_cose, verify_trust_file_signature, SignatureStatus, TrustRootKey, TrustRoots,
};
use hivemind_receipts_verify::verify::{verify_bundle, BundleOptions, Check, Fetch, Report};
use std::collections::HashMap;

fn file(name: &str) -> OJson {
    let path = format!("{}/../spec/conformance/format2/{}", env!("CARGO_MANIFEST_DIR"), name);
    parse(&std::fs::read_to_string(&path).expect("suite file")).expect("suite JSON")
}

fn s<'a>(v: &'a OJson, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_else(|| panic!("{} is not text", key))
}

fn list<'a>(v: Option<&'a OJson>) -> &'a [OJson] {
    v.and_then(|x| x.as_arr()).unwrap_or(&[])
}

fn entries(v: Option<&OJson>) -> Vec<(String, OJson)> {
    match v {
        Some(OJson::Obj(f)) => f.clone(),
        _ => Vec::new(),
    }
}

fn b64u(t: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(t).unwrap()
}

struct Suite {
    vectors: OJson,
    root: TrustRootKey,
}

impl Suite {
    fn load() -> Suite {
        let vectors = file("vectors.json");
        let root = trust_root_key_from_cose(s(&vectors, "trust_root")).expect("trust root");
        Suite { vectors, root }
    }

    fn trust(&self, variant: Option<&str>, root_pinned: bool) -> TrustRoots {
        let file = match variant {
            Some(v) => self.vectors.get("trust_variants").and_then(|t| t.get(v)).unwrap_or_else(|| panic!("variant {}", v)),
            None => self.vectors.get("trust").unwrap(),
        };
        let roots = if root_pinned { vec![self.root.clone()] } else { Vec::new() };
        trust_from_value(file, &roots).expect("trust file")
    }

    fn case(&self, name: &str) -> &OJson {
        list(self.vectors.get("cases")).iter().find(|c| s(c, "name") == name).unwrap()
    }
}

fn fetch(v: Option<&OJson>) -> Option<Fetch> {
    v.map(|f| Fetch { host: s(f, "host").to_string(), at: f.get("at").and_then(|a| a.as_num()).unwrap() })
}

fn status_of<'a>(report: &'a Report, name: &str) -> Option<&'a Check> {
    report.checks.iter().find(|c| c.check == name)
}

#[test]
fn format_2_vectors() {
    let suite = Suite::load();
    let cases = list(suite.vectors.get("cases"));
    assert_eq!(cases.len(), 38);
    let named = |expect: &str| cases.iter().filter(|c| s(c, "expect") == expect).map(|c| s(c, "name")).collect::<Vec<_>>();
    assert_eq!(named("VERIFIED").len(), 8);
    assert_eq!(named("CANNOT_CHECK").len(), 12);
    for case in cases {
        let name = s(case, "name");
        let unreachable = case.get("unreachable");
        let opts = BundleOptions {
            disclosure: case.get("disclosure").cloned(),
            unreachable_checkpoint: fetch(unreachable.and_then(|u| u.get("checkpoint"))),
            unreachable_anchor: fetch(unreachable.and_then(|u| u.get("anchor"))),
            ..Default::default()
        };
        let pinned = !matches!(case.get("trust_root_pinned"), Some(OJson::Bool(false)));
        let trust = suite.trust(case.get("trust").and_then(|t| t.as_str()), pinned);
        let report = verify_bundle(&b64u(s(case, "bundle")), &trust, &opts).unwrap_or_else(|e| panic!("{}: {}", name, e));
        // As Object.fromEntries reads the list: the last result of a name wins.
        let mut got: HashMap<&str, &str> = HashMap::new();
        for c in &report.checks {
            got.insert(c.check.as_str(), c.status.as_str());
        }
        for (check, status) in entries(case.get("checks")) {
            assert_eq!(got.get(check.as_str()).copied(), status.as_str(), "{}: {}", name, check);
        }
        for (check, words) in entries(case.get("reasons")) {
            let detail = status_of(&report, &check).map(|c| c.detail.clone()).unwrap_or_default();
            assert!(detail.contains(words.as_str().unwrap()), "{}: {} detail {:?}", name, check, detail);
        }
        let unavailable = entries(case.get("unavailable"));
        for (check, reason) in &unavailable {
            let result = status_of(&report, check).unwrap_or_else(|| panic!("{}: no {}", name, check));
            assert_eq!(
                (result.status.as_str(), result.reason.as_deref()),
                ("unavailable", reason.as_str()),
                "{}: {}",
                name,
                check
            );
            // A failed fetch names the host and the time the caller gave; nothing else carries them.
            let which = match check.as_str() {
                "inclusion" | "key_validity" => "checkpoint",
                _ => "anchor",
            };
            let given = if reason.as_str() == Some("unreachable") { fetch(unreachable.and_then(|u| u.get(which))) } else { None };
            assert_eq!((result.host.clone(), result.at), (given.as_ref().map(|f| f.host.clone()), given.as_ref().map(|f| f.at)), "{}: {}", name, check);
        }
        for c in report.checks.iter().filter(|c| c.status == "unavailable") {
            assert!(unavailable.iter().any(|(k, _)| *k == c.check), "{}: {} is unavailable but not named", name, c.check);
            assert!(report.required_checks.contains(&c.check), "{}: {} is not required", name, c.check);
        }
        assert_eq!(report.verdict, s(case, "expect"), "{}", name);
        assert_eq!(report.checks.iter().any(|c| c.status == "fail"), s(case, "expect") == "FAILED", "{}", name);
        if let Some(at) = case.get("registered_at").and_then(|r| r.as_num()) {
            assert_eq!(report.registered_at, Some(at), "{}: registered_at", name);
        }
    }
}

#[test]
// The control receipts carry the mutation and a genuine log signature.
fn signed_receipts_with_invalid_claims() {
    let suite = Suite::load();
    let trust = suite.trust(None, true);
    for name in ["receipt-carries-sub", "receipt-lacks-iss", "receipt-lacks-iat"] {
        let bundle = decode_bundle(&b64u(s(suite.case(name), "bundle"))).unwrap();
        let root = parse_checkpoint(bundle.shard_checkpoint.as_deref().unwrap()).unwrap().root;
        let receipt = parse_sign1(&extract_receipts(&parse_sign1(&bundle.statement).unwrap())[0]).unwrap();
        let key = &trust.log_keys.get(&receipt.kid).unwrap_or_else(|| panic!("{}: log key", name)).0;
        assert!(matches!(verify_sign1(&receipt, key, Some(&root[..])), SigCheck::Valid), "{}", name);
        let err = parse_receipt(&receipt.raw).expect_err(name);
        assert!(err.contains("format 2 receipt"), "{}: {}", name, err);
    }
}

#[test]
// The trust file sets the witness quorum.
fn quorum_from_trust_file() {
    let suite = Suite::load();
    let bundle = b64u(s(suite.case("valid-entry-0"), "bundle"));
    let quorum = |t: &TrustRoots| {
        let report = verify_bundle(&bundle, t, &BundleOptions::default()).unwrap();
        status_of(&report, "witness_quorum").cloned().unwrap()
    };
    let one = quorum(&suite.trust(None, true));
    assert_eq!((one.status.as_str(), one.detail.as_str()), ("pass", "1 cosignatures, 1 required"));
    let two = quorum(&suite.trust(Some("outside_witness_quorum_2"), true));
    assert_eq!((two.status.as_str(), two.reason.as_deref()), ("unavailable", Some("not_yet_witnessed")));
    assert!(two.detail.contains("1 cosignatures, 2 required"), "{}", two.detail);
}

#[test]
// Three entries in one batch share a single log signature.
fn shared_batch_signature() {
    let suite = Suite::load();
    let sigs: std::collections::HashSet<Vec<u8>> = (0..3)
        .map(|i| {
            let bundle = decode_bundle(&b64u(s(suite.case(&format!("valid-entry-{}", i)), "bundle"))).unwrap();
            parse_sign1(&extract_receipts(&parse_sign1(&bundle.statement).unwrap())[0]).unwrap().signature
        })
        .collect();
    assert_eq!(sigs.len(), 1);
}

fn expect_error<T: std::fmt::Debug>(name: &str, result: Result<T, String>, words: &str) {
    match result {
        Ok(v) => panic!("{}: accepted {:?}, expected an error holding {:?}", name, v, words),
        Err(e) => assert!(e.contains(words), "{}: {:?} does not hold {:?}", name, e, words),
    }
}

#[test]
fn codec_receipts() {
    let codec = file("codec.json");
    let valid: Vec<(String, f64)> = list(codec.get("receipts"))
        .iter()
        .filter(|c| c.get("valid").map(|v| v.truthy()) == Some(true))
        .map(|c| (s(c, "name").to_string(), c.get("format").and_then(|f| f.as_num()).unwrap()))
        .collect();
    assert_eq!(valid, vec![("valid".to_string(), 2.0), ("format-1-content-type".to_string(), 1.0)]);
    for c in list(codec.get("receipts")) {
        let name = s(c, "name");
        let parsed = parse_receipt(&b64u(s(c, "bytes")));
        if c.get("valid").map(|v| v.truthy()) == Some(true) {
            assert_eq!(parsed.expect(name).format as f64, c.get("format").and_then(|f| f.as_num()).unwrap(), "{}", name);
        } else {
            expect_error(name, parsed.map(|r| r.format), s(c, "error"));
        }
    }
}

#[test]
fn codec_origins() {
    let codec = file("codec.json");
    let mut refused = 0;
    for c in list(codec.get("origins")) {
        let origin = s(c, "origin");
        match c.get("kind").and_then(|k| k.as_str()) {
            Some(kind) => {
                let parsed = parse_log_origin(origin).expect(origin);
                assert_eq!(if parsed.is_shard() { "shard" } else { "anchor" }, kind, "{}", origin);
            }
            None => {
                refused += 1;
                expect_error(origin, parse_log_origin(origin).map(|o| o.origin), s(c, "error"));
            }
        }
    }
    assert!(refused >= 8);
}

#[test]
fn codec_anchor_entries() {
    let codec = file("codec.json");
    for c in list(codec.get("anchor_entries")) {
        let name = s(c, "name");
        let parsed = parse_anchor_entry(&b64u(s(c, "bytes")));
        if c.get("valid").map(|v| v.truthy()) == Some(true) {
            assert!(parsed.expect(name).tree_size > 0, "{}", name);
        } else {
            expect_error(name, parsed.map(|e| e.tree_size), s(c, "error"));
        }
    }
}

#[test]
fn codec_bundles() {
    let codec = file("codec.json");
    for c in list(codec.get("bundles")) {
        let name = s(c, "name");
        let parsed = decode_bundle_any_format(&b64u(s(c, "bytes")));
        if c.get("valid").map(|v| v.truthy()) == Some(true) {
            assert_eq!(parsed.expect(name).0 as f64, c.get("format").and_then(|f| f.as_num()).unwrap(), "{}", name);
        } else {
            expect_error(name, parsed.map(|b| b.0), s(c, "error"));
        }
    }
}

fn signature_name(status: SignatureStatus) -> &'static str {
    match status {
        SignatureStatus::Pass => "pass",
        SignatureStatus::Fail => "fail",
        SignatureStatus::Unsigned => "unsigned",
        SignatureStatus::RootMissing => "root_missing",
    }
}

#[test]
fn codec_trust_files() {
    let suite = Suite::load();
    let codec = file("codec.json");
    for c in list(codec.get("trust_files")) {
        let name = s(c, "name");
        let json = c.get("json").unwrap();
        let parsed = parse_trust_file_v2(json);
        if c.get("valid").map(|v| v.truthy()) == Some(true) {
            let parsed = parsed.expect(name);
            assert_eq!(signature_name(verify_trust_file_signature(json, &parsed, &[suite.root.clone()])), s(c, "signature"), "{}", name);
        } else {
            expect_error(name, parsed.map(|_| ()), s(c, "error"));
        }
    }
    // Without the root pinned, a signed file cannot be checked: a third state, never a pass.
    let signed = list(codec.get("trust_files")).iter().find(|c| s(c, "name") == "valid-signed").unwrap().get("json").unwrap();
    let parsed = parse_trust_file_v2(signed).unwrap();
    assert_eq!(signature_name(verify_trust_file_signature(signed, &parsed, &[])), "root_missing");
}

#[test]
// The commitment codec preserves the exact bytes in all five scripts.
fn commitment_bytes_in_five_languages() {
    let codec = file("codec.json");
    let got: Vec<(String, bool)> = list(codec.get("commitments"))
        .iter()
        .map(|c| {
            let commitment = Value::Text(s(c, "commitment").to_string());
            let opens = verify_commitment(&commitment, &b64u(s(c, "salt")), s(c, "field"), c.get("value").unwrap()).unwrap();
            assert_eq!(Some(opens), c.get("opens").map(|o| o.truthy()), "{}", s(c, "name"));
            (s(c, "name").to_string(), opens)
        })
        .collect();
    assert_eq!(got.len(), 12);
    // Check the planted input is decomposed, with e followed by the combining grave accent.
    let planted = list(codec.get("commitments")).iter().find(|c| s(c, "name") == "italian-decomposed-against-composed").unwrap();
    assert!(s(planted, "value").contains("e\u{0300}"));
}
