//! The issuer binding vectors (`spec/conformance/issuer-binding/vectors.json`), read through the request the
//! WebAssembly build and `hv` read (`run_request`) and held to the same expectations as the TypeScript runner
//! (a test that is not published). issuer_identity fails when the trust file binds the
//! signing key to one issuer id and the statement's CWT iss names another, on the receipt path and on the log entry
//! path, and stays as it was otherwise. Any divergence here is a release-blocking bug.
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hivemind_receipts_verify::bundle::decode_bundle;
use hivemind_receipts_verify::cose::parse_sign1;
use hivemind_receipts_verify::ojson::{parse, OJson};
use hivemind_receipts_verify::request::run_request;

fn suite() -> OJson {
    let path = format!("{}/../spec/conformance/issuer-binding/vectors.json", env!("CARGO_MANIFEST_DIR"));
    parse(&std::fs::read_to_string(&path).expect("vectors.json")).expect("vectors JSON")
}

fn s<'a>(v: &'a OJson, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_else(|| panic!("{} is not text", key))
}

fn entries(v: Option<&OJson>) -> Vec<(String, OJson)> {
    match v {
        Some(OJson::Obj(f)) => f.clone(),
        _ => Vec::new(),
    }
}

fn cases(suite: &OJson) -> &[OJson] {
    suite.get("cases").and_then(|c| c.as_arr()).expect("cases")
}

/// The case's request with the resolved trust file (`trust_variants[case.trust]` or `suite.trust`)
/// and its root pinned unless `case.trust_root_pinned` is false.
fn request(suite: &OJson, case: &OJson) -> OJson {
    let trust = match case.get("trust").and_then(|t| t.as_str()) {
        Some(variant) => suite
            .get("trust_variants")
            .and_then(|v| v.get(variant))
            .unwrap_or_else(|| panic!("unknown trust variant {}", variant))
            .clone(),
        None => suite.get("trust").expect("trust").clone(),
    };
    let pinned = !matches!(case.get("trust_root_pinned"), Some(OJson::Bool(false)));
    let trust_roots = if pinned {
        vec![suite.get("trust_root").expect("trust_root").clone()]
    } else {
        Vec::new()
    };
    let mut fields = vec![
        ("trust".to_string(), trust),
        ("trust_roots".to_string(), OJson::Arr(trust_roots)),
    ];
    fields.extend(entries(case.get("request")));
    OJson::Obj(fields)
}

#[test]
fn issuer_binding_vectors() {
    let suite = suite();
    let cases = cases(&suite);
    assert_eq!(cases.len(), 34);
    let mut failed_by_binding = Vec::new();
    for case in cases {
        let name = s(case, "name");
        let report = run_request(&request(&suite, case)).unwrap_or_else(|e| panic!("{}: {}", name, e));
        // Every check the report carries, in its order, with its status.
        let got: Vec<String> = report.checks.iter().map(|c| format!("{}:{}", c.check, c.status)).collect();
        let want: Vec<String> = entries(case.get("checks")).iter().map(|(k, v)| format!("{}:{}", k, v.as_str().unwrap())).collect();
        assert_eq!(got, want, "{}", name);
        assert_eq!(report.verdict, s(case, "expect"), "{}", name);
        assert_eq!(report.checks.iter().any(|c| c.status == "fail"), s(case, "expect") == "FAILED", "{}", name);
        for (check, words) in entries(case.get("reasons")) {
            let detail = report.checks.iter().find(|c| c.check == check).map(|c| c.detail.clone()).unwrap_or_default();
            assert!(detail.contains(words.as_str().unwrap()), "{}: {} detail {:?}", name, check, detail);
        }
        let unavailable = entries(case.get("unavailable"));
        for (check, reason) in &unavailable {
            let result = report.checks.iter().find(|c| &c.check == check).unwrap_or_else(|| panic!("{}: no {}", name, check));
            assert_eq!((result.status.as_str(), result.reason.as_deref()), ("unavailable", reason.as_str()), "{}: {}", name, check);
        }
        for c in report.checks.iter().filter(|c| c.status == "unavailable") {
            assert!(unavailable.iter().any(|(k, _)| *k == c.check), "{}: {} is unavailable but not named", name, c.check);
        }
        if s(case, "rule") == "binding" && s(case, "expect") == "FAILED" {
            failed_by_binding.push(name.to_string());
        }
    }
    assert_eq!(
        failed_by_binding,
        vec![
            "bundle-iss-names-another-listed-issuer",
            "bundle-iss-names-an-unlisted-issuer",
            "bundle-iss-bytes-name-another-issuer",
            "bundle-verified-domain-iss-names-another-issuer",
            "bundle-forged-trust-binds-foreign-key-to-local-issuer",
            "entry-iss-names-another-listed-issuer",
            "entry-iss-names-an-unlisted-issuer",
            "entry-iss-bytes-name-another-issuer",
            "entry-verified-domain-iss-names-another-issuer",
            "entry-forged-trust-binds-foreign-key-to-local-issuer",
        ]
    );
}

/// The verifier reads the CWT iss of each vector as the case says, so the cases test the rule and not the parsing.
#[test]
fn each_vector_carries_the_signer_and_cwt_iss_it_names() {
    let suite = suite();
    for case in cases(&suite) {
        let name = s(case, "name");
        let req = case.get("request").expect("request");
        let statement = match req.get("bundle") {
            Some(b) => decode_bundle(&STANDARD.decode(b.as_str().unwrap()).unwrap()).unwrap().statement,
            None => STANDARD.decode(s(req.get("entry").expect("entry"), "entry")).unwrap(),
        };
        let parsed = parse_sign1(&statement).unwrap_or_else(|e| panic!("{}: {}", name, e));
        assert_eq!(parsed.kid, s(case.get("signer").unwrap(), "kid"), "{}", name);
        let iss = case.get("cwt_iss").unwrap();
        let want = match s(iss, "kind") {
            "no_claims" => None,
            "absent" => Some(String::new()),
            "text" => Some(s(iss, "value").to_string()),
            "bytes" => Some(s(iss, "utf8").to_string()),
            other => panic!("{}: cwt_iss kind {}", name, other),
        };
        assert_eq!(parsed.cwt_iss, want, "{}", name);
    }
}
