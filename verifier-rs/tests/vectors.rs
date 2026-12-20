//! The format 1 conformance vectors (`spec/conformance/vectors.json`) and the generated suite
//! (`spec/conformance/vectors-v2.json`) use the same expectations as the TypeScript verifier.
//! Any divergence here is a release-blocking bug.
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hivemind_receipts_verify::merkle::{verify_inclusion, ConsistencyProof, InclusionProof};
use hivemind_receipts_verify::ojson::{parse, OJson};
use hivemind_receipts_verify::trust::{trust_from_value, TrustRoots};
use hivemind_receipts_verify::verify::{settle_statuses, verdict_of, verify_receipt_bundle, Check, Report, VerifyInput};

fn suite(name: &str) -> OJson {
    let path = format!("{}/../spec/conformance/{}", env!("CARGO_MANIFEST_DIR"), name);
    parse(&std::fs::read_to_string(&path).expect("suite file")).expect("suite JSON")
}

fn s<'a>(v: &'a OJson, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_else(|| panic!("{} is not text", key))
}

fn n(v: &OJson, key: &str) -> f64 {
    v.get(key).and_then(|x| x.as_num()).unwrap_or_else(|| panic!("{} is not a number", key))
}

fn list<'a>(v: Option<&'a OJson>) -> &'a [OJson] {
    v.and_then(|x| x.as_arr()).unwrap_or(&[])
}

fn strings(v: Option<&OJson>) -> Vec<String> {
    list(v).iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn hashes(v: &OJson, decode: &dyn Fn(&str) -> Vec<u8>) -> Vec<Vec<u8>> {
    list(v.get("hashes")).iter().map(|h| decode(h.as_str().unwrap())).collect()
}

fn std_b64(t: &str) -> Vec<u8> {
    STANDARD.decode(t).unwrap()
}

fn url_b64(t: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(t).unwrap()
}

/// The suite's trust file with a case's revoked issuer keys marked `"revoked": true` and its dropped issuers left
/// out, as the TS runners and the WASM test do.
fn trust_for(trust: &OJson, case: &OJson) -> TrustRoots {
    let revoked = strings(case.get("revoked_kids"));
    let dropped = strings(case.get("drop_issuers"));
    let OJson::Obj(fields) = trust else { panic!("trust is not an object") };
    let fields = fields
        .iter()
        .map(|(k, v)| {
            if k != "issuers" {
                return (k.clone(), v.clone());
            }
            let issuers = list(Some(v))
                .iter()
                .filter(|i| !dropped.contains(&s(i, "kid").to_string()))
                .map(|i| match i {
                    OJson::Obj(f) if revoked.contains(&s(i, "kid").to_string()) => {
                        let mut f = f.clone();
                        f.push(("revoked".into(), OJson::Bool(true)));
                        OJson::Obj(f)
                    }
                    other => other.clone(),
                })
                .collect();
            (k.clone(), OJson::Arr(issuers))
        })
        .collect();
    trust_from_value(&OJson::Obj(fields), &[]).expect("trust file")
}

fn failures(r: &Report) -> String {
    r.checks.iter().filter(|c| c.status != "pass").map(|c| format!("{} {} {}", c.check, c.status, c.detail)).collect::<Vec<_>>().join("; ")
}

#[test]
fn format_1_vectors() {
    let suite = suite("vectors.json");
    let trust_file = suite.get("trust").unwrap();
    let cases = list(suite.get("cases"));
    assert_eq!(cases.len(), 13);
    for case in cases {
        let name = s(case, "name");
        let input = VerifyInput {
            statement: std_b64(s(case, "statement")),
            checkpoint: Some(s(case, "checkpoint").to_string()),
            disclosure: case.get("disclosure").cloned(),
            consistency_chain: case.get("consistency_chain").map(|cc| {
                let p = cc.get("proof").unwrap();
                (
                    std_b64(s(cc, "root_at_receipt")),
                    ConsistencyProof { first_size: n(p, "first_size"), second_size: n(p, "second_size"), hashes: hashes(p, &std_b64) },
                )
            }),
            batch: case.get("batch").map(|b| {
                let p = b.get("proof").unwrap();
                (InclusionProof { tree_size: n(p, "treeSize"), leaf_index: n(p, "leafIndex"), hashes: hashes(p, &std_b64) }, std_b64(s(b, "capsule")))
            }),
            ..Default::default()
        };
        let report = verify_receipt_bundle(&input, &trust_for(trust_file, case)).expect(name);
        assert_eq!(report.verdict, s(case, "verdict"), "case {}: {}", name, failures(&report));
        let named: Vec<String> = match case.get("unavailable") {
            Some(OJson::Obj(f)) => f.iter().map(|(k, v)| format!("{}:{}", k, v.as_str().unwrap())).collect(),
            _ => Vec::new(),
        };
        let mut got: Vec<String> = report
            .checks
            .iter()
            .filter(|c| c.status == "unavailable")
            .map(|c| format!("{}:{}", c.check, c.reason.clone().unwrap_or_default()))
            .collect();
        let mut want = named.clone();
        got.sort();
        want.sort();
        assert_eq!(got, want, "case {}: the checks that could not run", name);
        assert_eq!(s(case, "expect"), if report.verdict == "VERIFIED" { "VERIFIED" } else { "FAILED" }, "case {}", name);
        assert_eq!(report.checks.iter().any(|c| c.status == "fail"), report.verdict == "FAILED", "case {}", name);
    }
}

#[test]
fn format_1_single_byte_tampers_fail() {
    let suite = suite("vectors.json");
    let case = list(suite.get("cases")).iter().find(|c| s(c, "name") == "valid-executed").unwrap();
    let trust = trust_for(suite.get("trust").unwrap(), case);
    let original = std_b64(s(case, "statement"));
    for i in 0..24 {
        let pos = ((original.len() as f64 / 24.0) * i as f64).floor() as usize;
        let mut mutated = original.clone();
        mutated[pos] ^= 0x40;
        let input = VerifyInput { statement: mutated, checkpoint: Some(s(case, "checkpoint").to_string()), ..Default::default() };
        assert_eq!(verify_receipt_bundle(&input, &trust).unwrap().verdict, "FAILED", "byte {}", pos);
    }
}

#[test]
fn generated_suite_v2() {
    let suite = suite("vectors-v2.json");
    let trust_file = suite.get("trust").unwrap();
    let cases = list(suite.get("cases"));
    assert_eq!(cases.len() as f64, n(&suite, "case_count"));
    for case in cases {
        let name = s(case, "name");
        let expect = s(case, "expect");
        if let Some(m) = case.get("merkle") {
            let p = m.get("proof").unwrap();
            let unhex = |t: &str| (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
            let proof = InclusionProof { tree_size: n(p, "treeSize"), leaf_index: n(p, "leafIndex"), hashes: hashes(p, &|h| unhex(h)) };
            let ok = verify_inclusion(&unhex(s(m, "leaf")), &proof, &unhex(s(m, "root")));
            assert_eq!(Some(ok), m.get("valid").map(|v| v.truthy()), "case {}", name);
            assert_eq!(if ok { "VERIFIED" } else { "FAILED" }, expect, "case {}", name);
            continue;
        }
        let input = VerifyInput {
            statement: url_b64(s(case, "statement")),
            checkpoint: case.get("checkpoint").and_then(|c| c.as_str()).filter(|c| !c.is_empty()).map(String::from),
            detached_payload: case.get("detached_payload").map(|p| url_b64(p.as_str().unwrap())),
            disclosure: case.get("disclosure").cloned(),
            batch: case.get("batch").map(|b| {
                let p = b.get("proof").unwrap();
                (InclusionProof { tree_size: n(p, "treeSize"), leaf_index: n(p, "leafIndex"), hashes: hashes(p, &url_b64) }, url_b64(s(b, "capsule")))
            }),
            ..Default::default()
        };
        let report = verify_receipt_bundle(&input, &trust_for(trust_file, case)).expect(name);
        let fails: Vec<&Check> = report.checks.iter().filter(|c| c.status == "fail").collect();
        assert_eq!(report.verdict, expect, "case {}: {}", name, failures(&report));
        if let Some(f) = case.get("failed_check").and_then(|f| f.as_str()) {
            assert!(fails.iter().any(|c| c.check == f), "case {}: {} does not fail ({})", name, f, failures(&report));
        }
        if let Some(u) = case.get("unavailable_check").and_then(|u| u.as_str()) {
            assert_eq!(report.checks.iter().find(|c| c.check == u).map(|c| c.status.as_str()), Some("unavailable"), "case {}", name);
            assert!(fails.is_empty(), "case {}", name);
        }
        if name == "detached-right-payload" {
            assert_eq!(report.checks.iter().find(|c| c.check == "signature").map(|c| c.status.as_str()), Some("pass"));
        }
    }
}

/// The verdict rule on its own: a required check that is absent, skipped or unavailable never counts as passed,
/// and the required set is the trust file's, never the checks that ran.
#[test]
fn verdict_rule() {
    let req = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let pass = |n: &str| Check::ran(n, true, "");
    let fail = |n: &str| Check::ran(n, false, "");
    let unavailable = |n: &str| Check::unavailable(n, "input_missing", "");
    assert_eq!(verdict_of(&[pass("a"), pass("b")], &req(&["a", "b"])), "VERIFIED");
    assert_eq!(verdict_of(&[pass("a"), fail("b")], &req(&["a"])), "FAILED");
    assert_eq!(verdict_of(&[fail("a"), unavailable("b")], &req(&["a", "b"])), "FAILED");
    assert_eq!(verdict_of(&[pass("a"), unavailable("b")], &req(&["a", "b"])), "CANNOT_CHECK");
    assert_eq!(verdict_of(&[pass("a")], &req(&["a", "b"])), "CANNOT_CHECK");
    assert_eq!(verdict_of(&[], &req(&["a"])), "CANNOT_CHECK");
    assert_eq!(verdict_of(&[pass("a"), unavailable("b")], &req(&["a"])), "VERIFIED");
    assert_eq!(verdict_of(&[pass("a"), pass("a"), unavailable("a")], &req(&["a"])), "CANNOT_CHECK");
    let settled = settle_statuses(vec![unavailable("a"), unavailable("b"), pass("c")], &req(&["a"]));
    assert_eq!(
        settled.iter().map(|c| (c.check.as_str(), c.status.as_str(), c.reason.is_some())).collect::<Vec<_>>(),
        vec![("a", "unavailable", true), ("b", "skip", false), ("c", "pass", false)]
    );
}
