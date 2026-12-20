//! The archived production log, format 1 (`spec/conformance/archive-v1/archive.json`), read offline as
//! the TypeScript verifier reads it. Check the four log entries against the size-4 checkpoint, the kept
//! format 1 receipt and the controls. Format 1 still verifies as format 1.
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hivemind_receipts_verify::bundle::decode_bundle_any_format;
use hivemind_receipts_verify::cose::{extract_receipts, parse_receipt, parse_sign1};
use hivemind_receipts_verify::note::note_text_from_bytes;
use hivemind_receipts_verify::ojson::{parse, OJson};
use hivemind_receipts_verify::request::run_request;
use hivemind_receipts_verify::trust::{trust_from_value, TrustRoots};
use hivemind_receipts_verify::verify::{verify_bundle, BundleOptions, Report};

fn archive() -> OJson {
    let path = format!("{}/../spec/conformance/archive-v1/archive.json", env!("CARGO_MANIFEST_DIR"));
    parse(&std::fs::read_to_string(&path).expect("archive.json")).expect("archive JSON")
}

fn s<'a>(v: &'a OJson, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_else(|| panic!("{} is not text", key))
}

fn entry(a: &OJson, i: usize) -> OJson {
    a.get("entries").and_then(|e| e.as_arr()).unwrap()[i].clone()
}

fn trust(a: &OJson) -> TrustRoots {
    trust_from_value(a.get("trust").unwrap(), &[]).expect("trust file")
}

/// `verifyLogEntry(logEntryProofFromJson(proof), trust)`, through the request the WASM build and `hivemind-receipts-verify` read.
fn verify_entry(a: &OJson, proof: OJson) -> Report {
    run_request(&OJson::Obj(vec![("trust".into(), a.get("trust").unwrap().clone()), ("entry".into(), proof)])).expect("entry request")
}

/// The proof with one field replaced.
fn with(proof: &OJson, key: &str, value: OJson) -> OJson {
    let OJson::Obj(fields) = proof else { panic!("proof is not an object") };
    OJson::Obj(fields.iter().map(|(k, v)| (k.clone(), if k == key { value.clone() } else { v.clone() })).collect())
}

fn statement(a: &OJson) -> Vec<u8> {
    STANDARD.decode(s(a.get("receipt").unwrap(), "statement")).unwrap()
}

#[test]
// Verify four historical log entries offline against the checkpoint at size four.
fn archived_entries_at_size_4() {
    let a = archive();
    for i in 0..4 {
        let report = verify_entry(&a, entry(&a, i));
        let got: Vec<String> = report.checks.iter().map(|c| format!("{}:{}", c.check, c.status)).collect();
        assert_eq!(
            got,
            vec![
                "envelope:pass",
                "trust_file:skip",
                "issuer_identity:pass",
                "signature:pass",
                "key_validity:skip",
                "inclusion:pass",
                "checkpoint_signature:pass",
                "witness_quorum:pass",
                "witness_independence:skip",
            ],
            "entry {}",
            i
        );
        assert_eq!(report.verdict, "VERIFIED", "entry {}", i);
    }
}

#[test]
// The retained format 1 receipt still verifies as a format 1 receipt.
fn archived_format_1_receipt() {
    let a = archive();
    let stmt = statement(&a);
    assert_eq!(decode_bundle_any_format(&stmt).unwrap().0, 1);
    let receipts = extract_receipts(&parse_sign1(&stmt).unwrap());
    assert_eq!(receipts.iter().map(|r| parse_receipt(r).unwrap().format).collect::<Vec<_>>(), vec![1]);
    let opts = BundleOptions { checkpoint: Some(s(a.get("receipt").unwrap(), "checkpoint").to_string()), ..Default::default() };
    let report = verify_bundle(&stmt, &trust(&a), &opts).unwrap();
    assert_eq!(report.verdict, "VERIFIED");
    let inclusion = report.checks.iter().find(|c| c.check == "inclusion").unwrap();
    assert!(inclusion.detail.contains("leaf 2 of 3 (log.hivemindax.com/2026)"), "{}", inclusion.detail);
    // In this fixture, the quorum time matches the earliest cosignature, one second before the iat the log signed.
    let iat = parse_receipt(&receipts[0]).unwrap().iat.unwrap();
    assert_eq!(report.witness_times.iter().cloned().fold(f64::INFINITY, f64::min), iat - 1.0);
    assert_eq!(report.registered_at, Some(iat - 1.0));
    assert_eq!(report.checks.iter().find(|c| c.check == "key_validity").map(|c| c.status.as_str()), Some("pass"));
}

#[test]
// No single-bit flip in the log signature line may verify.
fn reject_every_log_signature_bit_flip() {
    let a = archive();
    let stmt = statement(&a);
    let roots = trust(&a);
    let bytes = s(a.get("receipt").unwrap(), "checkpoint").as_bytes().to_vec();
    let start = bytes.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
    let end = start + bytes[start..].iter().position(|b| *b == b'\n').unwrap() + 1;
    assert_eq!((end - start) * 8, 968);
    // As the command line reads a checkpoint file: the bytes as UTF-8 without repair, then the verifier.
    let verdict_of = |b: &[u8]| -> String {
        match note_text_from_bytes(b, "checkpoint file") {
            Err(_) => "REFUSED".into(),
            Ok(text) => verify_bundle(&stmt, &roots, &BundleOptions { checkpoint: Some(text), ..Default::default() }).unwrap().verdict,
        }
    };
    // First confirm that the archived line verifies, so a failed mutation is meaningful.
    assert_eq!(verdict_of(&bytes), "VERIFIED");
    assert_eq!([bytes[end - 2], bytes[end - 1]], [0x3d, 0x0a]);
    let mut verified = Vec::new();
    for i in start..end {
        for bit in 0..8 {
            let mut flipped = bytes.clone();
            flipped[i] ^= 1 << bit;
            if verdict_of(&flipped) == "VERIFIED" {
                verified.push(format!("byte {} 0x{:x} -> 0x{:x}", i - start, bytes[i], flipped[i]));
            }
        }
    }
    assert!(verified.is_empty(), "{:?}", verified);
}

#[test]
// Changing one byte of an entry, its proof or its checkpoint must break verification.
fn reject_entry_proof_and_checkpoint_mutations() {
    let a = archive();
    let proof = entry(&a, 2);
    let mut flipped = STANDARD.decode(s(&proof, "entry")).unwrap();
    let at = flipped.len() - 5;
    flipped[at] ^= 0x01;
    assert_ne!(STANDARD.encode(&flipped), s(&proof, "entry"));
    assert_eq!(verify_entry(&a, with(&proof, "entry", OJson::Str(STANDARD.encode(&flipped)))).verdict, "FAILED");

    let inclusion = proof.get("inclusion").unwrap();
    let hashes = inclusion.get("hashes").and_then(|h| h.as_arr()).unwrap();
    let mut h0 = STANDARD.decode(hashes[0].as_str().unwrap()).unwrap();
    h0[0] ^= 0x80;
    let mut changed = hashes.to_vec();
    changed[0] = OJson::Str(STANDARD.encode(&h0));
    assert_ne!(changed[0], hashes[0]);
    let report = verify_entry(&a, with(&proof, "inclusion", with(inclusion, "hashes", OJson::Arr(changed))));
    assert_eq!(report.checks.iter().find(|c| c.check == "inclusion").map(|c| c.status.as_str()), Some("fail"));

    let cp = s(&proof, "checkpoint").replacen("\n4\n", "\n5\n", 1);
    assert_ne!(cp, s(&proof, "checkpoint"));
    assert_eq!(verify_entry(&a, with(&proof, "checkpoint", OJson::Str(cp))).verdict, "FAILED");
}
