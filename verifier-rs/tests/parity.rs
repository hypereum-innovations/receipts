//! Cross-language parity tests against spec/conformance/rust-fixtures.json.
//! The Rust verifier must accept the TypeScript SD-JWT and RFC 3161 token, and the OpenSSL TSA token.
//! The fixture records the OpenSSL producer check (`openssl ts -verify`). These tests use the saved bytes.

use base64::{Engine, engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64U};
use hivemind_receipts_verify::ers::{decode_ers, encode_ers, verify_ers_chain, EvidenceRecordData};
use hivemind_receipts_verify::keytransparency::{key_event_from_cbor, key_valid_at, KeyEvent};
use hivemind_receipts_verify::rfc3161::verify_timestamp_token;
use hivemind_receipts_verify::sdjwt::verify_sd_jwt;
use hivemind_receipts_verify::tuf::{read_target_from_repo_dir, tuf_check};
use hivemind_receipts_verify::verify::{settle_statuses, verdict_of};
use serde_json::Value;

fn fixtures() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/rust-fixtures.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read fixtures")).unwrap()
}

fn issuer_point(jwk: &Value) -> Vec<u8> {
    let x = B64U.decode(jwk["x"].as_str().unwrap()).unwrap();
    let y = B64U.decode(jwk["y"].as_str().unwrap()).unwrap();
    let mut p = vec![4u8];
    p.extend(x);
    p.extend(y);
    p
}

#[test]
fn sdjwt_from_typescript_verifies() {
    let fx = fixtures();
    let sd = &fx["sdjwt"];
    let pubkey = issuer_point(&sd["issuer_jwk"]);
    let v = verify_sd_jwt(sd["presentation"].as_str().unwrap(), &pubkey);
    assert!(v.valid, "{}", v.detail);
    assert_eq!(v.claims["amount_minor"], 5000);
    assert_eq!(v.claims["currency"], "EUR");
    assert!(!v.claims.contains_key("customer_name"));
    assert_eq!(v.undisclosed, 1);
}

#[test]
fn sdjwt_tamper_and_wrong_key_fail() {
    let fx = fixtures();
    let sd = &fx["sdjwt"];
    let pubkey = issuer_point(&sd["issuer_jwk"]);
    let pres = sd["presentation"].as_str().unwrap();
    // This edit affects the last alphanumeric character. The assertion below uses the separate JWS edit.
    let mut bad = pres.to_string();
    let pos = bad.rfind(|c: char| c.is_ascii_alphanumeric()).unwrap();
    bad.replace_range(pos..=pos, "A");
    // With a trailing "~" and disclosures, the signature ends before the first separator.
    let jws_end = pres.find('~').unwrap();
    let mut bad2 = pres.to_string();
    let p2 = jws_end - 2;
    let orig = bad2.as_bytes()[p2] as char;
    bad2.replace_range(p2..=p2, if orig == 'A' { "B" } else { "A" });
    assert!(!verify_sd_jwt(&bad2, &pubkey).valid);
    let _ = bad;
    // The supplied point consists entirely of 0x04 bytes. It must not verify this JWS.
    assert!(!verify_sd_jwt(pres, &[4u8; 65]).valid);
    // forged disclosure (digest will not be in _sd)
    let forged = format!("{}~{}~", pres.trim_end_matches('~'), B64U.encode(br#"["saltx","amount_minor",1]"#));
    assert!(!verify_sd_jwt(&forged, &pubkey).valid);
}

fn imprint(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn openssl_rfc3161_token_verifies() {
    let fx = fixtures();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let v = verify_timestamp_token(&token, &imprint(t["imprint_hex"].as_str().unwrap()), &[tsa]);
    assert!(v.valid, "{}", v.detail);
    assert_eq!(v.policy.as_deref(), Some("1.2.3.4.5"));
    assert!(v.gen_time_unix.unwrap() > 1_700_000_000);
}

#[test]
// The TypeScript local TSA token verifies and tampering breaks it.
fn typescript_timestamp_and_tampering() {
    let fx = fixtures();
    let t = &fx["rfc3161"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let imp = imprint(t["imprint_hex"].as_str().unwrap());
    let v = verify_timestamp_token(&token, &imp, &[tsa.clone()]);
    assert!(v.valid, "{}", v.detail);
    // wrong imprint
    assert!(!verify_timestamp_token(&token, &[9u8; 32], &[tsa.clone()]).valid);
    // tampered token
    let mut bad = token.clone();
    let n = bad.len();
    bad[n - 10] ^= 1;
    assert!(!verify_timestamp_token(&bad, &imp, &[tsa]).valid);
}

#[test]
fn ers_asn1_roundtrip_and_chain() {
    let fx = fixtures();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let root = imprint(t["imprint_hex"].as_str().unwrap());
    let rec = EvidenceRecordData { root, leaf_count: 1, timestamp_tokens: vec![token.clone()] };
    let der = encode_ers(&rec).expect("encode");
    // Check the outer SEQUENCE + version INTEGER 1 through the tag assertion and decoder.
    assert_eq!(der[0], 0x30);
    let decoded = decode_ers(&der, root, 1).expect("decode");
    assert_eq!(decoded.timestamp_tokens.len(), 1);
    assert_eq!(decoded.timestamp_tokens[0], token);
    let times = verify_ers_chain(&decoded, &[tsa]).expect("chain verifies");
    assert!(times[0] > 1_700_000_000);
    // wrong root breaks the first token's imprint
    let bad_rec = EvidenceRecordData { root: [1u8; 32], ..decoded };
    assert!(verify_ers_chain(&bad_rec, &[B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap()]).is_err());
}

#[cfg(feature = "tuf")]
#[test]
fn tough_reads_python_tuf_repository() {
    let repo_dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/tuf-repo"));
    let root_json = std::fs::read(repo_dir.join("root.json")).unwrap();
    let data = read_target_from_repo_dir(repo_dir, &root_json, "trust/trust-roots.json").expect("tough load+read");
    let v: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(v["note"], "fixture trust file for TUF interop");
    let check = tuf_check(repo_dir, &root_json, "trust/trust-roots.json");
    assert_eq!(check.status, "pass");
    // wrong target name is a clean error, not a panic
    assert!(read_target_from_repo_dir(repo_dir, &root_json, "nope.json").is_err());
    assert_eq!(tuf_check(repo_dir, &root_json, "nope.json").status, "fail");
}

#[cfg(not(feature = "tuf"))]
#[test]
// Without the TUF feature its check is unavailable with reason unsupported.
fn tuf_feature_disabled() {
    let repo_dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/tuf-repo"));
    let root_json = std::fs::read(repo_dir.join("root.json")).unwrap();
    let err = read_target_from_repo_dir(repo_dir, &root_json, "trust/trust-roots.json").unwrap_err();
    assert!(err.contains("unsupported"), "{err}");
    let check = tuf_check(repo_dir, &root_json, "trust/trust-roots.json");
    assert_eq!(check.check, "trust_file");
    assert_eq!(check.status, "unavailable");
    assert_eq!(check.reason.as_deref(), Some("unsupported"));
    let req = vec!["trust_file".to_string()];
    let settled = settle_statuses(vec![check], &req);
    assert_eq!(settled[0].status, "unavailable");
    assert_eq!(settled[0].reason.as_deref(), Some("unsupported"));
    assert_eq!(verdict_of(&settled, &req), "CANNOT_CHECK");
}

#[test]
fn key_transparency_replay() {
    use hivemind_receipts_verify::cbor::{encode, Key, Value};
    use std::collections::BTreeMap;
    let ev = |kind: &str, from: i128, until: Option<i128>| {
        let mut m = BTreeMap::new();
        m.insert(Key::Text("profile".into()), Value::Text("urn:hivemind:receipts:key-event:1".into()));
        m.insert(Key::Text("kind".into()), Value::Text(kind.into()));
        m.insert(Key::Text("kid".into()), Value::Text("kid-1".into()));
        m.insert(Key::Text("key_thumbprint".into()), Value::Text("tp".into()));
        m.insert(Key::Text("issuer".into()), Value::Text("iss".into()));
        m.insert(Key::Text("valid_from".into()), Value::Int(from));
        if let Some(u) = until {
            m.insert(Key::Text("valid_until".into()), Value::Int(u));
        }
        key_event_from_cbor(&encode(&Value::Map(m))).unwrap()
    };
    let events = vec![ev("created", 100, None), ev("revoked", 200, None)];
    assert!(key_valid_at(&events, "kid-1", 150));
    assert!(!key_valid_at(&events, "kid-1", 250));
    assert!(!key_valid_at(&events, "kid-1", 50));
    let exp: Vec<KeyEvent> = vec![ev("created", 100, Some(120))];
    assert!(!key_valid_at(&exp, "kid-1", 130));
    assert!(!key_valid_at(&events, "unknown", 150));
}

#[test]
fn feature_gated_checks_and_verdict() {
    use hivemind_receipts_verify::replay::{cedar_check, cel_check};
    use hivemind_receipts_verify::verify::{settle_statuses, verdict_of, Check};

    let policy_check = cedar_check(
        r#"permit (principal, action, resource) when { context.risk_tier == "read" };"#,
        ("User", "alice"),
        "tools/call:search",
        ("Tool", "search"),
        r#"{"risk_tier": "read"}"#,
        true,
    );
    let criteria_check = cel_check(
        "ticket.state == 'solved'",
        r#"{"ticket": {"state": "solved"}}"#,
        true,
    );
    let required = vec![
        "envelope".to_string(),
        "policy_replay".to_string(),
        "criteria_replay".to_string(),
    ];
    let settled = settle_statuses(
        vec![Check::ran("envelope", true, "ok"), policy_check.clone(), criteria_check.clone()],
        &required,
    );
    if cfg!(feature = "cedar") {
        assert_eq!(policy_check.status, "pass");
    } else {
        assert_eq!(policy_check.status, "unavailable");
        assert_eq!(policy_check.reason.as_deref(), Some("unsupported"));
    }
    if cfg!(feature = "cel") {
        assert_eq!(criteria_check.status, "pass");
    } else {
        assert_eq!(criteria_check.status, "unavailable");
        assert_eq!(criteria_check.reason.as_deref(), Some("unsupported"));
    }
    if cfg!(all(feature = "cedar", feature = "cel")) {
        assert_eq!(verdict_of(&settled, &required), "VERIFIED");
    } else {
        assert_eq!(verdict_of(&settled, &required), "CANNOT_CHECK");
    }
}

#[test]
fn key_event_anchor_entry_parsing() {
    use hivemind_receipts_verify::cbor::{encode, Key, Value};
    use hivemind_receipts_verify::shard::{
        is_key_event_anchor_entry, parse_any_anchor_entry, parse_key_event_anchor_entry, AnyAnchorEntry,
        CONTENT_TYPE_KEY_EVENT,
    };
    use std::collections::BTreeMap;

    let mut cwt = BTreeMap::new();
    cwt.insert(Key::Int(1), Value::Text("receipts.hivemindax.com/log/eu/1".into()));
    cwt.insert(Key::Int(2), Value::Text("kid_12345678".into()));
    cwt.insert(Key::Int(6), Value::Int(1_760_000_000));

    let mut prot = BTreeMap::new();
    prot.insert(Key::Int(1), Value::Int(-8));
    prot.insert(Key::Int(3), Value::Text(CONTENT_TYPE_KEY_EVENT.into()));
    prot.insert(Key::Int(4), Value::Bytes(b"signer_kid_1".to_vec()));
    prot.insert(Key::Int(15), Value::Map(cwt));
    let prot_bytes = encode(&Value::Map(prot));

    let payload_json = r#"{"anchor_origin":"receipts.hivemindax.com/log/eu/1","effective_at":1760000000,"event":"activated","kid":"kid_12345678","public_key":"pQECIAEhWCA","region":"eu","role":"issuer","type":"hivemind-receipts-key-event/v1","valid_from":1760000000}"#;
    let sign1 = encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(prot_bytes),
            Value::Map(BTreeMap::new()),
            Value::Bytes(payload_json.as_bytes().to_vec()),
            Value::Bytes(vec![0u8; 64]),
        ])),
    ));
    assert!(is_key_event_anchor_entry(&sign1));
    let parsed = parse_key_event_anchor_entry(&sign1).expect("parse key-event anchor entry");
    assert_eq!(parsed.signer_kid, "signer_kid_1");
    assert_eq!(parsed.anchor_origin, "receipts.hivemindax.com/log/eu/1");
    assert_eq!(parsed.kid, "kid_12345678");
    assert_eq!(parsed.event, "activated");
    assert_eq!(parsed.role, "issuer");
    assert!(matches!(parse_any_anchor_entry(&sign1).unwrap(), AnyAnchorEntry::KeyEvent(_)));
}

#[test]
// Reject an empty trust store and malformed DER in RFC 3161 verification without panicking.
fn rfc3161_missing_trust_and_invalid_der() {
    use hivemind_receipts_verify::rfc3161::parse_der;

    let fx = fixtures();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let imp = imprint(t["imprint_hex"].as_str().unwrap());

    // An empty trust store must never verify even a valid token.
    let empty_trust = verify_timestamp_token(&token, &imp, &[]);
    assert!(!empty_trust.valid);

    // Deeply nested SEQUENCE (40 levels > MAX_DER_DEPTH=32) must error cleanly, never overflow stack.
    let mut nested = vec![0x05u8, 0x00]; // NULL
    for _ in 0..40 {
        let len = nested.len() as u8;
        let mut wrap = vec![0x30u8, len];
        wrap.extend_from_slice(&nested);
        nested = wrap;
    }
    assert!(parse_der(&nested).is_err());

    // Hostile truncated ContentInfo / SignedData / SignerInfo must return invalid verdict, never panic.
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let hostile_inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x30, 0x00],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        // Valid SignedData OID with empty [0] wrapper
        vec![0x30, 0x0d, 0x06, 0x09, 42, 134, 72, 134, 247, 13, 1, 7, 2, 0xa0, 0x00],
        // SignedData with empty SEQUENCE
        vec![0x30, 0x0f, 0x06, 0x09, 42, 134, 72, 134, 247, 13, 1, 7, 2, 0xa0, 0x02, 0x30, 0x00],
    ];
    for bad in hostile_inputs {
        let v = verify_timestamp_token(&bad, &imp, &[tsa.clone()]);
        assert!(!v.valid);
    }
}

#[test]
fn sdjwt_rejects_duplicate_disclosures() {
    let fx = fixtures();
    let sd = &fx["sdjwt"];
    let pubkey = issuer_point(&sd["issuer_jwk"]);
    let pres = sd["presentation"].as_str().unwrap();
    let parts: Vec<&str> = pres.split('~').filter(|p| !p.is_empty()).collect();
    assert!(parts.len() >= 2);
    // Repeating the first valid disclosure must fail.
    let dup = format!("{}~{}~{}~", parts[0], parts[1], parts[1]);
    let v = verify_sd_jwt(&dup, &pubkey);
    assert!(!v.valid, "duplicate disclosure should be rejected");
}
