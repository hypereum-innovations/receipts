//! Signature and trust verification tests.
//! - NIST ACVP FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 vectors + AKP kty:7 Trust File v2
//! - ES384 (P-384, COSE alg -35) full verification & tamper rejection
//! - Key revocation backdating bypass (compromised log, rogue witness, operator witness, revoked log key)
//! - Cross-log checkpoint origin confusion
//! - Cryptographic equivocation proof verification & CLI exit codes
//! - RFC 3161 (minimal DER, calendar validation, trust and timestamp imprint checks in a bundle)
//! - Bilateral counterparty confirmations (W0-W3, COSE_Sign1 and RFC 9421, anti-inflation)
//! - Key transparency (ties, half-open windows and i128), ERS version and renewal imprint,
//!   SD-JWT trailing ~ and non-string salt, action_line_sanitized and Bidi filtering, batch checks.

use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64U, Engine};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use hivemind_receipts_verify::action_line::{action_line_sanitized, sanitize_plain_text};
use hivemind_receipts_verify::bilateral::{
    bilateral_confirmation_payload_bytes, compute_confirmation_level, counterparty_key_from_cose,
    verify_counterparty_confirmation, CounterpartyConfirmation, Rfc9421Confirmation,
};
use hivemind_receipts_verify::capsule::verify_batch_inclusion;
use hivemind_receipts_verify::cbor::{encode, Key, Value};
use hivemind_receipts_verify::cose::{
    decode_cose_key, ml_dsa_verify_with_context, public_key_from_cose, ALG_ES384, ALG_MLDSA44, ALG_MLDSA65,
    ALG_MLDSA87,
};
use hivemind_receipts_verify::equivocation::verify_equivocation;
use hivemind_receipts_verify::ers::{decode_ers, encode_ers, verify_ers_chain, EvidenceRecordData};
use hivemind_receipts_verify::keytransparency::{key_event_from_cbor, key_valid_at, KeyEvent};
use hivemind_receipts_verify::merkle::{leaf_hash, ConsistencyProof, InclusionProof};
use hivemind_receipts_verify::note::{note_key_id, verify_checkpoint_signatures, NOTE_KEY_ED25519};
use hivemind_receipts_verify::ojson::parse as parse_ojson;
use hivemind_receipts_verify::request::{verify_bilateral_json, verify_equivocation_json, verify_request_json};
use hivemind_receipts_verify::rfc3161::{generalized_time_unix, parse_der, verify_timestamp_token};
use hivemind_receipts_verify::sdjwt::verify_sd_jwt;
use hivemind_receipts_verify::trust::{trust_file_signing_bytes, trust_from_json, trust_root_key_from_cose};
use hivemind_receipts_verify::verify::{verify_bundle, verify_receipt_bundle, BundleOptions, VerifyInput};
use p384::ecdsa::{signature::Signer as P384Signer, Signature as P384Sig, SigningKey as P384SigningKey};
use serde_json::{json, Value as JVal};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::process::Command;

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn sha256_digest_str(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::from("sha256:");
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn cbor_map(entries: Vec<(Key, Value)>) -> Value {
    let mut m = BTreeMap::new();
    for (k, v) in entries {
        m.insert(k, v);
    }
    Value::Map(m)
}

fn node_hash_pair(l: &[u8], r: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + l.len() + r.len());
    buf.push(0x01);
    buf.extend_from_slice(l);
    buf.extend_from_slice(r);
    Sha256::digest(&buf).to_vec()
}

fn ed25519_cose_key_bytes(sk: &EdSigningKey, kid_override: Option<&str>) -> (Vec<u8>, String) {
    let pub_bytes = sk.verifying_key().to_bytes().to_vec();
    let base_map = cbor_map(vec![
        (Key::Int(1), Value::Int(1)),  // OKP
        (Key::Int(3), Value::Int(-8)),
        (Key::Int(-1), Value::Int(6)), // Ed25519
        (Key::Int(-2), Value::Bytes(pub_bytes.clone())),
    ]);
    let (_, _, derived_kid) = public_key_from_cose(&decode_cose_key(&encode(&base_map)).unwrap()).unwrap();
    let kid = kid_override.map(|s| s.to_string()).unwrap_or(derived_kid);
    let full_map = cbor_map(vec![
        (Key::Int(1), Value::Int(1)),
        (Key::Int(2), Value::Bytes(kid.as_bytes().to_vec())),
        (Key::Int(3), Value::Int(-8)),
        (Key::Int(-1), Value::Int(6)),
        (Key::Int(-2), Value::Bytes(pub_bytes)),
    ]);
    (encode(&full_map), kid)
}

fn p384_cose_key_bytes(sk: &P384SigningKey) -> (Vec<u8>, String) {
    let ep = sk.verifying_key().to_encoded_point(false);
    let x = ep.x().unwrap()[..].to_vec();
    let y = ep.y().unwrap()[..].to_vec();
    assert_eq!(x.len(), 48);
    assert_eq!(y.len(), 48);
    let base_map = cbor_map(vec![
        (Key::Int(1), Value::Int(2)),  // EC2
        (Key::Int(3), Value::Int(-35)),
        (Key::Int(-1), Value::Int(2)), // P-384
        (Key::Int(-2), Value::Bytes(x.clone())),
        (Key::Int(-3), Value::Bytes(y.clone())),
    ]);
    let (_, _, kid) = public_key_from_cose(&decode_cose_key(&encode(&base_map)).unwrap()).unwrap();
    let full_map = cbor_map(vec![
        (Key::Int(1), Value::Int(2)),
        (Key::Int(2), Value::Bytes(kid.as_bytes().to_vec())),
        (Key::Int(3), Value::Int(-35)),
        (Key::Int(-1), Value::Int(2)),
        (Key::Int(-2), Value::Bytes(x)),
        (Key::Int(-3), Value::Bytes(y)),
    ]);
    (encode(&full_map), kid)
}

fn mldsa_cose_key_bytes(alg: i128, pk_bytes: &[u8]) -> (Vec<u8>, String) {
    let base_map = cbor_map(vec![
        (Key::Int(1), Value::Int(7)), // AKP
        (Key::Int(3), Value::Int(alg)),
        (Key::Int(-1), Value::Bytes(pk_bytes.to_vec())),
    ]);
    let (_, _, kid) = public_key_from_cose(&decode_cose_key(&encode(&base_map)).unwrap()).unwrap();
    let full_map = cbor_map(vec![
        (Key::Int(1), Value::Int(7)),
        (Key::Int(2), Value::Bytes(kid.as_bytes().to_vec())),
        (Key::Int(3), Value::Int(alg)),
        (Key::Int(-1), Value::Bytes(pk_bytes.to_vec())),
    ]);
    (encode(&full_map), kid)
}

fn sign_cose_sign1(
    alg: i128,
    kid: &str,
    extra_protected: Vec<(Key, Value)>,
    unprotected: Vec<(Key, Value)>,
    payload: &[u8],
    sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut ph_entries = vec![
        (Key::Int(1), Value::Int(alg)),
        (Key::Int(4), Value::Bytes(kid.as_bytes().to_vec())),
    ];
    ph_entries.extend(extra_protected);
    let ph_bytes = encode(&cbor_map(ph_entries));
    let sig_structure = encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(ph_bytes.clone()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]));
    let sig = sign_fn(&sig_structure);
    encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(ph_bytes),
            cbor_map(unprotected),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig),
        ])),
    ))
}

fn sign_note_checkpoint(origin: &str, tree_size: u64, root: &[u8; 32], log_sk: &EdSigningKey, witnesses: &[(&str, &EdSigningKey, u64)]) -> String {
    let body = format!("{}\n{}\n{}\n", origin, tree_size, B64.encode(root));
    let log_pub = log_sk.verifying_key().to_bytes();
    let log_id = note_key_id(origin, NOTE_KEY_ED25519, &log_pub);
    let log_sig = log_sk.sign(body.as_bytes()).to_bytes();
    let mut raw_log = Vec::with_capacity(68);
    raw_log.extend_from_slice(&log_id);
    raw_log.extend_from_slice(&log_sig);
    let mut note = format!("{}\n\u{2014} {} {}\n", body, origin, B64.encode(&raw_log));
    for (w_name, w_sk, ts) in witnesses {
        let w_pub = w_sk.verifying_key().to_bytes();
        let w_id = note_key_id(w_name, 0x04, &w_pub);
        let msg = format!("cosignature/v1\ntime {}\n{}", ts, body);
        let w_sig = w_sk.sign(msg.as_bytes()).to_bytes();
        let mut raw_w = Vec::with_capacity(76);
        raw_w.extend_from_slice(&w_id);
        raw_w.extend_from_slice(&ts.to_be_bytes());
        raw_w.extend_from_slice(&w_sig);
        note.push_str(&format!("\u{2014} {} {}\n", w_name, B64.encode(&raw_w)));
    }
    note
}

fn minimal_capsule_bytes(confirmed_wire: bool) -> (Vec<u8>, String, String) {
    let req_digest = sha256_digest_str(b"request-payload");
    let resp_digest = sha256_digest_str(b"response-payload");
    let salt_commit = sha256_digest_str(b"salt-material");
    let effect_status = if confirmed_wire { "confirmed" } else { "unconfirmed" };
    let mut effect_entries = vec![(Key::Text("status".into()), Value::Text(effect_status.into()))];
    if confirmed_wire {
        effect_entries.push((Key::Text("response_digest".into()), Value::Text(resp_digest.clone())));
    }
    let body_entries = vec![
        (Key::Text("profile".into()), Value::Text("urn:hivemind:receipts:capsule:1".into())),
        (Key::Text("action_id".into()), Value::Text("01J9X7ABCDEFGHJKMNPQRSTVWX".into())),
        (Key::Text("request_digest".into()), Value::Text(req_digest)),
        (Key::Text("verdict_class".into()), Value::Text("executed".into())),
        (
            Key::Text("operation".into()),
            cbor_map(vec![
                (Key::Text("risk_tier".into()), Value::Text("financial".into())),
                (Key::Text("method".into()), Value::Text("POST".into())),
            ]),
        ),
        (
            Key::Text("assurance".into()),
            cbor_map(vec![(Key::Text("ledger_mode".into()), Value::Text("anchored".into()))]),
        ),
        (
            Key::Text("privacy".into()),
            cbor_map(vec![
                (Key::Text("salt_commitment".into()), Value::Text(salt_commit)),
                (Key::Text("disclosure_policy_id".into()), Value::Text("default".into())),
            ]),
        ),
        (Key::Text("effect".into()), cbor_map(effect_entries)),
    ];
    let body_bytes = encode(&cbor_map(body_entries.clone()));
    let capsule_id = sha256_digest_str(&body_bytes);
    let mut full = body_entries;
    full.push((Key::Text("capsule_id".into()), Value::Text(capsule_id.clone())));
    (encode(&cbor_map(full)), capsule_id, resp_digest)
}

fn witness_verifier_key(name: &str, sk: &EdSigningKey) -> String {
    let pub_bytes = sk.verifying_key().to_bytes();
    let id = note_key_id(name, 0x04, &pub_bytes);
    let id_hex: String = id.iter().map(|b| format!("{:02x}", b)).collect();
    let mut raw = Vec::with_capacity(33);
    raw.push(0x04);
    raw.extend_from_slice(&pub_bytes);
    format!("{}+{}+{}", name, id_hex, B64.encode(&raw))
}

fn make_key_entry(kid: &str, alg: &str, cose_key: &[u8], valid_from: i64, revoked_at: Option<i64>) -> JVal {
    let mut obj = serde_json::Map::new();
    obj.insert("kid".into(), JVal::String(kid.into()));
    obj.insert("public_key".into(), JVal::String(B64U.encode(cose_key)));
    obj.insert("alg".into(), JVal::String(alg.into()));
    obj.insert("valid_from".into(), json!(valid_from));
    if let Some(rev) = revoked_at {
        obj.insert("revoked_at".into(), json!(rev));
        obj.insert("reason".into(), JVal::String("key_compromise".into()));
    }
    JVal::Object(obj)
}

fn make_trust_file_v2(
    root_sk: &EdSigningKey,
    root_kid: &str,
    keys: Vec<JVal>,
    logs: Vec<JVal>,
    issuers: Vec<JVal>,
    quorum: u64,
    witnesses: Vec<JVal>,
    required_checks: Vec<&str>,
) -> String {
    let mut payload_obj = json!({
        "version": 2,
        "keys": keys,
        "logs": logs,
        "issuers": issuers,
        "witness_policy": {
            "quorum": quorum,
            "witnesses": witnesses,
        },
        "required_checks": required_checks,
    });
    let unsigned_ojson = parse_ojson(&serde_json::to_string(&payload_obj).unwrap()).unwrap();
    let signing_bytes = trust_file_signing_bytes(&unsigned_ojson);
    let sig = root_sk.sign(&signing_bytes).to_bytes();
    payload_obj.as_object_mut().unwrap().insert(
        "signature".into(),
        json!({
            "kid": root_kid,
            "alg": "EdDSA",
            "value": B64U.encode(sig),
        }),
    );
    serde_json::to_string(&payload_obj).unwrap()
}

fn sign_scitt_receipt(
    log_sk: &EdSigningKey,
    log_kid: &str,
    origin: &str,
    iat: i64,
    tree_size: i64,
    leaf_index: i64,
    path: Vec<Vec<u8>>,
    root_bytes: &[u8],
) -> Vec<u8> {
    let cwt = cbor_map(vec![
        (Key::Int(1), Value::Text(origin.into())),
        (Key::Int(6), Value::Int(iat as i128)),
    ]);
    let ph_bytes = encode(&cbor_map(vec![
        (Key::Int(1), Value::Int(-8)),
        (Key::Int(4), Value::Bytes(log_kid.as_bytes().to_vec())),
        (Key::Int(15), cwt),
        (Key::Int(395), Value::Int(1)),
    ]));
    let inc_bytes = encode(&Value::Array(vec![
        Value::Int(tree_size as i128),
        Value::Int(leaf_index as i128),
        Value::Array(path.into_iter().map(Value::Bytes).collect()),
    ]));
    let vdp = cbor_map(vec![(Key::Int(-1), Value::Array(vec![Value::Bytes(inc_bytes)]))]);
    let sig_structure = encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(ph_bytes.clone()),
        Value::Bytes(Vec::new()),
        Value::Bytes(root_bytes.to_vec()),
    ]));
    let sig = log_sk.sign(&sig_structure).to_bytes().to_vec();
    encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(ph_bytes),
            cbor_map(vec![(Key::Int(396), vdp)]),
            Value::Null,
            Value::Bytes(sig),
        ])),
    ))
}

fn attach_mldsa_countersig(statement_cbor: &[u8], cs_kid: &str, cs_sk: &fips204::ml_dsa_65::PrivateKey) -> Vec<u8> {
    let Value::Tag(18, inner) = hivemind_receipts_verify::cbor::decode(statement_cbor).unwrap() else {
        panic!("expected tag 18");
    };
    let Value::Array(mut arr) = *inner else { panic!("expected array") };
    let Value::Bytes(ref body_ph) = arr[0] else { panic!("expected protected bytes") };
    let Value::Bytes(ref body_sig) = arr[3] else { panic!("expected sig bytes") };
    let cs_ph = encode(&cbor_map(vec![
        (Key::Int(1), Value::Int(-49)),
        (Key::Int(4), Value::Bytes(cs_kid.as_bytes().to_vec())),
    ]));
    let to_sign = encode(&Value::Array(vec![
        Value::Text("CounterSignature".into()),
        Value::Bytes(body_ph.clone()),
        Value::Bytes(cs_ph.clone()),
        Value::Bytes(Vec::new()),
        Value::Bytes(body_sig.clone()),
    ]));
    let cs_sig = cs_sk.try_sign_with_seed(&[5u8; 32], &to_sign, &[]).unwrap().to_vec();
    let cs_entry = Value::Array(vec![Value::Bytes(cs_ph), cbor_map(vec![]), Value::Bytes(cs_sig)]);
    let Value::Map(ref mut uh) = arr[1] else { panic!("expected map") };
    uh.insert(Key::Int(7), Value::Array(vec![cs_entry]));
    encode(&Value::Tag(18, Box::new(Value::Array(arr))))
}

fn attach_receipt_to_statement(statement_cbor: &[u8], receipt_bytes: Vec<u8>) -> Vec<u8> {
    let Value::Tag(18, inner) = hivemind_receipts_verify::cbor::decode(statement_cbor).unwrap() else {
        panic!("expected tag 18");
    };
    let Value::Array(mut arr) = *inner else { panic!("expected array") };
    let Value::Map(ref mut uh) = arr[1] else { panic!("expected map") };
    uh.insert(Key::Int(394), Value::Array(vec![Value::Bytes(receipt_bytes)]));
    encode(&Value::Tag(18, Box::new(Value::Array(arr))))
}


#[test]
// The ACVP vectors cover pure external ML-DSA-44, ML-DSA-65 and ML-DSA-87.
fn acvp_pure_external_ml_dsa() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/conformance/official-vectors/acvp-mldsa65/sigVer-internalProjection.json"
    );
    let doc: JVal = serde_json::from_str(&std::fs::read_to_string(path).expect("read ACVP JSON")).unwrap();
    let groups = doc["testGroups"].as_array().unwrap();
    let mut total_checked = 0usize;
    let mut positive_checked = 0usize;
    let mut negative_checked = 0usize;

    for g in groups {
        if g["signatureInterface"].as_str() != Some("external") || g["preHash"].as_str() != Some("pure") {
            continue;
        }
        if g["externalMu"].as_bool() != Some(false) {
            continue;
        }
        let alg = match g["parameterSet"].as_str().unwrap() {
            "ML-DSA-44" => ALG_MLDSA44,
            "ML-DSA-65" => ALG_MLDSA65,
            "ML-DSA-87" => ALG_MLDSA87,
            other => panic!("unexpected parameterSet {}", other),
        };
        for tc in g["tests"].as_array().unwrap() {
            let expected = tc["testPassed"].as_bool().unwrap();
            let pk = hex_decode(tc["pk"].as_str().unwrap());
            let msg = hex_decode(tc["message"].as_str().unwrap());
            let ctx = hex_decode(tc["context"].as_str().unwrap());
            let sig = hex_decode(tc["signature"].as_str().unwrap());
            let (cose_key_bytes, _kid) = mldsa_cose_key_bytes(alg as i128, &pk);
            let (_pub_key, decoded_alg, _) = public_key_from_cose(&decode_cose_key(&cose_key_bytes).unwrap()).unwrap();
            assert_eq!(decoded_alg, alg);
            let got = ml_dsa_verify_with_context(alg, &pk, &msg, &sig, &ctx);
            assert_eq!(
                got, expected,
                "ACVP mismatch parameterSet={} tcId={} reason={:?}",
                g["parameterSet"], tc["tcId"], tc["reason"]
            );
            total_checked += 1;
            if expected {
                positive_checked += 1;
                // Negative control: flipping one signature bit must fail.
                let mut flipped_sig = sig.clone();
                flipped_sig[0] ^= 0x01;
                assert!(
                    !ml_dsa_verify_with_context(alg, &pk, &msg, &flipped_sig, &ctx),
                    "bit-flipped ML-DSA signature must fail"
                );
            } else {
                negative_checked += 1;
            }
        }
    }
    assert_eq!(total_checked, 45, "expected all 45 pure external ACVP cases (15 each for 44/65/87)");
    assert!(positive_checked > 0 && negative_checked > 0);
}

#[test]
// Trust File v2 accepts ES384 and ML-DSA-65 AKP keys and verifies the signatures.
fn v2_es384_and_ml_dsa_countersignatures() {
    let root_sk = EdSigningKey::from_bytes(&[1u8; 32]);
    let (root_cose, root_kid) = ed25519_cose_key_bytes(&root_sk, None);
    let pinned_root = trust_root_key_from_cose(&B64U.encode(&root_cose)).unwrap();

    // Log and witness keys for valid Trust File v2 + inclusion
    let log_sk = EdSigningKey::from_bytes(&[2u8; 32]);
    let (log_cose, log_kid) = ed25519_cose_key_bytes(&log_sk, None);
    let w_sk = EdSigningKey::from_bytes(&[3u8; 32]);
    let origin = "pqc-test.example/log/1";

    // P-384 (ES384) issuer key
    let p384_sk = P384SigningKey::from_bytes((&[7u8; 48]).into()).unwrap();
    let (p384_cose, p384_kid) = p384_cose_key_bytes(&p384_sk);

    // ML-DSA-65 AKP (kty: 7) issuer key
    let (mldsa_pk, mldsa_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[9u8; 32]);
    let mldsa_pk_bytes = mldsa_pk.into_bytes();
    let (mldsa_cose, mldsa_kid) = mldsa_cose_key_bytes(-49, &mldsa_pk_bytes);

    // The unassigned ML-DSA-65 key must appear in trust.counter_signers.
    let (cs_pk, cs_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[8u8; 32]);
    let (cs_cose, cs_kid) = mldsa_cose_key_bytes(-49, &cs_pk.into_bytes());

    let tf_json = make_trust_file_v2(
        &root_sk,
        &root_kid,
        vec![
            make_key_entry(&log_kid, "EdDSA", &log_cose, 1700000000, None),
            make_key_entry(&p384_kid, "ES384", &p384_cose, 1700000000, None),
            make_key_entry(&mldsa_kid, "ML-DSA-65", &mldsa_cose, 1700000000, None),
            make_key_entry(&cs_kid, "ML-DSA-65", &cs_cose, 1700000000, None),
        ],
        vec![json!({ "origin": origin, "kid": log_kid, "operator": "op-test" })],
        vec![
            json!({ "id": "iss_es384cust1", "keys": [p384_kid], "verified_domain": "es384.example", "complete": true }),
            json!({ "id": "iss_mldsacust1", "keys": [mldsa_kid], "verified_domain": "pqc.example", "complete": true }),
        ],
        1,
        vec![json!({
            "name": "witness-pqc.example",
            "key": witness_verifier_key("witness-pqc.example", &w_sk),
            "operator": "outside-op",
            "independent": true,
        })],
        vec!["envelope", "trust_file", "issuer_identity", "signature", "capsule", "inclusion", "checkpoint_signature"],
    );

    // Both kty: 7 and ES384 must load.
    let trust = trust_from_json(&tf_json, &[pinned_root]).expect("Trust File v2 with ES384 + ML-DSA-65 must load");
    assert_eq!(trust.issuers.get(&p384_kid).unwrap().alg, ALG_ES384);
    assert_eq!(trust.issuers.get(&mldsa_kid).unwrap().alg, ALG_MLDSA65);
    assert_eq!(trust.counter_signers.len(), 1);

    // Verify ES384 + ML-DSA-65 hybrid countersigned statement end-to-end with receipt + checkpoint
    let (capsule_bytes, _, _) = minimal_capsule_bytes(true);
    let es384_raw = sign_cose_sign1(
        -35,
        &p384_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("es384.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| {
            let sig: P384Sig = p384_sk.sign(msg);
            sig.to_bytes().to_vec()
        },
    );
    let es384_base = attach_mldsa_countersig(&es384_raw, &cs_kid, &cs_sk);
    let es384_leaf: [u8; 32] = leaf_hash(&es384_base).try_into().unwrap();
    let es384_rcpt = sign_scitt_receipt(&log_sk, &log_kid, origin, 1700000100, 1, 0, vec![], &es384_leaf);
    let es384_stmt = attach_receipt_to_statement(&es384_base, es384_rcpt);
    let es384_cp = sign_note_checkpoint(origin, 1, &es384_leaf, &log_sk, &[("witness-pqc.example", &w_sk, 1700000110)]);
    let es384_rep = verify_receipt_bundle(
        &VerifyInput { statement: es384_stmt.clone(), checkpoint: Some(es384_cp.clone()), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(es384_rep.verdict, "VERIFIED", "ES384 + ML-DSA-65 countersig report: {:?}", es384_rep.checks);
    assert_eq!(es384_rep.checks.iter().find(|c| c.check == "pq_countersignature").unwrap().status, "pass");

    // A tampered ES384 signature must fail.
    let mut bad_es384 = es384_stmt;
    let last = bad_es384.len() - 1;
    bad_es384[last] ^= 0xFF;
    let bad_es384_rep = verify_receipt_bundle(
        &VerifyInput { statement: bad_es384, checkpoint: Some(es384_cp), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(bad_es384_rep.verdict, "FAILED");

    // Verify ML-DSA-65 direct AKP statement end-to-end with ML-DSA-65 countersig + receipt + checkpoint
    let mldsa_raw = sign_cose_sign1(
        -49,
        &mldsa_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("pqc.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| mldsa_sk.try_sign_with_seed(&[3u8; 32], msg, &[]).unwrap().to_vec(),
    );
    let mldsa_base = attach_mldsa_countersig(&mldsa_raw, &cs_kid, &cs_sk);
    let mldsa_leaf: [u8; 32] = leaf_hash(&mldsa_base).try_into().unwrap();
    let mldsa_rcpt = sign_scitt_receipt(&log_sk, &log_kid, origin, 1700000100, 1, 0, vec![], &mldsa_leaf);
    let mldsa_stmt = attach_receipt_to_statement(&mldsa_base, mldsa_rcpt);
    let mldsa_cp = sign_note_checkpoint(origin, 1, &mldsa_leaf, &log_sk, &[("witness-pqc.example", &w_sk, 1700000110)]);
    let mldsa_rep = verify_receipt_bundle(
        &VerifyInput { statement: mldsa_stmt.clone(), checkpoint: Some(mldsa_cp.clone()), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(mldsa_rep.verdict, "VERIFIED", "ML-DSA-65 report: {:?}", mldsa_rep.checks);

    // A tampered ML-DSA-65 signature must fail.
    let mut bad_mldsa = mldsa_stmt;
    let last = bad_mldsa.len() - 1;
    bad_mldsa[last] ^= 0x01;
    let bad_mldsa_rep = verify_receipt_bundle(
        &VerifyInput { statement: bad_mldsa, checkpoint: Some(mldsa_cp), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(bad_mldsa_rep.verdict, "FAILED");
}


#[test]
// Backdating across revocation, a revoked log key and a mismatched log origin all fail.
fn revocation_and_log_origin_binding() {
    let root_sk = EdSigningKey::from_bytes(&[10u8; 32]);
    let (root_cose, root_kid) = ed25519_cose_key_bytes(&root_sk, None);
    let pinned_root = trust_root_key_from_cose(&B64U.encode(&root_cose)).unwrap();

    let issuer_sk = EdSigningKey::from_bytes(&[11u8; 32]);
    let (issuer_cose, issuer_kid) = ed25519_cose_key_bytes(&issuer_sk, None);

    let log_a_sk = EdSigningKey::from_bytes(&[12u8; 32]);
    let (log_a_cose, log_a_kid) = ed25519_cose_key_bytes(&log_a_sk, None);
    let log_b_sk = EdSigningKey::from_bytes(&[13u8; 32]);
    let (log_b_cose, log_b_kid) = ed25519_cose_key_bytes(&log_b_sk, None);

    let w1_sk = EdSigningKey::from_bytes(&[14u8; 32]);
    let w2_sk = EdSigningKey::from_bytes(&[15u8; 32]);

    let origin_a = "log-a.example/v1";
    let origin_b = "log-b.example/v1";
    let t_valid_from = 1700000000i64;
    let t_revoked_at = 1700001000i64;

    let build_trust = |issuer_revoked: Option<i64>, log_a_revoked: Option<i64>, quorum: u64| {
        let tf = make_trust_file_v2(
            &root_sk,
            &root_kid,
            vec![
                make_key_entry(&issuer_kid, "EdDSA", &issuer_cose, t_valid_from, issuer_revoked),
                make_key_entry(&log_a_kid, "EdDSA", &log_a_cose, t_valid_from, log_a_revoked),
                make_key_entry(&log_b_kid, "EdDSA", &log_b_cose, t_valid_from, None),
            ],
            vec![
                json!({ "origin": origin_a, "kid": log_a_kid, "operator": "op-a" }),
                json!({ "origin": origin_b, "kid": log_b_kid, "operator": "op-b" }),
            ],
            vec![json!({ "id": "iss_revtest01", "keys": [issuer_kid], "verified_domain": "issuer.example", "complete": true })],
            quorum,
            vec![
                json!({
                    "name": "witness-one.example",
                    "key": witness_verifier_key("witness-one.example", &w1_sk),
                    "operator": "outside-1",
                    "independent": true,
                }),
                json!({
                    "name": "witness-two.example",
                    "key": witness_verifier_key("witness-two.example", &w2_sk),
                    "operator": "outside-2",
                    "independent": true,
                }),
            ],
            vec!["envelope", "trust_file", "issuer_identity", "signature", "key_validity", "capsule", "inclusion", "checkpoint_signature", "witness_quorum"],
        );
        trust_from_json(&tf, std::slice::from_ref(&pinned_root)).unwrap()
    };

    let (capsule_bytes, _, _) = minimal_capsule_bytes(true);
    let base_stmt = sign_cose_sign1(
        -8,
        &issuer_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("issuer.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| issuer_sk.sign(msg).to_bytes().to_vec(),
    );
    let leaf = leaf_hash(&base_stmt);
    let root: [u8; 32] = leaf.as_slice().try_into().unwrap();

    // The compromised log backdates receipt.iat (t_revoked_at - 500). One witness signs at t_revoked_at + 10.
    // Quorum requires both, so its time is t_revoked_at + 20, after revocation.
    let receipt_backdated = sign_scitt_receipt(&log_a_sk, &log_a_kid, origin_a, t_revoked_at - 500, 1, 0, vec![], &root);
    let stmt_backdated = attach_receipt_to_statement(&base_stmt, receipt_backdated);
    let cp_after_rev = sign_note_checkpoint(
        origin_a,
        1,
        &root,
        &log_a_sk,
        &[
            ("witness-one.example", &w1_sk, (t_revoked_at + 10) as u64),
            ("witness-two.example", &w2_sk, (t_revoked_at + 20) as u64),
        ],
    );
    let rep1 = verify_receipt_bundle(
        &VerifyInput { statement: stmt_backdated.clone(), checkpoint: Some(cp_after_rev), ..Default::default() },
        &build_trust(Some(t_revoked_at), None, 2),
    )
    .unwrap();
    assert_eq!(rep1.verdict, "FAILED");
    assert_eq!(rep1.checks.iter().find(|c| c.check == "key_validity").unwrap().status, "fail");

    // With quorum=2, one witness backdates to t_revoked_at - 100 and the second signs at t_revoked_at + 5.
    // Sorted timestamps = [t_revoked_at - 100, t_revoked_at + 5].
    // Index (quorum - 1 = 1) is t_revoked_at + 5 >= revoked_at, so the check fails.
    let cp_rogue_witness = sign_note_checkpoint(
        origin_a,
        1,
        &root,
        &log_a_sk,
        &[
            ("witness-one.example", &w1_sk, (t_revoked_at - 100) as u64),
            ("witness-two.example", &w2_sk, (t_revoked_at + 5) as u64),
        ],
    );
    let rep2 = verify_receipt_bundle(
        &VerifyInput { statement: stmt_backdated.clone(), checkpoint: Some(cp_rogue_witness), ..Default::default() },
        &build_trust(Some(t_revoked_at), None, 2),
    )
    .unwrap();
    assert_eq!(rep2.verdict, "FAILED");
    assert_eq!(rep2.checks.iter().find(|c| c.check == "key_validity").unwrap().status, "fail");

    // Both witnesses attested before revoked_at (quorum time = t_revoked_at - 50 < t_revoked_at). The check passes.
    let cp_before_rev = sign_note_checkpoint(
        origin_a,
        1,
        &root,
        &log_a_sk,
        &[
            ("witness-one.example", &w1_sk, (t_revoked_at - 80) as u64),
            ("witness-two.example", &w2_sk, (t_revoked_at - 50) as u64),
        ],
    );
    let rep_ok = verify_receipt_bundle(
        &VerifyInput { statement: stmt_backdated.clone(), checkpoint: Some(cp_before_rev.clone()), ..Default::default() },
        &build_trust(Some(t_revoked_at), None, 2),
    )
    .unwrap();
    assert_eq!(rep_ok.verdict, "VERIFIED", "positive control checks: {:?}", rep_ok.checks);

    // The log signing key was revoked before quorum time, so key_validity must fail.
    let rep_revoked_log = verify_receipt_bundle(
        &VerifyInput { statement: stmt_backdated, checkpoint: Some(cp_before_rev), ..Default::default() },
        &build_trust(None, Some(t_revoked_at - 60), 2),
    )
    .unwrap();
    assert_eq!(rep_revoked_log.verdict, "FAILED");
    assert_eq!(rep_revoked_log.checks.iter().find(|c| c.check == "key_validity").unwrap().status, "fail");

    // Cross-log origin confusion - log A's key signs a checkpoint whose origin header claims log B.
    let body_b = format!("{}\n1\n{}\n", origin_b, B64.encode(root));
    let log_a_id = note_key_id(origin_a, NOTE_KEY_ED25519, &log_a_sk.verifying_key().to_bytes());
    let mut forged_raw = Vec::with_capacity(68);
    forged_raw.extend_from_slice(&log_a_id);
    forged_raw.extend_from_slice(&log_a_sk.sign(body_b.as_bytes()).to_bytes());
    let confused_cp = format!("{}\n\u{2014} {} {}\n", body_b, origin_a, B64.encode(&forged_raw));
    let trust = build_trust(None, None, 1);
    let (_, log_valid, _) = verify_checkpoint_signatures(&confused_cp, &trust.note_verifiers).unwrap();
    assert!(!log_valid, "log A key must NEVER verify a checkpoint claiming origin B");
}


#[test]
// Check a direct fork, an inconsistent proof and a consistent view through the library and CLI.
fn checkpoint_forks_and_cli_verdicts() {
    let root_sk = EdSigningKey::from_bytes(&[20u8; 32]);
    let (root_cose, root_kid) = ed25519_cose_key_bytes(&root_sk, None);
    let pinned_root = trust_root_key_from_cose(&B64U.encode(&root_cose)).unwrap();

    let log_sk = EdSigningKey::from_bytes(&[21u8; 32]);
    let (log_cose, log_kid) = ed25519_cose_key_bytes(&log_sk, None);
    let w_sk = EdSigningKey::from_bytes(&[22u8; 32]);
    let origin = "equiv.example/log/1";

    let tf_json = make_trust_file_v2(
        &root_sk,
        &root_kid,
        vec![make_key_entry(&log_kid, "EdDSA", &log_cose, 1700000000, None)],
        vec![json!({ "origin": origin, "kid": log_kid, "operator": "op" })],
        vec![],
        1,
        vec![json!({
            "name": "witness-equiv.example",
            "key": witness_verifier_key("witness-equiv.example", &w_sk),
            "operator": "outside-op",
            "independent": true,
        })],
        vec!["envelope", "trust_file", "issuer_identity", "signature", "capsule", "inclusion", "checkpoint_signature"],
    );
    let trust = trust_from_json(&tf_json, std::slice::from_ref(&pinned_root)).unwrap();

    let l0 = leaf_hash(b"entry-0");
    let l1 = leaf_hash(b"entry-1");
    let l0_alt = leaf_hash(b"entry-0-fork");
    let root1: [u8; 32] = l0.as_slice().try_into().unwrap();
    let root1_fork: [u8; 32] = l0_alt.as_slice().try_into().unwrap();
    let root2: [u8; 32] = node_hash_pair(&l0, &l1).as_slice().try_into().unwrap();

    let cp1 = sign_note_checkpoint(origin, 1, &root1, &log_sk, &[]);
    let cp1_fork = sign_note_checkpoint(origin, 1, &root1_fork, &log_sk, &[]);
    let cp2 = sign_note_checkpoint(origin, 2, &root2, &log_sk, &[]);

    // Same-size fork -> EQUIVOCATION_PROVEN
    let r_fork = verify_equivocation(&cp1, &cp1_fork, &trust, None);
    assert_eq!(r_fork.verdict, "EQUIVOCATION_PROVEN");
    assert!(r_fork.equivocation_proven);
    assert_eq!(r_fork.origin.as_deref(), Some(origin));

    // Different sizes, valid consistency proof -> CONSISTENT
    let good_proof = ConsistencyProof { first_size: 1.0, second_size: 2.0, hashes: vec![l1.clone()] };
    let r_ok = verify_equivocation(&cp1, &cp2, &trust, Some(&good_proof));
    assert_eq!(r_ok.verdict, "CONSISTENT");
    assert!(!r_ok.equivocation_proven);

    // Different sizes, a changed node: the proof does not rebuild the larger root, so it proves nothing -> INVALID_INPUT
    let mut bad_hash = l1.clone();
    bad_hash[0] ^= 0xFF;
    let bad_proof = ConsistencyProof { first_size: 1.0, second_size: 2.0, hashes: vec![bad_hash] };
    let r_bad_proof = verify_equivocation(&cp1, &cp2, &trust, Some(&bad_proof));
    assert_eq!(r_bad_proof.verdict, "INVALID_INPUT");
    assert!(!r_bad_proof.equivocation_proven);

    // Different sizes, no proof -> CANNOT_CHECK
    let r_no_proof = verify_equivocation(&cp1, &cp2, &trust, None);
    assert_eq!(r_no_proof.verdict, "CANNOT_CHECK");
    assert!(!r_no_proof.equivocation_proven);

    // Size-0 checkpoint with non-empty root -> EQUIVOCATION_PROVEN
    let cp0_bad = sign_note_checkpoint(origin, 0, &root1, &log_sk, &[]);
    let r_sz0 = verify_equivocation(&cp0_bad, &cp1, &trust, None);
    assert_eq!(r_sz0.verdict, "EQUIVOCATION_PROVEN");
    assert!(r_sz0.equivocation_proven);

    // A forged signature gives INVALID_INPUT because a log accusation needs a valid signature.
    let rogue_sk = EdSigningKey::from_bytes(&[99u8; 32]);
    let cp_forged = sign_note_checkpoint(origin, 1, &root1_fork, &rogue_sk, &[]);
    let r_forged = verify_equivocation(&cp1, &cp_forged, &trust, None);
    assert_eq!(r_forged.verdict, "INVALID_INPUT");
    assert!(!r_forged.equivocation_proven);

    // JSON entrypoint round-trip
    let req_json = json!({
        "checkpoint_a": cp1,
        "checkpoint_b": cp1_fork,
        "trust": serde_json::from_str::<JVal>(&tf_json).unwrap(),
        "trust_roots": [B64U.encode(&root_cose)],
    })
    .to_string();
    let parsed_resp: JVal = serde_json::from_str(&verify_equivocation_json(&req_json)).unwrap();
    assert_eq!(parsed_resp["verdict"], "EQUIVOCATION_PROVEN");
    assert_eq!(parsed_resp["equivocation_proven"], true);

    // Native CLI `hivemind-receipts-verify equivocation` exit codes (0=CONSISTENT, 1=EQUIVOCATION_PROVEN, 3=CANNOT_CHECK)
    let tmp = std::env::temp_dir().join(format!("hv-equiv-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let f_trust = tmp.join("trust.json");
    let f_root = tmp.join("root.cose");
    let f_cp1 = tmp.join("cp1.txt");
    let f_cp1_fork = tmp.join("cp1_fork.txt");
    let f_cp2 = tmp.join("cp2.txt");
    let f_proof = tmp.join("proof.json");
    std::fs::write(&f_trust, &tf_json).unwrap();
    std::fs::write(&f_root, &root_cose).unwrap();
    std::fs::write(&f_cp1, &cp1).unwrap();
    std::fs::write(&f_cp1_fork, &cp1_fork).unwrap();
    std::fs::write(&f_cp2, &cp2).unwrap();
    std::fs::write(&f_proof, json!({ "first_size": 1, "second_size": 2, "hashes": [B64.encode(&l1)] }).to_string()).unwrap();

    let hv_bin = env!("CARGO_BIN_EXE_hivemind-receipts-verify");
    let out_fork = Command::new(hv_bin)
        .args(["equivocation", f_cp1.to_str().unwrap(), f_cp1_fork.to_str().unwrap(), "--trust", f_trust.to_str().unwrap(), "--trust-root", f_root.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out_fork.status.code(), Some(1), "fork stdout: {}", String::from_utf8_lossy(&out_fork.stdout));

    let out_ok = Command::new(hv_bin)
        .args(["equivocation", f_cp1.to_str().unwrap(), f_cp2.to_str().unwrap(), "--trust", f_trust.to_str().unwrap(), "--trust-root", f_root.to_str().unwrap(), "--proof", f_proof.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out_ok.status.code(), Some(0), "consistent stdout: {}", String::from_utf8_lossy(&out_ok.stdout));

    let out_cc = Command::new(hv_bin)
        .args(["equivocation", f_cp1.to_str().unwrap(), f_cp2.to_str().unwrap(), "--trust", f_trust.to_str().unwrap(), "--trust-root", f_root.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out_cc.status.code(), Some(3), "cannot_check stdout: {}", String::from_utf8_lossy(&out_cc.stdout));
    let _ = std::fs::remove_dir_all(&tmp);
}


#[test]
// Check RFC 3161 DER rules, calendar time and the bundle path. The fixture uses SHA-256.
fn rfc3161_der_time_and_bundle_trust() {
    // A non-minimal DER length 0x81 0x05 must be rejected.
    let non_minimal = [0x04u8, 0x81, 0x05, 1, 2, 3, 4, 5];
    assert!(parse_der(&non_minimal).is_err(), "non-minimal DER 0x81 0x05 must fail");

    // A leading zero in the long-form length must be rejected.
    let leading_zero_len = [0x04u8, 0x82, 0x00, 0x80];
    assert!(parse_der(&leading_zero_len).is_err(), "leading zero DER length must fail");

    // Strict calendar GeneralizedTime validation
    assert!(generalized_time_unix(b"20260228235959Z").is_ok());
    assert!(generalized_time_unix(b"20240229120000Z").is_ok()); // leap year
    assert!(generalized_time_unix(b"20260229120000Z").is_err(), "non-leap Feb 29 must fail");
    assert!(generalized_time_unix(b"20260231000000Z").is_err(), "Feb 31 must fail");
    assert!(generalized_time_unix(b"20260101000000Zjunk").is_err(), "trailing garbage must fail");
    assert!(generalized_time_unix(b"20260101000000.Z").is_err(), "empty fractional seconds must fail");

    // The OpenSSL token needs a trusted TSA certificate. This pair does not exercise SHA-1 rejection.
    let fx: JVal = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/rust-fixtures.json")).unwrap(),
    )
    .unwrap();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let imp_bytes = hex_decode(t["imprint_hex"].as_str().unwrap());
    let imp: [u8; 32] = imp_bytes.try_into().unwrap();
    assert!(!verify_timestamp_token(&token, &imp, &[]).valid);
    assert!(verify_timestamp_token(&token, &imp, &[tsa.clone()]).valid);

    // Wired verify_receipt_bundle with timestamp_token + required_checks: ["timestamp"]
    let root_sk = EdSigningKey::from_bytes(&[30u8; 32]);
    let (root_cose, root_kid) = ed25519_cose_key_bytes(&root_sk, None);
    let pinned_root = trust_root_key_from_cose(&B64U.encode(&root_cose)).unwrap();
    let issuer_sk = EdSigningKey::from_bytes(&[31u8; 32]);
    let (issuer_cose, issuer_kid) = ed25519_cose_key_bytes(&issuer_sk, None);
    let log_sk = EdSigningKey::from_bytes(&[32u8; 32]);
    let (log_cose, log_kid) = ed25519_cose_key_bytes(&log_sk, None);
    let w_sk = EdSigningKey::from_bytes(&[33u8; 32]);
    let origin = "ts-log.example/v1";
    let tf_json = make_trust_file_v2(
        &root_sk,
        &root_kid,
        vec![
            make_key_entry(&issuer_kid, "EdDSA", &issuer_cose, 1700000000, None),
            make_key_entry(&log_kid, "EdDSA", &log_cose, 1700000000, None),
        ],
        vec![json!({ "origin": origin, "kid": log_kid, "operator": "op-ts" })],
        vec![json!({ "id": "iss_tstest001", "keys": [issuer_kid], "verified_domain": "ts.example", "complete": true })],
        1,
        vec![json!({
            "name": "witness-ts.example",
            "key": witness_verifier_key("witness-ts.example", &w_sk),
            "operator": "outside-ts",
            "independent": true,
        })],
        vec!["envelope", "trust_file", "issuer_identity", "signature", "capsule", "inclusion", "checkpoint_signature", "timestamp"],
    );
    let trust = trust_from_json(&tf_json, &[pinned_root]).unwrap();
    let (capsule_bytes, _, _) = minimal_capsule_bytes(true);
    let stmt_base = sign_cose_sign1(
        -8,
        &issuer_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("ts.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| issuer_sk.sign(msg).to_bytes().to_vec(),
    );
    let stmt_leaf: [u8; 32] = leaf_hash(&stmt_base).try_into().unwrap();
    let rcpt = sign_scitt_receipt(&log_sk, &log_kid, origin, 1700000100, 1, 0, vec![], &stmt_leaf);
    let stmt = attach_receipt_to_statement(&stmt_base, rcpt);
    let cp = sign_note_checkpoint(origin, 1, &stmt_leaf, &log_sk, &[("witness-ts.example", &w_sk, 1700000110)]);

    // For this `stmt` the token covers a different imprint than the checkpoint body.
    // The timestamp check must fail and confirmation_level must not be W3.
    let rep_mismatch = verify_receipt_bundle(
        &VerifyInput {
            statement: stmt.clone(),
            checkpoint: Some(cp.clone()),
            timestamp_token: Some(token.clone()),
            trusted_tsa_certs: vec![tsa],
            ..Default::default()
        },
        &trust,
    )
    .unwrap();
    assert_eq!(rep_mismatch.verdict, "FAILED");
    assert_eq!(rep_mismatch.checks.iter().find(|c| c.check == "timestamp").unwrap().status, "fail");
    assert_ne!(rep_mismatch.confirmation_level, "W3");

    // Token present without trusted TSA certs -> timestamp is unavailable(trust_root_missing) -> CANNOT_CHECK
    let rep_no_tsa = verify_receipt_bundle(
        &VerifyInput {
            statement: stmt,
            checkpoint: Some(cp),
            timestamp_token: Some(token),
            ..Default::default()
        },
        &trust,
    )
    .unwrap();
    assert_eq!(rep_no_tsa.verdict, "CANNOT_CHECK");
    let ts_chk = rep_no_tsa.checks.iter().find(|c| c.check == "timestamp").unwrap();
    assert_eq!(ts_chk.status, "unavailable");
    assert_eq!(ts_chk.reason.as_deref(), Some("trust_root_missing"));
}


#[test]
// COSE and RFC 9421 confirmations cannot raise the level beyond the evidence.
fn cose_and_http_confirmation_levels() {
    let cp_sk = P384SigningKey::from_bytes((&[41u8; 48]).into()).unwrap();
    let (cp_cose, cp_kid) = p384_cose_key_bytes(&cp_sk);
    let (k_id, pk, alg) = counterparty_key_from_cose(&B64U.encode(&cp_cose), None).unwrap();
    let mut cp_keys = HashMap::new();
    cp_keys.insert(k_id.clone(), (pk, alg));

    let (_capsule_bytes, cap_digest, eff_digest) = minimal_capsule_bytes(true);

    // Valid COSE_Sign1 bilateral confirmation (ES384, canonical UTF-8 JSON payload matching bilateral.ts)
    let payload = bilateral_confirmation_payload_bytes(&cap_digest, &eff_digest);
    let cose_conf_bytes = sign_cose_sign1(-35, &cp_kid, vec![], vec![], &payload, |msg| {
        let sig: P384Sig = cp_sk.sign(msg);
        sig.to_bytes().to_vec()
    });
    let conf = CounterpartyConfirmation::CoseSign1 { kid: cp_kid.clone(), cose_sign1: cose_conf_bytes.clone() };
    let ok = verify_counterparty_confirmation(&conf, &cap_digest, &eff_digest, &cp_keys);
    assert!(ok.valid, "{}", ok.detail);
    assert_eq!(ok.level, "W2");

    // A tampered COSE signature must fail (W0).
    let mut bad_bytes = cose_conf_bytes;
    let end = bad_bytes.len() - 1;
    bad_bytes[end] ^= 0x01;
    let bad = verify_counterparty_confirmation(
        &CounterpartyConfirmation::CoseSign1 { kid: cp_kid.clone(), cose_sign1: bad_bytes },
        &cap_digest,
        &eff_digest,
        &cp_keys,
    );
    assert!(!bad.valid);
    assert_eq!(bad.level, "W0");

    // Valid RFC 9421 confirmation (Ed25519)
    let ed_sk = EdSigningKey::from_bytes(&[42u8; 32]);
    let (ed_cose, ed_kid) = ed25519_cose_key_bytes(&ed_sk, None);
    let (ed_id, ed_pk, ed_alg) = counterparty_key_from_cose(&B64U.encode(&ed_cose), None).unwrap();
    cp_keys.insert(ed_id, (ed_pk, ed_alg));

    let sig_input = format!(
        "\"x-hivemind-capsule-digest\": {}\n\"x-hivemind-effect-digest\": {}\n\"@signature-params\": (\"x-hivemind-capsule-digest\" \"x-hivemind-effect-digest\");created=1750000001;keyid=\"{}\";alg=\"ed25519\"",
        cap_digest, eff_digest, ed_kid
    );
    let sig = ed_sk.sign(sig_input.as_bytes()).to_bytes().to_vec();
    let rfc9421_conf = CounterpartyConfirmation::Rfc9421 {
        kid: ed_kid.clone(),
        rfc9421: Rfc9421Confirmation {
            signature_input: sig_input,
            signature: sig.clone(),
            alg: "ed25519".into(),
            capsule_digest: cap_digest.clone(),
            effect_digest: eff_digest.clone(),
        },
    };
    let ok_9421 = verify_counterparty_confirmation(&rfc9421_conf, &cap_digest, &eff_digest, &cp_keys);
    assert!(ok_9421.valid, "{}", ok_9421.detail);
    assert_eq!(ok_9421.level, "W2");

    // JSON API check
    let bilat_req = json!({
        "confirmation": {
            "format": "rfc9421",
            "kid": ed_kid,
            "rfc9421": {
                "signature_input": match &rfc9421_conf { CounterpartyConfirmation::Rfc9421 { rfc9421, .. } => &rfc9421.signature_input, _ => unreachable!() },
                "signature": B64.encode(&sig),
                "alg": "ed25519",
                "capsule_digest": cap_digest,
                "effect_digest": eff_digest,
            }
        },
        "capsule_digest": cap_digest,
        "effect_digest": eff_digest,
        "counterparty_keys": [{ "kid": ed_kid, "cose_key": B64U.encode(&ed_cose) }]
    })
    .to_string();
    let bilat_resp: JVal = serde_json::from_str(&verify_bilateral_json(&bilat_req)).unwrap();
    assert_eq!(bilat_resp["valid"], true);
    assert_eq!(bilat_resp["level"], "W2");

    // When any_check_failed == true, confirmation_level never reaches W2 or W3.
    assert_eq!(compute_confirmation_level(true, true, true, true, true, true, true, true), "W1");
    assert_eq!(compute_confirmation_level(true, true, true, true, true, false, false, false), "W2");
    assert_eq!(compute_confirmation_level(true, true, true, true, false, true, false, false), "W3");
    assert_eq!(compute_confirmation_level(false, true, true, true, true, true, true, true), "W0");
}


#[test]
// Check secondary invariants for key events, evidence, disclosures and batches.
fn key_events_evidence_disclosures_and_batches() {
    // Key transparency: revoked beats created at the same timestamp. The window is half-open [from, until).
    // An i128 timestamp outside i64 must be rejected.
    let events = vec![
        KeyEvent {
            profile: "urn:hivemind:receipts:key-event:1".into(),
            kind: "created".into(),
            kid: "k1".into(),
            key_thumbprint: "tp1".into(),
            issuer: "issuer.example".into(),
            valid_from: 100,
            valid_until: Some(200),
            supersedes: None,
            reason: None,
        },
        KeyEvent {
            profile: "urn:hivemind:receipts:key-event:1".into(),
            kind: "revoked".into(),
            kid: "k1".into(),
            key_thumbprint: "tp1".into(),
            issuer: "issuer.example".into(),
            valid_from: 100,
            valid_until: None,
            supersedes: None,
            reason: Some("compromise".into()),
        },
    ];
    assert!(!key_valid_at(&events, "k1", 100), "revoked at identical timestamp must beat created");

    let events_window = vec![KeyEvent {
        profile: "urn:hivemind:receipts:key-event:1".into(),
        kind: "created".into(),
        kid: "k2".into(),
        key_thumbprint: "tp2".into(),
        issuer: "issuer.example".into(),
        valid_from: 100,
        valid_until: Some(200),
        supersedes: None,
        reason: None,
    }];
    assert!(key_valid_at(&events_window, "k2", 199));
    assert!(!key_valid_at(&events_window, "k2", 200), "half-open [from, until): at == until must NOT be valid");

    let overflow_cbor = encode(&cbor_map(vec![
        (Key::Text("profile".into()), Value::Text("urn:hivemind:receipts:key-event:1".into())),
        (Key::Text("kind".into()), Value::Text("created".into())),
        (Key::Text("kid".into()), Value::Text("k-big".into())),
        (Key::Text("valid_from".into()), Value::Int((i64::MAX as i128) + 10)),
    ]));
    assert!(key_event_from_cbor(&overflow_cbor).is_err(), "i128 > i64::MAX timestamp must error, not truncate");

    // ERS requires version 1. This case checks a changed version and an invalid renewal imprint.
    let fx: JVal = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/rust-fixtures.json")).unwrap(),
    )
    .unwrap();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let tsa = B64.decode(t["tsa_cert_b64"].as_str().unwrap()).unwrap();
    let imp_bytes: [u8; 32] = hex_decode(t["imprint_hex"].as_str().unwrap()).try_into().unwrap();

    let ers_data = EvidenceRecordData {
        root: imp_bytes,
        leaf_count: 1,
        timestamp_tokens: vec![token.clone()],
    };
    let ers_der = encode_ers(&ers_data).expect("encode_ers");
    let decoded_ers = decode_ers(&ers_der, imp_bytes, 1).expect("decode_ers");
    assert_eq!(decoded_ers.timestamp_tokens.len(), 1);
    assert!(verify_ers_chain(&decoded_ers, std::slice::from_ref(&tsa)).is_ok());

    // Changing the version from 1 to 2 must make decode_ers reject the record.
    let mut bad_ver_der = ers_der.clone();
    // In SEQUENCE { INTEGER 1, ... }, INTEGER 1 is 02 01 01 near the start
    let pos = bad_ver_der.windows(3).position(|w| w == [0x02, 0x01, 0x01]).expect("find version 1");
    bad_ver_der[pos + 2] = 0x02;
    assert!(decode_ers(&bad_ver_der, imp_bytes, 1).is_err(), "ERS version != 1 must be rejected");

    // In verify_ers_chain a duplicate token cannot cover the renewal imprint.
    // Equal genTime values alone are allowed. A decreasing genTime is rejected separately.
    let ers_non_mono = EvidenceRecordData {
        root: imp_bytes,
        leaf_count: 1,
        timestamp_tokens: vec![token.clone(), token],
    };
    assert!(verify_ers_chain(&ers_non_mono, &[tsa]).is_err(), "non-monotonic genTime must fail");

    // SD-JWT rejects a missing trailing `~` and the altered disclosure with a non-string salt.
    // The replacement also changes its digest. This does not isolate the salt check or test duplicate `_sd` digests.
    let sd = &fx["sdjwt"];
    let x = B64U.decode(sd["issuer_jwk"]["x"].as_str().unwrap()).unwrap();
    let y = B64U.decode(sd["issuer_jwk"]["y"].as_str().unwrap()).unwrap();
    let mut pub_pt = vec![4u8];
    pub_pt.extend(x);
    pub_pt.extend(y);
    let pres = sd["presentation"].as_str().unwrap();
    let no_trailing = pres.trim_end_matches('~');
    assert!(!verify_sd_jwt(no_trailing, &pub_pt).valid, "missing trailing ~ must fail");
    let bad_salt_disc = B64U.encode(br#"[12345,"amount_minor",5000]"#);
    let with_num_salt = format!("{}~{}~", pres.split('~').next().unwrap(), bad_salt_disc);
    assert!(!verify_sd_jwt(&with_num_salt, &pub_pt).valid, "non-string salt must fail");

    // sanitize_plain_text strips Bidi RLO U+202E, ZWSP and line/paragraph separators.
    // The action_line_sanitized record below lacks an operation, so that call tests an error path.
    assert_eq!(sanitize_plain_text("pay \u{202E}001\u{202C}\u{200B}\u{2028}EUR\u{2029}"), "pay 001EUR");
    let rec = parse_ojson(r#"{"kind":"payment","actor":"alice","target":"bob\u202E","amount":"10","currency":"EUR"}"#).unwrap();
    let line = action_line_sanitized(&rec);
    assert!(!format!("{:?}", line).contains('\u{202E}'));

    // Batch inclusion rejects an invalid batch_root digest and a mismatched expected_count.
    let leaf = leaf_hash(b"capsule-x");
    let bad_root_hex = "not-a-sha256-digest";
    let proof_sz1 = InclusionProof { tree_size: 1.0, leaf_index: 0.0, hashes: vec![] };
    assert!(!verify_batch_inclusion(b"capsule-x", &proof_sz1, bad_root_hex, Some(1.0)));
    let valid_root = format!("sha256:{}", leaf.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    assert!(verify_batch_inclusion(b"capsule-x", &proof_sz1, &valid_root, Some(1.0)));
    assert!(!verify_batch_inclusion(b"capsule-x", &proof_sz1, &valid_root, Some(2.0)), "mismatched batch count must fail");
}

// Trust File v2 required_checks stripping and operator witness collusion

#[test]
// An untrusted v2 trust file cannot bypass verification by dropping trust_file from required_checks.
fn untrusted_policy_cannot_skip_root_check() {
    let attacker_root_sk = EdSigningKey::from_bytes(&[81u8; 32]);
    let (attacker_root_cose, attacker_root_kid) = ed25519_cose_key_bytes(&attacker_root_sk, None);
    let attacker_root_pinned = trust_root_key_from_cose(&B64U.encode(&attacker_root_cose)).unwrap();

    let real_root_sk = EdSigningKey::from_bytes(&[82u8; 32]);
    let (real_root_cose, _) = ed25519_cose_key_bytes(&real_root_sk, None);
    let real_root_pinned = trust_root_key_from_cose(&B64U.encode(&real_root_cose)).unwrap();

    let issuer_sk = EdSigningKey::from_bytes(&[83u8; 32]);
    let (issuer_cose, issuer_kid) = ed25519_cose_key_bytes(&issuer_sk, None);
    let log_sk = EdSigningKey::from_bytes(&[84u8; 32]);
    let (log_cose, log_kid) = ed25519_cose_key_bytes(&log_sk, None);
    let w_sk = EdSigningKey::from_bytes(&[85u8; 32]);

    let origin = "downgrade.example/log/1";
    // The attacker signs a Trust File v2 with an unpinned key and strips "trust_file" from required_checks.
    let attacker_tf_json = make_trust_file_v2(
        &attacker_root_sk,
        &attacker_root_kid,
        vec![
            make_key_entry(&issuer_kid, "EdDSA", &issuer_cose, 1700000000, None),
            make_key_entry(&log_kid, "EdDSA", &log_cose, 1700000000, None),
        ],
        vec![json!({ "origin": origin, "kid": log_kid, "operator": "attacker-op" })],
        vec![json!({ "id": "iss_downgrad1", "keys": [issuer_kid], "verified_domain": "evil.example", "complete": true })],
        1,
        vec![json!({
            "name": "w-attack.example",
            "key": witness_verifier_key("w-attack.example", &w_sk),
            "operator": "ext-op",
            "independent": true,
        })],
        vec![
            "envelope",
            "issuer_identity",
            "signature",
            "key_validity",
            "capsule",
            "inclusion",
            "checkpoint_signature",
            "witness_quorum",
        ],
    );

    let (capsule_bytes, _, _) = minimal_capsule_bytes(true);
    let base_stmt = sign_cose_sign1(
        -8,
        &issuer_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("evil.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| issuer_sk.sign(msg).to_bytes().to_vec(),
    );
    let root: [u8; 32] = leaf_hash(&base_stmt).as_slice().try_into().unwrap();
    let rcpt = sign_scitt_receipt(&log_sk, &log_kid, origin, 1700000100, 1, 0, vec![], &root);
    let stmt = attach_receipt_to_statement(&base_stmt, rcpt);
    let cp = sign_note_checkpoint(origin, 1, &root, &log_sk, &[("w-attack.example", &w_sk, 1700000110)]);
    let bundle_bytes = encode(&cbor_map(vec![
        (Key::Text("v".into()), Value::Int(2)),
        (Key::Text("statement".into()), Value::Bytes(stmt.clone())),
        (Key::Text("shard_checkpoint".into()), Value::Text(cp.clone())),
    ]));

    // With attacker_root explicitly pinned, the bundle verifies.
    let pinned_trust = trust_from_json(&attacker_tf_json, &[attacker_root_pinned]).unwrap();
    let pos_rep = verify_bundle(&bundle_bytes, &pinned_trust, &BundleOptions::default()).unwrap();
    assert_eq!(pos_rep.verdict, "VERIFIED", "positive control failed: {:?}", pos_rep.checks);

    // In verify_bundle the caller pins real_root. The unpinned attacker_root cannot give VERIFIED.
    let unpinned_trust = trust_from_json(&attacker_tf_json, std::slice::from_ref(&real_root_pinned)).unwrap();
    let atk_rep = verify_bundle(&bundle_bytes, &unpinned_trust, &BundleOptions::default()).unwrap();
    assert_eq!(atk_rep.verdict, "CANNOT_CHECK", "Attack 2 MUST NOT verify: {:?}", atk_rep.checks);
    assert!(atk_rep.required_checks.iter().any(|c| c == "trust_file"));
    let tf_chk = atk_rep.checks.iter().find(|c| c.check == "trust_file").unwrap();
    assert_eq!(tf_chk.status, "unavailable");
    assert_eq!(tf_chk.reason.as_deref(), Some("trust_root_missing"));

    // The verify_request_json / WASM path against BUILT_IN_TRUST_ROOTS must return CANNOT_CHECK.
    let req = json!({
        "trust": serde_json::from_str::<JVal>(&attacker_tf_json).unwrap(),
        "bundle": B64.encode(&bundle_bytes),
    })
    .to_string();
    let wasm_resp: JVal = serde_json::from_str(&verify_request_json(&req)).unwrap();
    assert_eq!(wasm_resp["verdict"], "CANNOT_CHECK", "verify_request MUST block Attack 2: {}", wasm_resp);
    let wasm_tf = wasm_resp["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "trust_file")
        .unwrap();
    assert_eq!(wasm_tf["status"], "unavailable");
    assert_eq!(wasm_tf["reason"], "trust_root_missing");

    // Changing the signed issuer domain invalidates the pinned signature. Omitting trust_file still gives FAILED.
    let mut bad_val: JVal = serde_json::from_str(&attacker_tf_json).unwrap();
    bad_val["issuers"][0]["verified_domain"] = json!("tampered.example");
    let bad_trust = trust_from_json(
        &serde_json::to_string(&bad_val).unwrap(),
        &[trust_root_key_from_cose(&B64U.encode(&attacker_root_cose)).unwrap()],
    )
    .unwrap();
    let bad_rep = verify_bundle(&bundle_bytes, &bad_trust, &BundleOptions::default()).unwrap();
    assert_eq!(bad_rep.verdict, "FAILED");
}

#[test]
// Two colluding operator witnesses cannot backdate key validity when witness independence is required.
fn outside_witness_bounds_key_validity() {
    let root_sk = EdSigningKey::from_bytes(&[91u8; 32]);
    let (root_cose, root_kid) = ed25519_cose_key_bytes(&root_sk, None);
    let pinned_root = trust_root_key_from_cose(&B64U.encode(&root_cose)).unwrap();

    let issuer_sk = EdSigningKey::from_bytes(&[92u8; 32]);
    let (issuer_cose, issuer_kid) = ed25519_cose_key_bytes(&issuer_sk, None);
    let log_sk = EdSigningKey::from_bytes(&[93u8; 32]);
    let (log_cose, log_kid) = ed25519_cose_key_bytes(&log_sk, None);

    let w_op1 = EdSigningKey::from_bytes(&[94u8; 32]);
    let w_op2 = EdSigningKey::from_bytes(&[95u8; 32]);
    let w_ext = EdSigningKey::from_bytes(&[96u8; 32]);

    let origin = "atk3b.example/log/1";
    let base_t = 1700000000i64;
    let revoked_at = base_t + 100;

    let tf_json = make_trust_file_v2(
        &root_sk,
        &root_kid,
        vec![
            make_key_entry(&issuer_kid, "EdDSA", &issuer_cose, base_t, Some(revoked_at)),
            make_key_entry(&log_kid, "EdDSA", &log_cose, base_t, None),
        ],
        vec![json!({ "origin": origin, "kid": log_kid, "operator": "LogOp" })],
        vec![json!({ "id": "iss_atk3b001", "keys": [issuer_kid], "verified_domain": "atk3b.example", "complete": true })],
        2,
        vec![
            json!({ "name": "op-w1.example", "key": witness_verifier_key("op-w1.example", &w_op1), "operator": "LogOp", "independent": false }),
            json!({ "name": "op-w2.example", "key": witness_verifier_key("op-w2.example", &w_op2), "operator": "LogOp", "independent": false }),
            json!({ "name": "ext-w.example", "key": witness_verifier_key("ext-w.example", &w_ext), "operator": "ExternalOp", "independent": true }),
        ],
        vec![
            "envelope",
            "trust_file",
            "issuer_identity",
            "signature",
            "key_validity",
            "capsule",
            "inclusion",
            "checkpoint_signature",
            "witness_quorum",
            "witness_independence",
        ],
    );
    let trust = trust_from_json(&tf_json, &[pinned_root]).unwrap();

    let (capsule_bytes, _, _) = minimal_capsule_bytes(true);
    let base_stmt = sign_cose_sign1(
        -8,
        &issuer_kid,
        vec![(Key::Int(15), cbor_map(vec![(Key::Int(1), Value::Text("atk3b.example".into()))]))],
        vec![],
        &capsule_bytes,
        |msg| issuer_sk.sign(msg).to_bytes().to_vec(),
    );
    let root: [u8; 32] = leaf_hash(&base_stmt).as_slice().try_into().unwrap();
    let rcpt = sign_scitt_receipt(&log_sk, &log_kid, origin, base_t + 50, 1, 0, vec![], &root);
    let stmt = attach_receipt_to_statement(&base_stmt, rcpt);

    // The 2 operator witnesses backdate to T+60 and T+62. The external witness signs at T+200 (>= revoked_at T+100).
    let cp_attack = sign_note_checkpoint(
        origin,
        1,
        &root,
        &log_sk,
        &[
            ("op-w1.example", &w_op1, (base_t + 60) as u64),
            ("op-w2.example", &w_op2, (base_t + 62) as u64),
            ("ext-w.example", &w_ext, (base_t + 200) as u64),
        ],
    );
    let rep_atk = verify_receipt_bundle(
        &VerifyInput { statement: stmt.clone(), checkpoint: Some(cp_attack), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(rep_atk.verdict, "FAILED");
    assert_eq!(rep_atk.checks.iter().find(|c| c.check == "key_validity").unwrap().status, "fail");

    // The positive control has the external witness at T+80 (< revoked_at T+100) and yields VERIFIED.
    let cp_ok = sign_note_checkpoint(
        origin,
        1,
        &root,
        &log_sk,
        &[
            ("op-w1.example", &w_op1, (base_t + 60) as u64),
            ("op-w2.example", &w_op2, (base_t + 62) as u64),
            ("ext-w.example", &w_ext, (base_t + 80) as u64),
        ],
    );
    let rep_ok = verify_receipt_bundle(
        &VerifyInput { statement: stmt, checkpoint: Some(cp_ok), ..Default::default() },
        &trust,
    )
    .unwrap();
    assert_eq!(rep_ok.verdict, "VERIFIED", "positive control failed: {:?}", rep_ok.checks);
}
