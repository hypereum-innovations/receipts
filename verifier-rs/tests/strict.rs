//! Strict decoding uses `spec/conformance/strict-decoding.json`, generated for the TypeScript verifier.
//! The cases cover
//! signed notes, checkpoints and cosignatures (c2sp.org/signed-note, tlog-checkpoint,
//! tlog-cosignature), note verifier keys, and the CBOR map order of RFC 8949 section 4.2.1.
//! A divergence from the TS reading of any case is a release-blocking bug.
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use hivemind_receipts_verify::cbor::{self, Key, Value};
use hivemind_receipts_verify::note;
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;

fn suite() -> Json {
    let path = format!("{}/../spec/conformance/strict-decoding.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect("strict-decoding.json")).unwrap()
}

/// One line when a case reads otherwise than the file says: accepted or refused, the words its error must hold,
/// and what an accepted case reads.
fn mismatch(name: &str, want: &Json, got: &Json) -> Option<String> {
    let (want_ok, got_ok) = (want["ok"].as_bool().unwrap(), got["ok"].as_bool().unwrap());
    if want_ok != got_ok {
        return Some(format!("{name}: expected {want}, got {got}"));
    }
    if !want_ok {
        let (w, g) = (want["error"].as_str().unwrap(), got["error"].as_str().unwrap());
        return if g.contains(w) { None } else { Some(format!("{name}: refused, but \"{g}\" does not hold \"{w}\"")) };
    }
    if want != got {
        return Some(format!("{name}: accepted, but read {got}"));
    }
    None
}

/// What this verifier reads from one checkpoint case: the verifier keys, then the note from its text or from its
/// bytes decoded as UTF-8 without repair, then the signatures.
fn read_checkpoint(case: &Json) -> Json {
    let verifiers: Result<Vec<note::NoteVerifier>, String> = case["verifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| note::parse_note_verifier(v.as_str().unwrap()))
        .collect();
    let read = verifiers.and_then(|verifiers| {
        let text = match case.get("bytes") {
            Some(b) => note::note_text_from_bytes(&STANDARD.decode(b.as_str().unwrap()).unwrap(), "checkpoint")?,
            None => case["text"].as_str().unwrap().to_string(),
        };
        note::verify_checkpoint_signatures(&text, &verifiers)
    });
    match read {
        Ok((cp, log_valid, cosignatures)) => json!({
            "ok": true,
            "origin": cp.origin,
            "tree_size": cp.tree_size,
            "log_valid": log_valid,
            "cosignatures": cosignatures
                .iter()
                .map(|c| json!({ "name": c.name, "timestamp": c.timestamp, "valid": c.valid }))
                .collect::<Vec<_>>(),
        }),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

#[test]
// Check the checkpoint results in all five scripts against the vector file.
fn checkpoint_vectors_in_five_languages() {
    let suite = suite();
    let cases = suite["checkpoints"].as_array().unwrap();
    assert_eq!(cases.len(), 43);
    let bad: Vec<String> = cases
        .iter()
        .filter_map(|c| mismatch(c["name"].as_str().unwrap(), &c["expect"], &read_checkpoint(c)))
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let scripts: Vec<&str> = cases
        .iter()
        .filter(|c| c["rule"].as_str().unwrap().starts_with("five scripts"))
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(scripts, ["script-english", "script-italian", "script-russian", "script-arabic", "script-japanese"]);
}

#[test]
fn notes_end_at_the_last_empty_line() {
    let suite = suite();
    let cases = suite["notes"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = (|| -> Result<String, String> {
            let (body, signatures) = note::parse_signed_note(c["text"].as_str().unwrap())?;
            let v = note::parse_note_verifier(c["verifier"].as_str().unwrap())?;
            let key = VerifyingKey::from_bytes(&<[u8; 32]>::try_from(v.public_key.as_slice()).unwrap()).unwrap();
            let sig = signatures
                .iter()
                .find(|s| s.name == v.name && s.key_id == v.key_id)
                .ok_or("no signature by the verifier key")?;
            let sig = Signature::from_bytes(&<[u8; 64]>::try_from(sig.signature.as_slice()).map_err(|_| "bad length")?);
            key.verify(body.as_bytes(), &sig).map_err(|_| "no valid signature".to_string())?;
            Ok(body)
        })();
        let got = match got {
            Ok(body) => json!({ "ok": true, "body": body }),
            Err(e) => json!({ "ok": false, "error": e }),
        };
        if let Some(m) = mismatch(name, &c["expect"], &got) {
            bad.push(m);
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
// Reject note verifier keys that violate the encoding rules.
fn note_key_vectors() {
    let suite = suite();
    let cases = suite["verifier_keys"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let bad: Vec<String> = cases
        .iter()
        .filter_map(|c| {
            let got = match note::parse_note_verifier(c["vkey"].as_str().unwrap()) {
                Ok(v) => json!({ "ok": true, "key_type": v.key_type, "key_length": v.public_key.len() }),
                Err(e) => json!({ "ok": false, "error": e }),
            };
            mismatch(c["name"].as_str().unwrap(), &c["expect"], &got)
        })
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
}

fn cbor_of(j: &Json) -> (Key, Value) {
    let pair = j.as_array().unwrap();
    let key = match &pair[0] {
        Json::Number(n) => Key::Int(n.as_i64().unwrap()),
        Json::String(s) => Key::Text(s.clone()),
        other => panic!("unsupported key {other}"),
    };
    let value = match &pair[1] {
        Json::Number(n) => Value::Int(n.as_i64().unwrap() as i128),
        Json::String(s) => Value::Text(s.clone()),
        other => panic!("unsupported value {other}"),
    };
    (key, value)
}

#[test]
fn cbor_map_keys_sort_bytewise() {
    let suite = suite();
    let cases = suite["cbor_order"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let bytes = hex(c["hex"].as_str().unwrap());
        let got = match cbor::decode(&bytes) {
            Ok(v) => {
                let map: BTreeMap<Key, Value> = c["map"].as_array().map(|m| m.iter().map(cbor_of).collect()).unwrap_or_default();
                if cbor::encode(&v) != bytes || (c["accept"].as_bool().unwrap() && cbor::encode(&Value::Map(map)) != bytes) {
                    bad.push(format!("{name}: decoded, but encoding it again gives other bytes"));
                }
                json!({ "ok": true })
            }
            Err(e) => json!({ "ok": false, "error": e }),
        };
        let want = if c["accept"].as_bool().unwrap() {
            json!({ "ok": true })
        } else {
            json!({ "ok": false, "error": c["error"] })
        };
        if let Some(m) = mismatch(name, &want, &got) {
            bad.push(m);
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    // The boundary: integer key 24 (0x18 0x18) before -1 (0x20), which the length-first order reverses.
    let map: BTreeMap<Key, Value> = [(Key::Int(-1), Value::Int(0)), (Key::Int(24), Value::Int(0))].into_iter().collect();
    assert_eq!(cbor::encode(&Value::Map(map)), hex("a21818002000"));
}

/// go-cose and its encoder (fxamacker/cbor, core deterministic encoding) wrote these bytes
/// (`spec/conformance/cbor-gocose.json`, regenerated and compared in the interoperability check). Every map reads
/// strictly and encodes back to the same bytes, and the go-cose COSE_Sign1 whose protected header holds labels 24
/// and -10 reads strictly and verifies.
#[test]
// Read the Go COSE encodings under the same decoding rules.
fn go_cose_roundtrips_and_verifies() {
    let path = format!("{}/../spec/conformance/cbor-gocose.json", env!("CARGO_MANIFEST_DIR"));
    let file: Json = serde_json::from_str(&std::fs::read_to_string(&path).expect("cbor-gocose.json")).unwrap();
    let maps = file["maps"].as_array().unwrap();
    assert_eq!(maps.len(), 230);
    let bad: Vec<String> = maps
        .iter()
        .filter_map(|m| {
            let bytes = hex(m["hex"].as_str().unwrap());
            match cbor::decode(&bytes) {
                Ok(v) if cbor::encode(&v) == bytes => None,
                Ok(_) => Some(format!("{}: encodes back to other bytes", m["name"])),
                Err(e) => Some(format!("{}: {e}", m["name"])),
            }
        })
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");

    let sign1 = hex(file["go_cose_sign1"]["hex"].as_str().unwrap());
    let Value::Tag(18, inner) = cbor::decode(&sign1).unwrap() else { panic!("not a tagged COSE_Sign1") };
    let parts = inner.as_array().unwrap();
    let protected = parts[0].as_bytes().unwrap();
    let header = cbor::decode(protected).unwrap();
    assert_eq!(cbor::encode(&header), protected);
    assert_eq!(header.get_int(24).and_then(Value::as_text), Some("label 24"));
    assert_eq!(header.get_int(-10).and_then(Value::as_text), Some("label -10"));
    let to_be_signed = cbor::encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        parts[2].clone(),
    ]));
    let key = cbor::decode(&hex(file["go_cose_sign1"]["signer_public_cose"].as_str().unwrap())).unwrap();
    let x = <[u8; 32]>::try_from(key.get_int(-2).and_then(Value::as_bytes).unwrap()).unwrap();
    let sig = <[u8; 64]>::try_from(parts[3].as_bytes().unwrap()).unwrap();
    VerifyingKey::from_bytes(&x).unwrap().verify(&to_be_signed, &Signature::from_bytes(&sig)).expect("the go-cose signature verifies");
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
