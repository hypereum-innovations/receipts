//! Emit an RFC 4998 EvidenceRecord (DER) from the conformance fixtures so
//! external ASN.1 tooling (openssl asn1parse, Bouncy Castle) can inspect it.
//! Usage: cargo run --example emit_ers -- <out.der>
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hivemind_receipts_verify::ers::{encode_ers, EvidenceRecordData};

fn main() {
    let out_path = std::env::args().nth(1).expect("out path");
    let fx: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/conformance/rust-fixtures.json")).unwrap(),
    )
    .unwrap();
    let t = &fx["rfc3161_openssl"];
    let token = B64.decode(t["token_b64"].as_str().unwrap()).unwrap();
    let hex = t["imprint_hex"].as_str().unwrap();
    let mut root = [0u8; 32];
    for i in 0..32 {
        root[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let rec = EvidenceRecordData { root, leaf_count: 1, timestamp_tokens: vec![token] };
    std::fs::write(&out_path, encode_ers(&rec).expect("encode")).unwrap();
    println!("wrote {out_path}");
}
