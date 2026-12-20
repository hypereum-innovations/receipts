#![no_main]
use libfuzzer_sys::fuzz_target;

// The strict CBOR decoder must never panic or loop on arbitrary input:
// malformed data is an Err, valid data re-encodes to itself (canonical).
fuzz_target!(|data: &[u8]| {
    if let Ok(v) = hivemind_receipts_verify::cbor::decode(data) {
        let re = hivemind_receipts_verify::cbor::encode(&v);
        assert_eq!(re.as_slice(), data, "canonical re-encode mismatch");
    }
});
