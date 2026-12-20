#![no_main]
use libfuzzer_sys::fuzz_target;

// Arbitrary TSA response bytes must not cause a panic. The DER walker parses the bytes.
// With no trusted certificates, RFC 3161 verification takes the missing-trust branch before parsing.
fuzz_target!(|data: &[u8]| {
    let _ = hivemind_receipts_verify::rfc3161::parse_der(data);
    let _ = hivemind_receipts_verify::rfc3161::verify_timestamp_token(data, &[0u8; 32], &[]);
});
