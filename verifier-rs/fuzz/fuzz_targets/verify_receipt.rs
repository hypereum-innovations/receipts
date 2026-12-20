#![no_main]
use libfuzzer_sys::fuzz_target;

// Verification must end in a report or an error without panicking. Try arbitrary bytes as a
// format 1 statement and a bundle of either format. Only valid UTF-8 reaches the request parser (request.rs).
fuzz_target!(|data: &[u8]| {
    let trust = hivemind_receipts_verify::trust::TrustRoots::default();
    let input = hivemind_receipts_verify::verify::VerifyInput { statement: data.to_vec(), ..Default::default() };
    let _ = hivemind_receipts_verify::verify::verify_receipt_bundle(&input, &trust);
    let _ = hivemind_receipts_verify::verify::verify_bundle(data, &trust, &Default::default());
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = hivemind_receipts_verify::verify_request_json(text);
    }
});
