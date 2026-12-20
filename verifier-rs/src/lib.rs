//! Hivemind Receipts verifier core (Rust). Compiled to WebAssembly (`wasm/hv_verify_bg.wasm`) and to the native
//! command line `hivemind-receipts-verify`. It runs the same conformance vectors as the TypeScript verifier
//! (`cli/src/core`). A differential test, which is not published, compares the checks, statuses and reasons
//! the two implementations report on the same inputs. Class-1 verification uses no network, model or clock
//! heuristics.
pub mod action_line;
pub mod bilateral;
pub mod bundle;
pub mod capsule;
pub mod cbor;
pub mod cose;
pub mod equivocation;
pub mod ers;
pub mod js;
pub mod keytransparency;
pub mod merkle;
pub mod note;
pub mod ojson;
pub mod replay;
pub mod request;
pub mod rfc3161;
pub mod sdjwt;
pub mod shard;
pub mod trust;
pub mod tuf;
pub mod verify;
pub use bilateral::{verify_counterparty_confirmation, BilateralVerificationResult, CounterpartyConfirmation};
pub use equivocation::{verify_equivocation, EquivocationCheckpointSummary, EquivocationReport};
pub use replay::{cedar_check, cedar_evaluate, cel_check, cel_evaluate, CEDAR_FEATURE_ENABLED, CEL_FEATURE_ENABLED};
pub use request::{run_request, verify_bilateral_json, verify_equivocation_json, verify_request_json, verify_statement_json};
pub use trust::{trust_from_json, trust_from_value, trust_root_key_from_cose, TrustRoots};
pub use tuf::{tuf_check, TUF_FEATURE_ENABLED};
pub use verify::{
    active_verifier_build_id, compute_deterministic_run_id, format_report, set_verifier_build_id_from_bytes, verify_bundle,
    verify_log_entry, verify_receipt_bundle, BundleOptions, Check, Report, VerifyInput, VERIFIER_BUILD_ID,
};
pub type WasmVerifyReport = Report;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

/// Bind the build id to the bytes of the module the page loaded.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn hv_init_build_id(wasm_bytes: &[u8]) -> String {
    set_verifier_build_id_from_bytes(wasm_bytes)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn hv_verifier_build_id() -> String {
    active_verifier_build_id()
}

/// The digest of the module's sources. `build-wasm.mjs` sets HV_SOURCE_DIGEST. When unset this returns an empty string.
/// `node build-wasm.mjs --digest` prints the digest of the tree; a module whose value differs is stale, and no Rust
/// toolchain is needed to see it.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn hv_source_digest() -> String {
    option_env!("HV_SOURCE_DIGEST").unwrap_or_default().to_string()
}

/// A format 1 statement (base64), its checkpoint text, the trust file JSON and the extras JSON; returns the report
/// JSON. Kept for the pages and tools written against it.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_json(statement_b64: &str, checkpoint: &str, trust_json: &str, aux_json: &str) -> String {
    verify_statement_json(statement_b64, checkpoint, trust_json, aux_json)
}

/// One request (see `request.rs`): a bundle of either format, a statement or a log entry, with the trust file;
/// returns the report JSON or `{"error": ...}`.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_request(request_json: &str) -> String {
    verify_request_json(request_json)
}

/// The public action line of a record (`action-line.ts`), as JSON: `{"state": "line", ...}` or
/// `{"state": "no_line", "reason": ...}`, or `{"error": ...}` when the record does not read.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn action_line_json(record_json: &str) -> String {
    action_line::action_line_json(record_json)
}

/// Cryptographic equivocation proof verification between two signed checkpoints from the same log.
/// Input JSON: `{"checkpoint_a": "...", "checkpoint_b": "...", "trust": {...}, "trust_roots"?: [...], "consistency_proof"?: {...}}`.
/// Returns `EquivocationReport` JSON with verdict `EQUIVOCATION_PROVEN | CONSISTENT | CANNOT_CHECK | INVALID_INPUT`.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn hv_verify_equivocation(request_json: &str) -> String {
    verify_equivocation_json(request_json)
}

/// Standalone bilateral counterparty confirmation verification (COSE_Sign1 or RFC 9421).
/// Input JSON: `{"confirmation": {...} | "<base64>", "capsule_digest": "sha256:...", "effect_digest": "sha256:...", "counterparty_keys": [...]}`.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn hv_verify_bilateral(request_json: &str) -> String {
    verify_bilateral_json(request_json)
}
