/* tslint:disable */
/* eslint-disable */

/**
 * The public action line of a record (`action-line.ts`), as JSON: `{"state": "line", ...}` or
 * `{"state": "no_line", "reason": ...}`, or `{"error": ...}` when the record does not read.
 */
export function action_line_json(record_json: string): string;

/**
 * Bind the build id to the bytes of the module the page loaded.
 */
export function hv_init_build_id(wasm_bytes: Uint8Array | number[]): string;

/**
 * The digest of the module's sources. `build-wasm.mjs` sets HV_SOURCE_DIGEST. When unset this returns an empty string.
 * `node build-wasm.mjs --digest` prints the digest of the tree; a module whose value differs is stale, and no Rust
 * toolchain is needed to see it.
 */
export function hv_source_digest(): string;

export function hv_verifier_build_id(): string;

/**
 * Standalone bilateral counterparty confirmation verification (COSE_Sign1 or RFC 9421).
 * Input JSON: `{"confirmation": {...} | "<base64>", "capsule_digest": "sha256:...", "effect_digest": "sha256:...", "counterparty_keys": [...]}`.
 */
export function hv_verify_bilateral(request_json: string): string;

/**
 * Cryptographic equivocation proof verification between two signed checkpoints from the same log.
 * Input JSON: `{"checkpoint_a": "...", "checkpoint_b": "...", "trust": {...}, "trust_roots"?: [...], "consistency_proof"?: {...}}`.
 * Returns `EquivocationReport` JSON with verdict `EQUIVOCATION_PROVEN | CONSISTENT | CANNOT_CHECK | INVALID_INPUT`.
 */
export function hv_verify_equivocation(request_json: string): string;

/**
 * A format 1 statement (base64), its checkpoint text, the trust file JSON and the extras JSON; returns the report
 * JSON. Kept for the pages and tools written against it.
 */
export function verify_json(statement_b64: string, checkpoint: string, trust_json: string, aux_json: string): string;

/**
 * One request (see `request.rs`): a bundle of either format, a statement or a log entry, with the trust file;
 * returns the report JSON or `{"error": ...}`.
 */
export function verify_request(request_json: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly action_line_json: (a: number, b: number) => [number, number];
    readonly hv_init_build_id: (a: number, b: number) => [number, number];
    readonly hv_source_digest: () => [number, number];
    readonly hv_verifier_build_id: () => [number, number];
    readonly hv_verify_bilateral: (a: number, b: number) => [number, number];
    readonly hv_verify_equivocation: (a: number, b: number) => [number, number];
    readonly verify_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly verify_request: (a: number, b: number) => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
