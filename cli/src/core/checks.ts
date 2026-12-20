/**
 * The names of the verifier's checks, their four statuses and the three
 * verdicts. A trust file's `required_checks` may name only these checks.
 * TypeScript, Rust and WebAssembly share this reporting contract for check
 * names, statuses, reasons and the rule that determines the verdict.
 *
 * The run id is not among them: every verdict needs it, whatever a trust file
 * says, so a report whose run was not recorded carries a `run_id` check that
 * is unavailable (`run_not_recorded`) and its verdict is never VERIFIED.
 */
export const CHECK_NAMES = [
  'envelope',
  'trust_file',
  'issuer_identity',
  'signature',
  'key_validity',
  'pq_countersignature',
  'capsule',
  'batch_inclusion',
  'effect_binding',
  'disclosure',
  'inclusion',
  'checkpoint_signature',
  'anchor_inclusion',
  'witness_quorum',
  'witness_independence',
  'timestamp',
] as const;

export type CheckName = (typeof CHECK_NAMES)[number];

export function isCheckName(v: unknown): v is CheckName {
  return typeof v === 'string' && (CHECK_NAMES as readonly string[]).includes(v);
}

/**
 * - `pass`: the check ran and the evidence holds.
 * - `fail`: the check ran and the evidence contradicts a signed claim.
 * - `unavailable`: a check the relying party requires could not run; `reason` says why.
 * - `skip`: a check the relying party does not require did not run; `detail` says why.
 *
 * A check that cannot run is built as `unavailable` with its reason, and
 * `settleStatuses` turns it into `skip` when the trust file does not require it.
 */
export type CheckStatus = 'pass' | 'fail' | 'skip' | 'unavailable';

/**
 * Reasons why a check could not run.
 * - `input_missing`: no checkpoint, no anchor proof, no receipt, no signature on the trust file.
 * - `unreachable`: the caller's fetch of an input failed; the result carries `host` and `at`.
 * - `not_yet_witnessed`: the witness quorum has not cosigned yet.
 * - `trust_root_missing`: the key or the root that would decide is not in what the caller pinned.
 * - `unsupported`: an algorithm, version or check this verifier, or this build of it, does not have.
 * - `run_not_recorded`: no valid verification run id.
 */
export const UNAVAILABLE_REASONS = [
  'input_missing',
  'unreachable',
  'not_yet_witnessed',
  'trust_root_missing',
  'unsupported',
  'run_not_recorded',
] as const;

export type UnavailableReason = (typeof UNAVAILABLE_REASONS)[number];

export interface CheckResult {
  check: string;
  status: CheckStatus;
  detail: string;
  /** Present exactly when `status` is `unavailable`. */
  reason?: UnavailableReason;
  /** With reason `unreachable`: the host the caller could not reach. */
  host?: string;
  /** With reason `unreachable`: when the fetch failed, in seconds since the epoch. */
  at?: number;
}

/** A fetch the caller made for the verifier and that failed. The verifier itself never fetches. */
export interface FetchFailure {
  host: string;
  /** When the fetch failed, in whole seconds since the epoch. */
  at: number;
}

export type Verdict = 'VERIFIED' | 'FAILED' | 'CANNOT_CHECK';

/**
 * The checks a version 1 trust file requires. It names none, so these are the
 * checks the format 1 verifier always ran; `witness_quorum` joins them when the
 * file pins a witness policy. A version 2 trust file must require at least
 * these: without them nothing ties a statement to its signer and to a log.
 */
export const V1_REQUIRED_CHECKS: readonly CheckName[] = [
  'envelope',
  'issuer_identity',
  'signature',
  'capsule',
  'inclusion',
  'checkpoint_signature',
];

/** Returns an unavailable check with its reason and, for `unreachable` with a supplied fetch failure, the host and time. */
export function unavailable(check: string, reason: UnavailableReason, detail: string, fetch?: FetchFailure): CheckResult {
  return {
    check,
    status: 'unavailable',
    detail,
    reason,
    ...(reason === 'unreachable' && fetch ? { host: fetch.host, at: fetch.at } : {}),
  };
}

/**
 * Returns the statuses as the relying party reads them. A check that
 * could not run stays `unavailable`, with its reason, when the trust file
 * requires it, and becomes `skip` when it does not. Passes and failures are
 * never touched.
 */
export function settleStatuses(checks: readonly CheckResult[], required: readonly string[]): CheckResult[] {
  return checks.map((c) =>
    c.status === 'unavailable' && !required.includes(c.check) ? { check: c.check, status: 'skip', detail: c.detail } : c,
  );
}

/**
 * Returns the verdict from the checks and the set the trust file requires.
 * FAILED if any check failed; otherwise CANNOT_CHECK if a required check did
 * not pass (it is unavailable, skipped or absent); otherwise VERIFIED. The
 * required set never comes from the checks that happened to run.
 */
export function verdictOf(checks: readonly CheckResult[], required: readonly string[]): Verdict {
  if (checks.some((c) => c.status === 'fail')) return 'FAILED';
  for (const name of required) {
    const results = checks.filter((c) => c.check === name);
    if (results.length === 0) return 'CANNOT_CHECK';
    if (results.some((c) => c.status !== 'pass')) return 'CANNOT_CHECK';
  }
  return 'VERIFIED';
}
