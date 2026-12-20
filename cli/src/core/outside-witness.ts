/**
 * Which witnesses count as outside the log's operator.
 *
 * The TypeScript verifier uses this decision for `witness_independence`, quorum
 * time and, through those checks, the bilateral level W3 (`cli/src/core/verify.ts`).
 * The status roster, evidence pack witness count and witness processing use the
 * same rule.
 *
 * A witness counts as outside only when the trust file marks it independent and
 * its operator differs from the log operator. The log operator comes from the
 * `operator` field of the trust file's matching `logs` entry. For a shard without
 * an exact match, the anchor log's entry supplies the operator. Both verifiers
 * use that source (see `log_for_origin` in the Rust verifier).
 *
 * Operators are compared exactly, character for character, as both verifiers compare them. When the trust file names
 * no operator for the log, no witness counts as outside: the question has no answer, and outside is never the default.
 */
import { parseLogOrigin } from './shard.js';

/** What the trust file says of one witness, as far as this decision needs. */
export interface WitnessIndependenceFacts {
  readonly independent: boolean;
  readonly operator: string;
}

/** The trust file's log entries, as far as this decision needs. */
export interface TrustLogOperators {
  readonly logs: ReadonlyArray<{ readonly origin: string; readonly operator: string }>;
}

/**
 * True only when the trust file marks the witness independent and its operator differs from the log's operator. A
 * missing or empty log operator answers false.
 */
export function isOutsideWitness(witness: WitnessIndependenceFacts, logOperator: string | null | undefined): boolean {
  if (typeof logOperator !== 'string' || logOperator.length === 0) return false;
  return witness.independent === true && witness.operator !== logOperator;
}

/**
 * Returns the operator of the matching log. For a shard without a direct match,
 * falls back to its anchor log. Returns null when neither entry exists.
 */
export function logOperatorFor(trust: TrustLogOperators, origin: string): string | null {
  const exact = trust.logs.find((l) => l.origin === origin);
  if (exact) return exact.operator;
  let parsed;
  try {
    parsed = parseLogOrigin(origin);
  } catch {
    return null;
  }
  if (parsed.kind !== 'shard') return null;
  const anchor = parsed.anchor.origin;
  return trust.logs.find((l) => l.origin === anchor)?.operator ?? null;
}

/** The names of the trust file's witnesses that count as outside the operator of the log at `origin`. */
export function outsideWitnessNames(
  trust: TrustLogOperators & { readonly witnesses: ReadonlyArray<WitnessIndependenceFacts & { readonly name: string }> },
  origin: string,
): string[] {
  const logOperator = logOperatorFor(trust, origin);
  return trust.witnesses.filter((w) => isOutsideWitness(w, logOperator)).map((w) => w.name);
}
