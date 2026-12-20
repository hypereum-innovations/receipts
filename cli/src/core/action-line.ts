/**
 * The public action line gives a plain English description of a
 * signed action, for every place outside the console (the receipt page, the
 * card, the alert and the evidence pack), so they all say the same thing.
 *
 * The line is built from signed fields only. `risk_tier` and `verdict_class`
 * pick fixed wording from the table below. `operation.method` is the one
 * value placed in it, exactly as signed, without trimming, translation,
 * normalisation or interpretation. The optional plain-text filter acts on
 * the resulting line. No other field is read, so a page anyone with the link
 * may open gets no separate argument value, name or summary from this function.
 *
 * The method came from a customer, so a page shows it isolated from the English
 * around it. `html` wraps it in `<bdi dir="auto">`, and the parts let any
 * other renderer do the same so an Arabic or Hebrew method does not reorder
 * the surrounding sentence.
 *
 * A pair the table does not hold, a record without a method, or a method that
 * holds a control character (which no single line can show as signed) gives a
 * third state the caller must handle. It is never turned into a generic
 * sentence.
 */
import { RISK_TIERS, VERDICT_CLASSES, type RiskTier, type VerdictClass } from './capsule.js';

/** What the action does, per risk tier: [done, tried]. The method follows "with". */
const ACTION_BY_RISK_TIER: Readonly<Record<RiskTier, readonly [done: string, tried: string]>> = {
  read: ['Read data', 'Tried to read data'],
  write: ['Changed data', 'Tried to change data'],
  destructive: ['Made a permanent change', 'Tried to make a permanent change'],
  financial: ['Moved money', 'Tried to move money'],
  external_communication: ['Sent a message', 'Tried to send a message'],
};

/** What happened to it, per verdict class. Executed adds nothing: the first sentence says it. */
const OUTCOME_BY_VERDICT_CLASS: Readonly<Record<VerdictClass, string | null>> = {
  executed: null,
  blocked: 'It was blocked.',
  denied: 'It was denied.',
  errored: 'It ended with an error.',
  engine_failure: 'The policy check could not run.',
  timed_out: 'It timed out.',
};

export type ActionLine =
  | {
      state: 'line';
      /** Plain text, `before` + `method` + `after`, with the optional filter applied. */
      text: string;
      /** The same line for HTML, with the method escaped and isolated in `<bdi dir="auto">`. */
      html: string;
      /** The line in three parts, so any renderer can isolate the method. */
      before: string;
      method: string;
      after: string;
    }
  | {
      state: 'no_line';
      /** Why no line exists; the caller shows its own state for it, never a made-up sentence. */
      reason: 'unknown_risk_tier' | 'unknown_verdict_class' | 'method_missing' | 'method_unprintable';
    };

/** The signed fields the line reads, and nothing else. */
export interface ActionLineInput {
  operation: { method: unknown; risk_tier: unknown };
  verdict_class: unknown;
}

function isRiskTier(v: unknown): v is RiskTier {
  return typeof v === 'string' && (RISK_TIERS as readonly string[]).includes(v);
}

function isVerdictClass(v: unknown): v is VerdictClass {
  return typeof v === 'string' && (VERDICT_CLASSES as readonly string[]).includes(v);
}

/** Replaces the five HTML metacharacters with numeric references for insertion as text. */
function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/**
 * Returns the string without Unicode format characters (\p{Cf}, including Bidi override/isolate controls such as RLO U+202E,
 * LRO U+202D, LRI/RLI/FSI/PDI U+2066..U+2069, ZWSP U+200B, BOM U+FEFF) and Unicode line/paragraph separators
 * (U+2028, U+2029) to stop those characters from reordering or splitting plain-text lines.
 */
export function sanitizePlainText(s: string): string {
  return s.replace(/[\p{Cf}\u2028\u2029]/gu, '');
}

export interface ActionLineOptions {
  /**
   * Whether to strip all \p{Cf} (Bidi/format control) characters and U+2028/U+2029 from plain-text `text`.
   * The default is false for byte-exact conformance with action-lines.json. Plain-text renderers
   * can opt in with `{ sanitizePlainText: true }` or call `actionLinePlainText()`.
   */
  sanitizePlainText?: boolean;
}

/** Returns plain text for an ActionLine or input record, or null for no_line. Strips Bidi/\p{Cf}/U+2028/U+2029. */
export function actionLinePlainText(input: ActionLine | ActionLineInput): string | null {
  const line = 'state' in input ? input : actionLine(input, { sanitizePlainText: true });
  return line.state === 'line' ? sanitizePlainText(line.text) : null;
}

/** Renders a signed record (capsule profile 1 or 2) as a public action line or returns the reason for no_line. */
export function actionLine(record: ActionLineInput, opts?: ActionLineOptions): ActionLine {
  const tier = record.operation.risk_tier;
  const verdict = record.verdict_class;
  const method = record.operation.method;
  if (!isRiskTier(tier)) return { state: 'no_line', reason: 'unknown_risk_tier' };
  if (!isVerdictClass(verdict)) return { state: 'no_line', reason: 'unknown_verdict_class' };
  if (typeof method !== 'string' || method.length === 0) return { state: 'no_line', reason: 'method_missing' };
  // A line break or other control character would let a method write a second line on a plain-text surface.
  if (/\p{Cc}/u.test(method)) return { state: 'no_line', reason: 'method_unprintable' };
  const action = ACTION_BY_RISK_TIER[tier];
  const outcome = OUTCOME_BY_VERDICT_CLASS[verdict];
  if (action === undefined || outcome === undefined) {
    return { state: 'no_line', reason: action === undefined ? 'unknown_risk_tier' : 'unknown_verdict_class' };
  }
  const before = `${outcome === null ? action[0] : action[1]} with `;
  const after = outcome === null ? '.' : `. ${outcome}`;
  const rawText = `${before}${method}${after}`;
  const text = opts?.sanitizePlainText ? sanitizePlainText(rawText) : rawText;
  return {
    state: 'line',
    text,
    html: `${escapeHtml(before)}<bdi dir="auto">${escapeHtml(method)}</bdi>${escapeHtml(after)}`,
    before,
    method,
    after,
  };
}
