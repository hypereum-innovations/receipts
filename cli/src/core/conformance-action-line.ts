/**
 * `spec/conformance/action-lines.json` pairs signed records with the line or third state expected
 * from `action-line.ts`, the Rust crate's `action_line.rs` and its WebAssembly build. The methods
 * use five languages because the method is the issuer's own text, shown exactly as signed.
 * Invisible code points are built from their numbers here and written to the file as \u escapes.
 * `cli/src/cli/action-line-vectors.ts` writes the cases, so `hvr vectors action-line` at the repository root
 * shows whether the committed bytes still match. The Rust test (`verifier-rs/tests/action_line.rs`) reads the same file.
 */
import { actionLine, type ActionLine, type ActionLineInput } from './action-line.js';
import { RISK_TIERS, VERDICT_CLASSES } from './capsule.js';
import { vectorFileText } from './conformance-strict.js';

export const ACTION_LINE_SUITE = 'hivemind-receipts-action-line-1';

export interface ActionLineCase {
  name: string;
  /** The record as signed: any JSON value, since a verifier reads whatever the capsule holds. */
  record: unknown;
  /** The line, or the state with its reason, for a record the verifier can read. */
  expect?: ActionLine;
  /** The error for a record without an operation to read (TS throws a TypeError; Rust returns the same text). */
  error?: string;
}

export interface ActionLineVectors {
  suite: string;
  note: string;
  cases: ActionLineCase[];
}

/** One method in each of five languages. */
const METHODS: ReadonlyArray<readonly [script: string, method: string]> = [
  ['english', 'slack.post_message'],
  ['italian', 'pagamenti.verifica_identità'],
  ['russian', 'платежи.отправить_счёт'],
  ['arabic', 'الفواتير.إرسال'],
  ['japanese', '請求書.送信する'],
];

const cp = (n: number): string => String.fromCodePoint(n);

function record(tier: unknown, verdict: unknown, method?: unknown): Record<string, unknown> {
  return { operation: method === undefined ? { risk_tier: tier } : { method, risk_tier: tier }, verdict_class: verdict };
}

function caseOf(name: string, rec: unknown): ActionLineCase {
  try {
    return { name, record: rec, expect: actionLine(rec as ActionLineInput) };
  } catch (e) {
    return { name, record: rec, error: (e as Error).message };
  }
}

export function generateActionLineVectors(): ActionLineVectors {
  const cases: ActionLineCase[] = [];
  // Every pair of the table, with the five languages in turn.
  let n = 0;
  for (const tier of RISK_TIERS) {
    for (const verdict of VERDICT_CLASSES) {
      const [script, method] = METHODS[n++ % METHODS.length]!;
      cases.push(caseOf(`${tier}-${verdict}-${script}`, record(tier, verdict, method)));
    }
  }
  // Methods shown exactly as signed: markup characters (escaped in html only), a code point outside the BMP,
  // spaces, a combining accent, and invisible or direction characters that are not control characters.
  const shown: Array<[string, string]> = [
    ['markup-characters', `a<img src=x onerror=1>&"'`],
    ['outside-the-bmp', `${cp(0x2000b)}.send`],
    ['leading-and-trailing-spaces', ' crm.update '],
    ['no-break-space', `crm${cp(0xa0)}update`],
    ['combining-accent', `pagamenti.verifica_identita${cp(0x300)}`],
    ['zero-width-space', `crm${cp(0x200b)}update`],
    ['right-to-left-override', `crm.${cp(0x202e)}etadpu`],
    ['line-separator', `crm${cp(0x2028)}update`],
    ['byte-order-mark', `${cp(0xfeff)}crm.update`],
  ];
  for (const [name, method] of shown) cases.push(caseOf(`shown-${name}`, record('write', 'executed', method)));
  // Control characters (Unicode Cc, U+0000 to U+001F and U+007F to U+009F): no single line can show them as signed.
  for (const code of [0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f, 0x85, 0x9f]) {
    const hex = code.toString(16).padStart(4, '0');
    cases.push(caseOf(`control-u${hex}`, record('read', 'executed', `crm${cp(code)}read`)));
  }
  // Pairs the table does not hold, and methods that are not text: the third state, never a made-up sentence.
  const unread: Array<[string, unknown]> = [
    ['tier-unknown', record('admin', 'executed', 'm.x')],
    ['tier-other-case', record('Read', 'executed', 'm.x')],
    ['tier-trailing-space', record('read ', 'executed', 'm.x')],
    ['tier-not-text', record(3, 'executed', 'm.x')],
    ['tier-null', record(null, 'executed', 'm.x')],
    ['tier-in-an-array', record(['read'], 'executed', 'm.x')],
    ['tier-named-like-a-prototype-property', record('constructor', 'executed', 'm.x')],
    ['tier-absent', { operation: { method: 'm.x' }, verdict_class: 'executed' }],
    ['operation-is-text', { operation: 'read', verdict_class: 'executed' }],
    ['verdict-unknown', record('read', 'approved', 'm.x')],
    ['verdict-other-case', record('read', 'Executed', 'm.x')],
    ['verdict-null', record('read', null, 'm.x')],
    ['verdict-absent', { operation: { method: 'm.x', risk_tier: 'read' } }],
    ['verdict-named-like-a-prototype-property', record('read', 'toString', 'm.x')],
    ['method-empty', record('read', 'executed', '')],
    ['method-absent', record('read', 'executed')],
    ['method-null', record('read', 'executed', null)],
    ['method-number', record('read', 'executed', 7)],
    ['method-boolean', record('read', 'executed', true)],
    ['method-array', record('read', 'executed', ['m.x'])],
    ['method-object', record('read', 'executed', { name: 'm.x' })],
    ['tier-checked-before-verdict', record('admin', 'approved', '')],
    ['verdict-checked-before-method', record('read', 'approved', '')],
  ];
  for (const [name, rec] of unread) cases.push(caseOf(name, rec));
  // Records without an operation to read: no verifier gives a line or a state for them.
  const unreadable: Array<[string, unknown]> = [
    ['record-null', null],
    ['record-number', 5],
    ['record-text', 'read'],
    ['record-array', []],
    ['record-without-operation', { verdict_class: 'executed' }],
    ['operation-null', { operation: null, verdict_class: 'executed' }],
  ];
  for (const [name, rec] of unreadable) cases.push(caseOf(name, rec));
  return {
    suite: ACTION_LINE_SUITE,
    note:
      'The public action line of a signed record: risk_tier and verdict_class pick a fixed ' +
      'sentence, operation.method is placed in it exactly as signed, isolated in <bdi dir="auto"> in html. A pair ' +
      'the table does not hold, a method that is not text or is empty, or a method with a control character gives ' +
      'no_line with its reason. A record without an operation gives an error.',
    cases,
  };
}

/** Returns the serialized bytes for `spec/conformance/action-lines.json` as text. */
export function actionLineVectorFiles(): { 'action-lines.json': string } {
  return { 'action-lines.json': vectorFileText(generateActionLineVectors()) };
}
