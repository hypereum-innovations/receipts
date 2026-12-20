/**
 * Strict decoding vectors (`spec/conformance/strict-decoding.json`) cover the
 * signed-note, checkpoint, note-verifier and CBOR map-order rules that
 * `checkpoint.ts`, `strict.ts` and `cbor.ts` enforce, and that the Rust
 * verifier (`verifier-rs/src/note.rs`, `cbor.rs`) must enforce the same
 * way (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature; RFC 8949
 * section 4.2.1).
 *
 * Signed malformed bodies carry genuine signatures over their exact bytes,
 * so the decoding rule alone rejects them. Other cases intentionally lack
 * a signature, truncate one or test verifier keys and CBOR maps in isolation.
 * Checkpoints use five languages (English, Italian, Russian, Arabic, Japanese)
 * in the origin, key names and an extension line. The Italian one writes a grave accent both precomposed
 * and as e followed by U+0300, and the English extension line ends with a
 * space, so a parser that normalises or trims changes the signed bytes and
 * fails its vector.
 *
 * Deterministic: keys come from public labels (`vectorSigner`), Ed25519
 * signatures are deterministic, and the one P-256 key is derived from a fixed
 * scalar. The writer is `cli/src/cli/strict-vectors.ts`.
 */
import { createECDH, createHash } from 'node:crypto';
import { cborEncode } from './cbor.js';
import { ed25519RawPublic, NOTE_KEY_COSIGNATURE, NOTE_KEY_ED25519, noteKeyId, noteVerifierString } from './checkpoint.js';
import { vectorSigner, VECTOR_TIME } from './conformance-format2.js';
import type { LocalSigner } from './keys.js';

export const STRICT_SUITE = 'hivemind-receipts-strict-decoding';

/** What a case expects: accepted (with what a verifier reads) or refused (with words both verifiers' errors hold). */
export type StrictExpect =
  | {
      ok: true;
      origin: string;
      tree_size: number;
      log_valid: boolean;
      cosignatures: Array<{ name: string; timestamp: number; valid: boolean }>;
    }
  | { ok: false; error: string };

export interface CheckpointCase {
  name: string;
  /** The rule the case exercises or the language of a multilingual checkpoint. */
  rule: string;
  /** The note as text, or as base64 bytes when the bytes themselves are the point (UTF-8 validity). */
  text?: string;
  bytes?: string;
  verifiers: string[];
  expect: StrictExpect;
}

export interface NoteCase {
  name: string;
  rule: string;
  text: string;
  /** The Ed25519 note verifier (type 0x01) of the one key that signed the text. */
  verifier: string;
  expect: { ok: true; body: string } | { ok: false; error: string };
}

export interface VerifierCase {
  name: string;
  vkey: string;
  expect: { ok: true; key_type: number; key_length: number } | { ok: false; error: string };
}

export interface CborOrderCase {
  name: string;
  hex: string;
  /** The map, as [key, value] pairs, for the cases a decoder accepts: encoding it must give back `hex`. */
  map?: Array<[number | string, number | string]>;
  accept: boolean;
  error?: string;
}

export interface StrictVectors {
  suite: string;
  note: string;
  checkpoints: CheckpointCase[];
  notes: NoteCase[];
  verifier_keys: VerifierCase[];
  cbor_order: CborOrderCase[];
}

const sha256 = (s: string): Buffer => createHash('sha256').update(s, 'utf8').digest();

const ERR = {
  base64: 'is not canonical base64',
  control: 'holds an ASCII control character other than newline',
  utf8: 'is not valid UTF-8',
  keyName: 'the key name holds a Unicode space or is empty',
  emptyLine: 'checkpoint body holds an empty line',
  treeSize: 'without leading zeros',
  treeSizeRange: 'is out of range',
  noBlock: 'has no signature block',
  finalNewline: 'the signature lines must end with a newline',
  badLine: 'bad signature line',
  short: 'signature too short',
  ed25519Key: 'takes a 32-byte Ed25519 key',
  keyId: 'the key id is not 8 hex digits',
  order: 'not in deterministic order',
  duplicate: 'duplicate map key',
};

/** One signature line: an em dash, a space, the key name, a space, base64(key id || signature) and a newline. */
function sigLine(name: string, keyId: Buffer, sig: Buffer): string {
  return `— ${name} ${Buffer.concat([keyId, sig]).toString('base64')}\n`;
}

/** The log's signature line over `body`, given as text or as the exact bytes (which need not be UTF-8). */
async function logLine(name: string, signer: LocalSigner, body: string | Buffer): Promise<string> {
  const keyId = noteKeyId(name, NOTE_KEY_ED25519, ed25519RawPublic(signer.publicKeyObject()));
  return sigLine(name, keyId, await signer.sign(typeof body === 'string' ? Buffer.from(body, 'utf8') : body));
}

/** A witness's cosignature line (cosignature/v1) over `body`, given as text or as the exact bytes. */
async function witnessLine(name: string, signer: LocalSigner, body: string | Buffer, time: number): Promise<string> {
  const ts = Buffer.alloc(8);
  ts.writeBigUInt64BE(BigInt(time));
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  const sig = await signer.sign(Buffer.concat([Buffer.from(`cosignature/v1\ntime ${time}\n`, 'utf8'), bytes]));
  const keyId = noteKeyId(name, NOTE_KEY_COSIGNATURE, ed25519RawPublic(signer.publicKeyObject()));
  return sigLine(name, keyId, Buffer.concat([ts, sig]));
}

const logVkey = (name: string, signer: LocalSigner) =>
  noteVerifierString(name, NOTE_KEY_ED25519, ed25519RawPublic(signer.publicKeyObject()));
const witnessVkey = (name: string, signer: LocalSigner) =>
  noteVerifierString(name, NOTE_KEY_COSIGNATURE, ed25519RawPublic(signer.publicKeyObject()));

/** Replaces the last base64 symbol before padding with the next symbol so the unused bits are no longer zero. */
function withTrailingBits(b64: string): string {
  const pad = b64.length - b64.replace(/=+$/, '').length;
  if (pad === 0) throw new Error('withTrailingBits needs a padded encoding');
  const at = b64.length - pad - 1;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const next = alphabet[(alphabet.indexOf(b64[at]!) + 1) % 64]!;
  return `${b64.slice(0, at)}${next}${b64.slice(at + 1)}`;
}

export async function generateStrictVectors(): Promise<StrictVectors> {
  const log = vectorSigner('strict/log', 'strict-log');
  const witness = vectorSigner('strict/witness', 'strict-witness');
  const ORIGIN = 'log.vectors.example/strict';
  const WITNESS = 'witness-1.vectors.example';
  const ROOT = sha256('strict decoding root').toString('base64');
  const TIME = VECTOR_TIME;
  const verifiers = [logVkey(ORIGIN, log), witnessVkey(WITNESS, witness)];
  const validCosig = (name = WITNESS) => [{ name, timestamp: TIME, valid: true }];

  /** A checkpoint signed by the log and cosigned by the witness, over exactly `body`. */
  const signed = async (body: string, logName = ORIGIN, witnessName = WITNESS): Promise<string> =>
    `${body}\n${await logLine(logName, log, body)}${await witnessLine(witnessName, witness, body, TIME)}`;
  const bodyOf = (size: string, root = ROOT, extra: string[] = []) => [ORIGIN, size, root, ...extra].map((l) => `${l}\n`).join('');

  const checkpoints: CheckpointCase[] = [];
  const accepted = (origin: string, size: number, cosigs = validCosig()): StrictExpect => ({
    ok: true,
    origin,
    tree_size: size,
    log_valid: true,
    cosignatures: cosigs,
  });
  const refused = (error: string): StrictExpect => ({ ok: false, error });

  checkpoints.push({ name: 'valid', rule: 'baseline', text: await signed(bodyOf('7')), verifiers, expect: accepted(ORIGIN, 7) });
  checkpoints.push({
    name: 'tree-size-zero',
    rule: 'tree size',
    text: await signed(bodyOf('0', createHash('sha256').digest().toString('base64'))),
    verifiers,
    expect: accepted(ORIGIN, 0),
  });

  // Five languages in the origin, the log's key name, the witness's key name and an extension line.
  const scripts: Array<{ name: string; origin: string; witness: string; extension: string }> = [
    { name: 'english', origin: 'log.vectors.example/payments', witness: 'witness.vectors.example/one', extension: 'Receipts for the March close ' },
    {
      name: 'italian',
      origin: 'registro.vectors.example/pagamenti-città',
      witness: 'testimone.vectors.example/perche\u0300',
      extension: 'Ricevute della chiusura di marzo: è tutto, caffe\u0300 compreso',
    },
    { name: 'russian', origin: 'журнал.vectors.example/платежи', witness: 'свидетель.vectors.example/один', extension: 'Квитанции за закрытие марта' },
    { name: 'arabic', origin: 'سجل.vectors.example/المدفوعات', witness: 'شاهد.vectors.example/واحد', extension: 'إيصالات إغلاق شهر مارس' },
    { name: 'japanese', origin: '台帳.vectors.example/支払い', witness: '証人.vectors.example/一', extension: '三月締めの領収書' },
  ];
  for (const s of scripts) {
    const body = [s.origin, '12', ROOT, s.extension].map((l) => `${l}\n`).join('');
    checkpoints.push({
      name: `script-${s.name}`,
      rule: `five scripts: ${s.name}`,
      text: await signed(body, s.origin, s.witness),
      verifiers: [logVkey(s.origin, log), witnessVkey(s.witness, witness)],
      expect: accepted(s.origin, 12, validCosig(s.witness)),
    });
  }

  // Tree sizes: ASCII decimal, no sign, no prefix, no leading zero, at most 2^53 - 1.
  for (const [name, size, error] of [
    ['tree-size-leading-zero', '04', ERR.treeSize],
    ['tree-size-hex', '0x4', ERR.treeSize],
    ['tree-size-plus', '+4', ERR.treeSize],
    ['tree-size-arabic-indic-digit', '\u0667', ERR.treeSize],
    ['tree-size-fullwidth-digit', '\uff17', ERR.treeSize],
    ['tree-size-space', '7 ', ERR.treeSize],
    ['tree-size-above-2^53', '9007199254740992', ERR.treeSizeRange],
    ['tree-size-empty-line', '', ERR.emptyLine],
  ] as const) {
    checkpoints.push({ name, rule: 'tree size', text: await signed(bodyOf(size)), verifiers, expect: refused(error) });
  }

  // The root hash: canonical standard base64 with padding.
  const rootTrailing = withTrailingBits(ROOT);
  for (const [name, root] of [
    ['root-unpadded', ROOT.replace(/=+$/, '')],
    ['root-url-alphabet', ROOT.replace(/\+/g, '-').replace(/\//g, '_')],
    ['root-trailing-bits', rootTrailing],
  ] as const) {
    if (root === ROOT) throw new Error(`${name}: the encoding did not change`);
    checkpoints.push({ name, rule: 'base64', text: await signed(bodyOf('7', root)), verifiers, expect: refused(ERR.base64) });
  }

  // The log signature line, re-encoded: the same key id and signature bytes, written non-canonically.
  const goodBody = bodyOf('7');
  const good = await signed(goodBody);
  const [logSigLine] = good.slice(goodBody.length + 1).split('\n');
  const logB64 = logSigLine!.slice(logSigLine!.lastIndexOf(' ') + 1);
  for (const [name, b64] of [
    ['signature-unpadded', logB64.replace(/=+$/, '')],
    ['signature-trailing-bits', withTrailingBits(logB64)],
    ['signature-extra-padding', `${logB64}=`],
    ['signature-padding-changed', logB64.replace(/=$/, '<')],
  ] as const) {
    if (b64 === logB64) throw new Error(`${name}: the encoding did not change`);
    checkpoints.push({ name, rule: 'base64', text: good.replace(logB64, b64), verifiers, expect: refused(ERR.base64) });
  }

  // Signed notes exclude controls below U+0020 except newline. U+007F lies outside that range.
  checkpoints.push({
    name: 'control-character-tab-in-extension',
    rule: 'note text',
    text: await signed(bodyOf('7', ROOT, ['tab\there'])),
    verifiers,
    expect: refused(ERR.control),
  });
  checkpoints.push({
    name: 'control-character-carriage-return',
    rule: 'note text',
    text: await signed(bodyOf('7', ROOT, ['line\r'])),
    verifiers,
    expect: refused(ERR.control),
  });
  checkpoints.push({
    name: 'control-character-after-signature',
    rule: 'note text',
    text: good.replace(`${logB64}\n`, `${logB64}\u000b`),
    verifiers,
    expect: refused(ERR.control),
  });
  checkpoints.push({
    name: 'delete-character-allowed',
    rule: 'note text',
    text: await signed(bodyOf('7', ROOT, ['delete\u007fhere'])),
    verifiers,
    expect: accepted(ORIGIN, 7),
  });

  checkpoints.push({ name: 'no-signature-block', rule: 'signature block', text: goodBody, verifiers, expect: refused(ERR.noBlock) });
  checkpoints.push({
    name: 'signature-block-without-final-newline',
    rule: 'signature block',
    text: good.slice(0, -1),
    verifiers,
    expect: refused(ERR.finalNewline),
  });
  checkpoints.push({ name: 'empty-signature-block', rule: 'signature block', text: `${goodBody}\n`, verifiers, expect: refused(ERR.finalNewline) });
  checkpoints.push({
    name: 'signature-line-without-dash',
    rule: 'signature block',
    text: good.replace(`— ${ORIGIN} `, `- ${ORIGIN} `),
    verifiers,
    expect: refused(ERR.badLine),
  });
  checkpoints.push({
    name: 'signature-too-short',
    rule: 'signature block',
    text: `${goodBody}\n${sigLine(ORIGIN, Buffer.from('abcd'), Buffer.alloc(0))}`,
    verifiers,
    expect: refused(ERR.short),
  });

  // Key names: no Unicode space (U+3000 ideographic space, U+00A0 no-break space), no plus sign, never empty.
  for (const [name, keyName] of [
    ['key-name-ideographic-space', 'log.vectors.example/台帳\u3000支払い'],
    ['key-name-no-break-space', 'log.vectors.example/a\u00a0b'],
    ['key-name-plus', 'log.vectors.example/a+b'],
  ] as const) {
    const body = [keyName, '7', ROOT].map((l) => `${l}\n`).join('');
    checkpoints.push({
      name,
      rule: 'key name',
      text: `${body}\n${await logLine(keyName, log, body)}`,
      // The verifier key names the same key, so only the key-name rule refuses the note. A name with a plus sign
      // has no verifier key at all (the plus sign separates its fields): that case lists the usual keys.
      verifiers: keyName.includes('+')
        ? verifiers
        : [noteVerifierString(keyName, NOTE_KEY_ED25519, ed25519RawPublic(log.publicKeyObject()))],
      expect: refused(ERR.keyName),
    });
  }
  checkpoints.push({
    name: 'key-name-empty',
    rule: 'key name',
    text: good.replace(`— ${ORIGIN} `, '—  '),
    verifiers,
    expect: refused(ERR.keyName),
  });

  // A checkpoint holds no empty line: the note text ends at the last empty line, so an empty line before it stays
  // in the checkpoint body.
  const withEmpty = `${ORIGIN}\n7\n${ROOT}\n\nextension\n`;
  checkpoints.push({
    name: 'checkpoint-body-empty-line',
    rule: 'checkpoint lines',
    text: `${withEmpty}\n${await logLine(ORIGIN, log, withEmpty)}`,
    verifiers,
    expect: refused(ERR.emptyLine),
  });

  // Type 0x04 is a timestamped Ed25519 cosignature: a P-256 key under it is refused, and a line of another length
  // than 8 + 64 bytes is a cosignature that does not verify.
  const p256 = createECDH('prime256v1');
  p256.setPrivateKey(sha256('hivemind-receipts-vectors/strict/p256-witness'));
  checkpoints.push({
    name: 'witness-key-p256-under-0x04',
    rule: 'type 0x04',
    text: good,
    verifiers: [verifiers[0]!, noteVerifierString(WITNESS, NOTE_KEY_COSIGNATURE, p256.getPublicKey())],
    expect: refused(ERR.ed25519Key),
  });
  const shortCosig = `${goodBody}\n${await logLine(ORIGIN, log, goodBody)}${sigLine(
    WITNESS,
    noteKeyId(WITNESS, NOTE_KEY_COSIGNATURE, ed25519RawPublic(witness.publicKeyObject())),
    Buffer.alloc(71),
  )}`;
  checkpoints.push({
    name: 'cosignature-wrong-length',
    rule: 'type 0x04',
    text: shortCosig,
    verifiers,
    expect: accepted(ORIGIN, 7, [{ name: WITNESS, timestamp: 0, valid: false }]),
  });

  // UTF-8 at the byte level: a note read from a file or a network answer. The log and the witness sign the very
  // bytes, so a decoder that skips the UTF-8 check verifies the note, and one that repairs the bytes does not.
  const signedBytes = async (body: Buffer): Promise<Buffer> =>
    Buffer.concat([
      body,
      Buffer.from(`\n${await logLine(ORIGIN, log, body)}${await witnessLine(WITNESS, witness, body, TIME)}`, 'utf8'),
    ]);
  const extensionBody = (inner: Buffer) =>
    Buffer.concat([Buffer.from(`${ORIGIN}\n7\n${ROOT}\nbytes`, 'utf8'), inner, Buffer.from(' here\n', 'utf8')]);
  for (const [name, bad] of [
    ['utf8-lone-continuation-byte', Buffer.from([0x8a])],
    ['utf8-overlong-slash', Buffer.from([0xc0, 0xaf])],
    ['utf8-surrogate-half', Buffer.from([0xed, 0xa0, 0x80])],
    ['utf8-truncated-sequence', Buffer.from([0xe5, 0x8f])],
  ] as const) {
    const bytes = await signedBytes(extensionBody(bad));
    checkpoints.push({ name, rule: 'UTF-8', bytes: bytes.toString('base64'), verifiers, expect: refused(ERR.utf8) });
  }
  checkpoints.push({
    name: 'utf8-valid-bytes',
    rule: 'UTF-8',
    bytes: (await signedBytes(extensionBody(Buffer.from('\u53f0', 'utf8')))).toString('base64'),
    verifiers,
    expect: accepted(ORIGIN, 7),
  });

  // Generic signed notes: the text may hold empty lines, and ends at the last one.
  const NOTE_KEY = 'notes.vectors.example';
  const noteVerifier = logVkey(NOTE_KEY, log);
  const notes: NoteCase[] = [];
  for (const [name, text] of [
    ['text-with-empty-line', 'first paragraph\n\nsecond paragraph\n'],
    ['text-ending-with-empty-line', 'only line\n\n'],
    ['text-in-five-scripts', 'Receipts\nRicevute: è\nКвитанции\nإيصالات\n領収書\n'],
  ] as const) {
    notes.push({ name, rule: 'last empty line', text: `${text}\n${await logLine(NOTE_KEY, log, text)}`, verifier: noteVerifier, expect: { ok: true, body: text } });
  }

  const edRaw = ed25519RawPublic(log.publicKeyObject());
  const vk = logVkey('vk.vectors.example', log);
  const [vkName, vkId, vkKey] = [vk.slice(0, vk.indexOf('+')), vk.split('+')[1]!, vk.slice(vk.indexOf('+', vk.indexOf('+') + 1) + 1)];
  const verifierKeys: VerifierCase[] = [
    { name: 'ed25519-0x01', vkey: vk, expect: { ok: true, key_type: 1, key_length: 32 } },
    { name: 'ed25519-0x04', vkey: witnessVkey('vk.vectors.example', log), expect: { ok: true, key_type: 4, key_length: 32 } },
    { name: 'p256-0x02', vkey: noteVerifierString('vk.vectors.example', 0x02, p256.getPublicKey()), expect: { ok: true, key_type: 2, key_length: 65 } },
    { name: 'key-id-uppercase-hex', vkey: `${vkName}+${vkId.toUpperCase()}+${vkKey}`, expect: { ok: true, key_type: 1, key_length: 32 } },
    { name: 'p256-under-0x04', vkey: noteVerifierString('vk.vectors.example', NOTE_KEY_COSIGNATURE, p256.getPublicKey()), expect: { ok: false, error: ERR.ed25519Key } },
    { name: 'ed25519-0x01-31-bytes', vkey: noteVerifierString('vk.vectors.example', NOTE_KEY_ED25519, edRaw.subarray(0, 31)), expect: { ok: false, error: ERR.ed25519Key } },
    { name: 'key-id-seven-digits', vkey: `${vkName}+${vkId.slice(1)}+${vkKey}`, expect: { ok: false, error: ERR.keyId } },
    { name: 'key-padding-appended', vkey: `${vkName}+${vkId}+${vkKey}====`, expect: { ok: false, error: ERR.base64 } },
    { name: 'key-url-alphabet', vkey: `${vkName}+${vkId}+${vkKey.replace(/\+/g, '-').replace(/\//g, '_')}`, expect: { ok: false, error: ERR.base64 } },
    { name: 'key-name-ideographic-space', vkey: noteVerifierString('vk.vectors.example/a\u3000b', NOTE_KEY_ED25519, edRaw), expect: { ok: false, error: ERR.keyName } },
  ];
  if (!/[+/]/.test(vkKey)) throw new Error('key-url-alphabet: the key encoding holds no + or /, so the case would not change');
  if (!/[a-f]/.test(vkId)) throw new Error('key-id-uppercase-hex: the key id holds no letter, so the case would not change');

  // CBOR map order (RFC 8949 section 4.2.1): bytewise over the encoded keys, never length-first (4.2.3).
  const hexOf = (m: Array<[number | string, number | string]>) => cborEncode(new Map(m)).toString('hex');
  const cborOrder: CborOrderCase[] = [];
  const pair = (name: string, m: Array<[number | string, number | string]>, lengthFirstHex: string) => {
    const hex = hexOf(m);
    if (hex === lengthFirstHex) throw new Error(`${name}: the two orders agree, so this is no boundary`);
    cborOrder.push({ name, hex, map: m, accept: true });
    cborOrder.push({ name: `${name}-length-first`, hex: lengthFirstHex, accept: false, error: ERR.order });
  };
  pair('int-24-and-minus-1', [[24, 0], [-1, 0]], 'a22000181800');
  pair('int-1000-and-minus-25', [[1000, 0], [-25, 0]], 'a2381800 1903e800'.replace(/ /g, ''));
  pair('int-256-and-text-a', [[256, 1], ['a', 2]], 'a2616102190100 01'.replace(/ /g, ''));
  cborOrder.push({ name: 'text-and-minus-1-agree', hex: hexOf([[-1, 0], ['a', 0]]), map: [[-1, 0], ['a', 0]], accept: true });
  cborOrder.push({
    name: 'header-alg-kid-24-minus-1',
    hex: hexOf([[1, -8], [4, 'kid'], [24, 'x'], [-1, 'y']]),
    map: [[1, -8], [4, 'kid'], [24, 'x'], [-1, 'y']],
    accept: true,
  });
  cborOrder.push({ name: 'duplicate-key', hex: 'a201000100', accept: false, error: ERR.duplicate });

  return {
    suite: STRICT_SUITE,
    note:
      'Strict decoding. Checkpoints: verify `text` (or `bytes`, decoded as UTF-8 without repair) against `verifiers`; ' +
      'an accepted case gives the origin, the tree size, whether a known log key signed it and each cosignature line ' +
      'from a known witness; a refused case gives words its error holds. Notes: the text ends at the last empty line. ' +
      'Verifier keys: name+id+base64(type||key). CBOR: map keys sorted bytewise (RFC 8949 section 4.2.1). Every ' +
      'refused case is signed over exactly its bytes, so only its rule refuses it.',
    checkpoints,
    notes,
    verifier_keys: verifierKeys,
    cbor_order: cborOrder,
  };
}

/**
 * Invisible or easily confused code points (DEL and the C1 controls, the no-break and other spaces, the combining
 * accents, the zero-width and direction marks, the ideographic space, the byte order mark), written in the file as
 * \u escapes so a reader sees each one. JSON reads an escape and the raw character as the same string.
 */
const ESCAPED_IN_FILE = /[\u007f-\u00a0\u00ad\u0300-\u036f\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff]/g;

/** A vector file's text: the value as JSON with one space of indent, each code point of ESCAPED_IN_FILE escaped. */
export function vectorFileText(value: unknown): string {
  const json = JSON.stringify(value, null, 1).replace(ESCAPED_IN_FILE, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return `${json}\n`;
}

export async function strictVectorFiles(): Promise<{ 'strict-decoding.json': string }> {
  return { 'strict-decoding.json': vectorFileText(await generateStrictVectors()) };
}
