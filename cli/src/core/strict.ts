/**
 * Strict decoders for the text encodings specified by C2SP.
 *  - base64: the standard alphabet with '=' padding (RFC 4648 section 4), and
 *    "decoders MUST reject non-canonical encodings" (c2sp.org/signed-note);
 *  - tree sizes: "an ASCII decimal" with "no extra leading zeros"
 *    (c2sp.org/tlog-checkpoint);
 *  - signed notes: "MUST be valid UTF-8 and MUST NOT contain any ASCII control
 *    characters (those below U+0020) other than newline", and key names "MUST
 *    be non-empty and MUST NOT contain any Unicode spaces or plus (U+002B)
 *    characters" (c2sp.org/signed-note).
 * Each decoder throws with the reason. None repairs its input. The
 * rules read bytes, code points and Unicode properties, never words, so they
 * hold for a note in any script.
 */

const STD_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Decodes padded standard base64 into bytes, refusing non-canonical forms. */
export function decodeBase64Strict(text: string, what = 'base64 value'): Buffer {
  if (!STD_BASE64_RE.test(text)) throw new Error(`${what} is not canonical base64 (the standard alphabet with padding)`);
  const bytes = Buffer.from(text, 'base64');
  // Canonical: the unused bits of the last symbol are zero, so encoding the
  // bytes again gives back the same text.
  if (bytes.toString('base64') !== text) throw new Error(`${what} is not canonical base64 (the unused bits of its last symbol are not zero)`);
  return bytes;
}

const DECIMAL_RE = /^(?:0|[1-9][0-9]*)$/;

/** Returns the tree size as a safe integer from ASCII digits with no sign, prefix or leading zero. */
export function parseTreeSizeStrict(text: string, what = 'tree size'): number {
  if (!DECIMAL_RE.test(text)) throw new Error(`${what} is not an ASCII decimal without leading zeros`);
  const n = Number(text);
  if (!Number.isSafeInteger(n)) throw new Error(`${what} is out of range`);
  return n;
}

// A UTF-16 surrogate without its pair: a string that holds one has no UTF-8 form.
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
// ASCII controls below U+0020 except newline (U+000A).
const CONTROL_BUT_NEWLINE_RE = /[\u0000-\u0009\u000B-\u001F]/;

/** Throws if signed-note text has no UTF-8 form or holds a control below U+0020 other than newline. */
export function assertSignedNoteText(text: string, what = 'signed note'): void {
  if (LONE_SURROGATE_RE.test(text)) throw new Error(`${what} is not valid UTF-8`);
  if (CONTROL_BUT_NEWLINE_RE.test(text)) throw new Error(`${what} holds an ASCII control character other than newline`);
}

/** Decodes a signed note as UTF-8 and rejects invalid byte sequences and forbidden controls. */
export function decodeSignedNoteBytes(bytes: Uint8Array, what = 'signed note'): string {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error(`${what} is not valid UTF-8`);
  }
  assertSignedNoteText(text, what);
  return text;
}

/** Returns true for non-empty signed-note key names with no Unicode space (White_Space property) or plus sign. */
export function isSignedNoteKeyName(name: string): boolean {
  return name.length > 0 && !/[\p{White_Space}+]/u.test(name);
}
