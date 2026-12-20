/**
 * Offline PDF `/EmbeddedFiles` attachment extractor and self-contained PAdES
 * (`ETSI.CAdES.detached` / `adbe.pkcs7.detached`) PDF integrity verifier for
 * Hivemind Receipts Evidence Packs.
 *
 * The standalone CLI needs only Node built-ins (`node:crypto`, `node:zlib`) and
 * `../core/asn1.js` for these operations.
 */
import {
  createHash,
  timingSafeEqual,
  verify as cryptoVerify,
  X509Certificate,
} from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { oidToString, parseAt, parseDer, type DerNode } from '../core/asn1.js';

export const PDF_EMBEDDED_CANDIDATE_NAMES = [
  'receipt-bundle.hvr.json',
  'evidence-bundle.json',
] as const;

export interface ExtractedPdfAttachment {
  readonly filename: string;
  readonly content: string;
}

export type PdfAttachmentExtractionResult =
  | { readonly status: 'found'; readonly filename: string; readonly content: string }
  | {
      readonly status: 'corrupted';
      readonly corruptedStream: true;
      readonly filename: string;
      readonly detail: string;
    }
  | { readonly status: 'missing'; readonly corruptedStream: false };

export interface VerifyPdfPadesOptions {
  /** Optional pinned signer leaf certificate PEM (`--pdf-cert <pem>`). */
  readonly pinnedCertPem?: string;
  /** Optional pinned CA certificate PEM(s) (`--pdf-ca <pem>`). */
  readonly pinnedCaPems?: readonly string[];
  /** Optional explicit verification timestamp for CA chain validity checks. */
  readonly verificationTime?: Date;
}

export interface PdfPadesIntegrityResult {
  readonly valid: boolean;
  readonly reason: string | null;
  readonly detail: string;
  readonly subFilter: string | null;
  readonly byteRange: readonly [number, number, number, number] | null;
  readonly digestAlgorithm: 'sha256' | 'sha384' | 'sha512' | null;
  readonly signedBytesSha256Hex: string | null;
  readonly signerSubject: string | null;
  readonly signerFingerprint256: string | null;
  readonly hasSigningCertificateV2: boolean;
  readonly pinnedVerified: boolean;
}

const SUBFILTER_ETSI_CADES_DETACHED = 'ETSI.CAdES.detached';
const SUBFILTER_ADBE_PKCS7_DETACHED = 'adbe.pkcs7.detached';

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_DATA = '1.2.840.113549.1.7.1';
const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';
const OID_SIGNING_CERTIFICATE_V2 = '1.2.840.113549.1.9.16.2.47';

const OID_SHA1 = '1.3.14.3.2.26';
const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const OID_SHA512 = '2.16.840.1.101.3.4.2.3';

const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_RSA_WITH_SHA1 = '1.2.840.113549.1.1.5';
const OID_RSA_WITH_SHA256 = '1.2.840.113549.1.1.11';
const OID_RSA_WITH_SHA384 = '1.2.840.113549.1.1.12';
const OID_RSA_WITH_SHA512 = '1.2.840.113549.1.1.13';

const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const OID_ECDSA_WITH_SHA1 = '1.2.840.10045.4.3.1';
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';
const OID_ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4';

const OID_EXT_SKI = '2.5.29.14';
const OID_EXT_KEY_USAGE = '2.5.29.15';
const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19';

const WEAK_ALG_OIDS = new Set([OID_SHA1, OID_RSA_WITH_SHA1, OID_ECDSA_WITH_SHA1]);
const PEM_CERT_BLOCK_RE = /-----BEGIN CERTIFICATE-----[\r\n]+[\s\S]*?-----END CERTIFICATE-----/g;
const MAX_CERT_CHAIN_DEPTH = 8;

type SupportedHashName = 'sha256' | 'sha384' | 'sha512';

/** Returns true if the first 1024 bytes of `bytes` contain a PDF header (`%PDF-`). */
export function isPdfBytes(bytes: Uint8Array): boolean {
  const head = Buffer.from(bytes.subarray(0, Math.min(bytes.length, 1024))).toString('latin1');
  return head.includes('%PDF-');
}

function encodePdfHexString(ascii: string): string {
  return Buffer.from(ascii, 'utf8').toString('hex');
}

type StreamExtractionOutcome =
  | { readonly ok: true; readonly content: string }
  | { readonly ok: false; readonly detail: string };

/** Returns the index just after the literal string that opens at `start` (escapes and nested parentheses count). */
function skipPdfLiteralString(text: string, start: number): number {
  let nesting = 0;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\') i += 1;
    else if (ch === '(') nesting += 1;
    else if (ch === ')') {
      nesting -= 1;
      if (nesting === 0) return i + 1;
    }
  }
  return text.length;
}

function pdfIntegerLength(digits: string | undefined): number | undefined {
  const n = Number(digits);
  return digits !== undefined && Number.isSafeInteger(n) ? n : undefined;
}

/**
 * Resolves `num gen R` to the integer held by the last `num gen obj` in the file (an incremental
 * update may redefine an object). Gives `undefined` when that object is missing or not an integer.
 */
function resolvePdfIndirectInteger(latin1: string, num: string, gen: string): number | undefined {
  const objNum = pdfIntegerLength(num);
  const genNum = pdfIntegerLength(gen);
  if (objNum === undefined || genNum === undefined) return undefined;
  const headerRe = new RegExp(`(?:^|\\s)0*${objNum}\\s+0*${genNum}\\s+obj\\b`, 'g');
  let bodyStart = -1;
  for (const m of latin1.matchAll(headerRe)) bodyStart = m.index! + m[0].length;
  if (bodyStart === -1) return undefined;
  const bodyRe = /\s*(\d+)\s*endobj\b/y;
  bodyRe.lastIndex = bodyStart;
  return pdfIntegerLength(bodyRe.exec(latin1)?.[1]);
}

/**
 * Reads `/Length` from the top level of the stream dictionary in `objHeader` (the text from
 * `N G obj` to `stream`). Entries of nested dictionaries and arrays, literal strings, hex strings
 * and comments are skipped. A direct integer is returned as is and `N G R` is resolved; anything
 * else gives `undefined`.
 */
function readStreamDictLength(objHeader: string, latin1: string): number | undefined {
  const open = objHeader.indexOf('<<');
  if (open === -1) return undefined;
  let depth = 0;
  let i = open;
  while (i < objHeader.length) {
    const ch = objHeader[i];
    const pair = objHeader.slice(i, i + 2);
    if (ch === '(') {
      i = skipPdfLiteralString(objHeader, i);
    } else if (ch === '%') {
      const eol = objHeader.slice(i).search(/[\r\n]/);
      i = eol === -1 ? objHeader.length : i + eol;
    } else if (pair === '<<') {
      depth += 1;
      i += 2;
    } else if (pair === '>>') {
      depth -= 1;
      i += 2;
      if (depth === 0) return undefined;
    } else if (ch === '<') {
      const close = objHeader.indexOf('>', i + 1);
      if (close === -1) return undefined;
      i = close + 1;
    } else if (ch === '[' || ch === ']') {
      depth += ch === '[' ? 1 : -1;
      i += 1;
    } else if (ch === '/') {
      const nameRe = /\/[^\s()<>[\]{}/%]*/y;
      nameRe.lastIndex = i;
      const name = nameRe.exec(objHeader)![0];
      i += name.length;
      if (depth === 1 && name === '/Length') {
        const valueRe = /\s*(\d+)(?:\s+(\d+)\s+R)?(?=[\s()<>[\]{}/%]|$)/y;
        valueRe.lastIndex = i;
        const value = valueRe.exec(objHeader);
        if (value) {
          return value[2] === undefined
            ? pdfIntegerLength(value[1])
            : resolvePdfIndirectInteger(latin1, value[1]!, value[2]);
        }
      }
    } else {
      i += 1;
    }
  }
  return undefined;
}

function extractStreamObjectByNumberDetailed(
  buf: Buffer,
  latin1: string,
  objNum: string,
): StreamExtractionOutcome {
  const objHeaderRe = new RegExp(`(?:^|[\\r\\n])${objNum}\\s+0\\s+obj\\b`);
  const objHeaderMatch = objHeaderRe.exec(latin1);
  if (!objHeaderMatch) {
    return { ok: false, detail: `EmbeddedFile stream object ${objNum} 0 obj is missing` };
  }

  const objStart = objHeaderMatch.index;
  const endObjIdx = latin1.indexOf('endobj', objStart);
  if (endObjIdx === -1) {
    return { ok: false, detail: `EmbeddedFile stream object ${objNum} 0 obj is truncated (missing endobj)` };
  }

  const objSlice = latin1.slice(objStart, endObjIdx);
  const streamKeywordIdx = objSlice.indexOf('stream');
  const endStreamIdx = objSlice.lastIndexOf('endstream');
  if (streamKeywordIdx === -1 || endStreamIdx === -1 || endStreamIdx <= streamKeywordIdx) {
    return { ok: false, detail: `EmbeddedFile object ${objNum} 0 obj has malformed stream delimiters` };
  }

  let dataStart = objStart + streamKeywordIdx + 'stream'.length;
  if (buf[dataStart] === 0x0d && buf[dataStart + 1] === 0x0a) dataStart += 2;
  else if (buf[dataStart] === 0x0a) dataStart += 1;

  const dictHeader = objSlice.slice(0, streamKeywordIdx);
  // A compressed stream can end in CR immediately before the writer's LF.
  // Use the declared length only when it ends exactly at the stream delimiter.
  const length = readStreamDictLength(dictHeader, latin1);
  const delimiter = objStart + endStreamIdx;
  const declaredEnd = length === undefined ? NaN : dataStart + length;
  let dataEnd = delimiter;
  if (declaredEnd <= delimiter && /^(?:\r\n?|\n)?$/.test(latin1.slice(declaredEnd, delimiter))) {
    dataEnd = declaredEnd;
  } else {
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0a) dataEnd -= 1;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0d) dataEnd -= 1;
  }

  const rawStream = buf.subarray(dataStart, dataEnd);
  if (rawStream.length === 0) {
    return { ok: false, detail: `EmbeddedFile stream object ${objNum} 0 obj is empty` };
  }

  const isFlate =
    /\/Filter\s*\/FlateDecode\b/.test(dictHeader) ||
    /\/Filter\s*\[\s*\/FlateDecode\b/.test(dictHeader);

  try {
    const plainBytes = isFlate ? inflateSync(rawStream) : rawStream;
    return { ok: true, content: plainBytes.toString('utf8') };
  } catch (err) {
    return {
      ok: false,
      detail: `EmbeddedFile FlateDecode stream failed decompression: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

function findEmbeddedFileObjNum(latin1: string, filename: string): string | null {
  const escapedName = filename.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hexName = encodePdfHexString(filename);
  const utf16beHex = `feff${Buffer.from(filename, 'utf16le').swap16().toString('hex')}`;

  // Pattern 1 looks for a literal `(filename)` or hex equivalent followed by `/EF << /F <num> <gen> R >>` or `/UF`.
  const forwardRe = new RegExp(
    `(?:\\(${escapedName}\\)|<${hexName}>|<${utf16beHex}>)[\\s\\S]{0,600}?\\/EF\\s*<<[\\s\\S]{0,200}?\\/(?:U?F)\\s+(\\d+)\\s+\\d+\\s+R`,
    'i',
  );
  const forwardMatch = forwardRe.exec(latin1);
  if (forwardMatch?.[1]) return forwardMatch[1];

  // Pattern 2 allows `/EF << /F <num> <gen> R >>` before `(filename)` in a Filespec dictionary.
  // Both patterns bound the search distance without checking dictionary boundaries.
  const reverseRe = new RegExp(
    `\\/EF\\s*<<[\\s\\S]{0,200}?\\/(?:U?F)\\s+(\\d+)\\s+\\d+\\s+R[\\s\\S]{0,400}?(?:\\(${escapedName}\\)|<${hexName}>|<${utf16beHex}>)`,
    'i',
  );
  const reverseMatch = reverseRe.exec(latin1);
  if (reverseMatch?.[1]) return reverseMatch[1];

  return null;
}

/**
 * Looks for an embedded JSON receipt or evidence bundle using filename and stream references
 * typical of a PDF `/EmbeddedFiles` tree. It distinguishes a corrupted `/EmbeddedFile` stream,
 * including failed FlateDecode (`corruptedStream: true`), from no match (`status: 'missing'`).
 */
export function extractEmbeddedReceiptAttachmentFromPdf(
  pdfBytes: Buffer | Uint8Array,
  preferredFilenames: readonly string[] = PDF_EMBEDDED_CANDIDATE_NAMES,
): PdfAttachmentExtractionResult {
  const buf = Buffer.isBuffer(pdfBytes) ? pdfBytes : Buffer.from(pdfBytes);
  if (!isPdfBytes(buf)) return { status: 'missing', corruptedStream: false };
  const latin1 = buf.toString('latin1');

  for (const name of preferredFilenames) {
    const objNum = findEmbeddedFileObjNum(latin1, name);
    if (!objNum) continue;
    const outcome = extractStreamObjectByNumberDetailed(buf, latin1, objNum);
    if (outcome.ok) {
      return { status: 'found', filename: name, content: outcome.content };
    }
    return {
      status: 'corrupted',
      corruptedStream: true,
      filename: name,
      detail: outcome.detail,
    };
  }

  // Fallback for /Filespec entries with a simple literal *.json filename followed by the stream reference.
  const anyJsonRe =
    /\(([A-Za-z0-9._-]+\.json)\)[\s\S]{0,500}?\/EF\s*<<[\s\S]{0,200}?\/(?:U?F)\s+(\d+)\s+\d+\s+R/g;
  let match: RegExpExecArray | null;
  while ((match = anyJsonRe.exec(latin1)) !== null) {
    const fname = match[1];
    const objNum = match[2];
    if (!fname || !objNum) continue;
    const outcome = extractStreamObjectByNumberDetailed(buf, latin1, objNum);
    if (outcome.ok) {
      return { status: 'found', filename: fname, content: outcome.content };
    }
    return {
      status: 'corrupted',
      corruptedStream: true,
      filename: fname,
      detail: outcome.detail,
    };
  }

  return { status: 'missing', corruptedStream: false };
}

/**
 * Backward-compatible extractor returning `{ filename, content }` when found, or `null` otherwise.
 * Callers that must distinguish corrupted streams from absent attachments should call
 * `extractEmbeddedReceiptAttachmentFromPdf`.
 */
export function extractEmbeddedReceiptJsonFromPdf(
  pdfBytes: Buffer | Uint8Array,
  preferredFilenames: readonly string[] = PDF_EMBEDDED_CANDIDATE_NAMES,
): ExtractedPdfAttachment | null {
  const res = extractEmbeddedReceiptAttachmentFromPdf(pdfBytes, preferredFilenames);
  return res.status === 'found' ? { filename: res.filename, content: res.content } : null;
}

function failPades(
  reason: string,
  detail: string,
  partial?: Partial<PdfPadesIntegrityResult>,
): PdfPadesIntegrityResult {
  return {
    valid: false,
    reason,
    detail,
    subFilter: partial?.subFilter ?? null,
    byteRange: partial?.byteRange ?? null,
    digestAlgorithm: partial?.digestAlgorithm ?? null,
    signedBytesSha256Hex: partial?.signedBytesSha256Hex ?? null,
    signerSubject: partial?.signerSubject ?? null,
    signerFingerprint256: partial?.signerFingerprint256 ?? null,
    hasSigningCertificateV2: partial?.hasSigningCertificateV2 ?? false,
    pinnedVerified: false,
  };
}

function safeOid(node: DerNode | undefined): string {
  if (!node || node.tag !== 0x06 || node.content.length === 0) {
    throw new Error('Malformed ASN.1 OID');
  }
  return oidToString(node.content);
}

function hashNameForOid(oid: string): SupportedHashName | null {
  if (oid === OID_SHA256) return 'sha256';
  if (oid === OID_SHA384) return 'sha384';
  if (oid === OID_SHA512) return 'sha512';
  return null;
}

function validateCmsSignatureAlgorithm(
  sigAlgOid: string,
  digestOid: string,
  keyType: string | undefined,
): boolean {
  if (WEAK_ALG_OIDS.has(sigAlgOid) || WEAK_ALG_OIDS.has(digestOid)) {
    return false;
  }
  switch (sigAlgOid) {
    case OID_RSA_ENCRYPTION:
      return keyType === 'rsa';
    case OID_RSA_WITH_SHA256:
      return keyType === 'rsa' && digestOid === OID_SHA256;
    case OID_RSA_WITH_SHA384:
      return keyType === 'rsa' && digestOid === OID_SHA384;
    case OID_RSA_WITH_SHA512:
      return keyType === 'rsa' && digestOid === OID_SHA512;
    case OID_EC_PUBLIC_KEY:
      return keyType === 'ec';
    case OID_ECDSA_WITH_SHA256:
      return keyType === 'ec' && digestOid === OID_SHA256;
    case OID_ECDSA_WITH_SHA384:
      return keyType === 'ec' && digestOid === OID_SHA384;
    case OID_ECDSA_WITH_SHA512:
      return keyType === 'ec' && digestOid === OID_SHA512;
    default:
      return false;
  }
}

function findEnclosingPdfDict(
  latin1: string,
  anchorPos: number,
): { readonly start: number; readonly end: number } | null {
  let depth = 0;
  let start = -1;
  for (let i = anchorPos; i >= 1; i -= 1) {
    if (latin1[i - 1] === '>' && latin1[i] === '>') {
      depth += 1;
      i -= 1;
    } else if (latin1[i - 1] === '<' && latin1[i] === '<') {
      if (depth === 0) {
        start = i - 1;
        break;
      }
      depth -= 1;
      i -= 1;
    }
  }
  if (start === -1) return null;

  depth = 1;
  let end = -1;
  for (let i = start + 2; i < latin1.length - 1; i += 1) {
    if (latin1[i] === '<' && latin1[i + 1] === '<') {
      depth += 1;
      i += 1;
    } else if (latin1[i] === '>' && latin1[i + 1] === '>') {
      depth -= 1;
      i += 1;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  if (end === -1) return null;
  return { start, end };
}

interface ParsedPdfSigDict {
  readonly subFilter: string;
  readonly byteRange: readonly [number, number, number, number];
  readonly hexContents: string;
}

function parsePdfSignatureDictionaryStrict(
  buf: Buffer,
):
  | { readonly ok: true; readonly sig: ParsedPdfSigDict }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail: string;
      readonly byteRange?: readonly [number, number, number, number];
      readonly subFilter?: string | null;
    } {
  const latin1 = buf.toString('latin1');
  if (!latin1.startsWith('%PDF-')) {
    return { ok: false, reason: 'invalid_pdf_header', detail: 'File does not start with %PDF- header' };
  }

  // Multiple matching ByteRange declarations anywhere in the file could shadow the signed range.
  const allByteRanges = [...latin1.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
  if (allByteRanges.length === 0) {
    return {
      ok: false,
      reason: 'missing_byte_range',
      detail: 'PDF carries no /ByteRange digital signature',
    };
  }
  if (allByteRanges.length > 1) {
    return {
      ok: false,
      reason: 'multiple_byte_ranges_rejected',
      detail: 'PDF carries multiple /ByteRange declarations (shadowing rejected)',
    };
  }

  const allSigTypes = [...latin1.matchAll(/\/Type\s*\/Sig\b/g)];
  if (allSigTypes.length === 0) {
    return {
      ok: false,
      reason: 'missing_sig_dictionary',
      detail: 'PDF carries no /Type /Sig signature dictionary',
    };
  }
  if (allSigTypes.length > 1) {
    return {
      ok: false,
      reason: 'multiple_sig_dictionaries_rejected',
      detail: 'PDF carries multiple /Type /Sig dictionaries (shadowing rejected)',
    };
  }

  const sigBounds = findEnclosingPdfDict(latin1, allSigTypes[0]!.index!);
  if (!sigBounds) {
    return {
      ok: false,
      reason: 'malformed_sig_dictionary',
      detail: 'Could not locate enclosing << ... >> signature dictionary',
    };
  }

  const dictText = latin1.slice(sigBounds.start, sigBounds.end);
  const brInDict = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(dictText);
  if (!brInDict) {
    return {
      ok: false,
      reason: 'byte_range_outside_sig_dictionary',
      detail: '/ByteRange does not reside inside the /Type /Sig dictionary',
    };
  }

  const a = Number.parseInt(brInDict[1]!, 10);
  const b = Number.parseInt(brInDict[2]!, 10);
  const c = Number.parseInt(brInDict[3]!, 10);
  const d = Number.parseInt(brInDict[4]!, 10);
  const byteRange: readonly [number, number, number, number] = [a, b, c, d];

  const subFilterMatch = /\/SubFilter\s*\/([A-Za-z0-9._-]+)/.exec(dictText);
  const subFilter = subFilterMatch?.[1] ?? null;
  if (subFilter !== SUBFILTER_ETSI_CADES_DETACHED && subFilter !== SUBFILTER_ADBE_PKCS7_DETACHED) {
    return {
      ok: false,
      reason: 'unsupported_subfilter',
      detail: `Unsupported or missing PDF /SubFilter (${subFilter ?? 'none'})`,
      byteRange,
      subFilter,
    };
  }

  if (
    !Number.isSafeInteger(a) ||
    !Number.isSafeInteger(b) ||
    !Number.isSafeInteger(c) ||
    !Number.isSafeInteger(d) ||
    a !== 0 ||
    b <= 0 ||
    c <= b ||
    d <= 0 ||
    c + d > buf.length
  ) {
    return {
      ok: false,
      reason: 'invalid_byte_range',
      detail: `Invalid /ByteRange [${a} ${b} ${c} ${d}] for PDF length ${buf.length}`,
      byteRange,
      subFilter,
    };
  }

  if (c + d !== buf.length) {
    return {
      ok: false,
      reason: 'trailing_unsigned_bytes',
      detail: `PDF has ${buf.length - (c + d)} unsigned trailing byte(s) after /ByteRange`,
      byteRange,
      subFilter,
    };
  }

  const allContentsInDict = [...dictText.matchAll(/\/Contents\s*<([0-9a-fA-F\s]+)>/g)];
  if (allContentsInDict.length !== 1) {
    return {
      ok: false,
      reason: allContentsInDict.length === 0 ? 'missing_sig_contents' : 'multiple_sig_contents_rejected',
      detail:
        allContentsInDict.length === 0
          ? '/Type /Sig dictionary lacks hex /Contents <...>'
          : '/Type /Sig dictionary contains duplicate /Contents entries',
      byteRange,
      subFilter,
    };
  }

  const contentsMatch = allContentsInDict[0]!;
  const angleOffset = contentsMatch[0].indexOf('<');
  const expectedContentsStart = sigBounds.start + contentsMatch.index! + angleOffset;
  const expectedContentsEnd = sigBounds.start + contentsMatch.index! + contentsMatch[0].length;
  if (a + b !== expectedContentsStart || c !== expectedContentsEnd) {
    return {
      ok: false,
      reason: 'byte_range_contents_mismatch',
      detail: '/ByteRange gap does not align exactly with /Contents <...>',
      byteRange,
      subFilter,
    };
  }

  const gap = buf.subarray(a + b, c).toString('ascii');
  if (!gap.startsWith('<') || !gap.endsWith('>')) {
    return {
      ok: false,
      reason: 'invalid_contents_envelope',
      detail: '/Contents gap is not delimited by <...>',
      byteRange,
      subFilter,
    };
  }

  const hexContents = gap.slice(1, -1).replace(/\s+/g, '');
  if (hexContents.length === 0 || hexContents.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hexContents)) {
    return {
      ok: false,
      reason: 'invalid_contents_hex',
      detail: '/Contents does not hold valid even-length hex bytes',
      byteRange,
      subFilter,
    };
  }

  // Exactly one %%EOF must terminate the trailing signed range, allowing whitespace.
  // A second marker there can indicate an incremental shadow update.
  const trailingSection = buf.subarray(c).toString('latin1');
  if (!/%%EOF[\r\n\s]*$/.test(trailingSection)) {
    return {
      ok: false,
      reason: 'missing_eof_in_signed_range',
      detail: 'Signed PDF range does not terminate with %%EOF',
      byteRange,
      subFilter,
    };
  }
  const eofMatches = trailingSection.match(/%%EOF/g);
  if (!eofMatches || eofMatches.length !== 1) {
    return {
      ok: false,
      reason: 'incremental_update_shadowing_rejected',
      detail: 'Signed PDF trailing range contains multiple %%EOF markers (shadowing rejected)',
      byteRange,
      subFilter,
    };
  }

  return {
    ok: true,
    sig: {
      subFilter,
      byteRange,
      hexContents,
    },
  };
}

interface ParsedX509Meta {
  readonly cert: X509Certificate;
  readonly issuerRaw: Buffer;
  readonly serialContent: Buffer;
  readonly ski: Buffer | null;
  readonly isCa: boolean;
  readonly pathLenConstraint: number | null;
  readonly hasKeyUsageExt: boolean;
  readonly hasKeyCertSign: boolean;
  readonly notBeforeMs: number;
  readonly notAfterMs: number;
}

function trimLeadingZeros(b: Buffer): Buffer {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i += 1;
  return b.subarray(i);
}

function parseX509Meta(cert: X509Certificate): ParsedX509Meta {
  const certNode = parseDer(Buffer.from(cert.raw));
  if (certNode.tag !== 0x30 || !certNode.children || certNode.children.length < 3) {
    throw new Error('Malformed X.509 Certificate SEQUENCE');
  }
  const tbs = certNode.children[0]!;
  if (tbs.tag !== 0x30 || !tbs.children) {
    throw new Error('Malformed X.509 TBSCertificate');
  }
  let idx = 0;
  if (tbs.children[0]?.tag === 0xa0) idx += 1; // optional [0] version
  const serialNode = tbs.children[idx];
  const issuerNode = tbs.children[idx + 2];
  if (!serialNode || serialNode.tag !== 0x02 || !issuerNode || issuerNode.tag !== 0x30) {
    throw new Error('Malformed X.509 serialNumber or issuer');
  }

  let ski: Buffer | null = null;
  let isCa = cert.ca;
  let pathLenConstraint: number | null = null;
  let hasKeyUsageExt = false;
  let hasKeyCertSign = false;

  for (let i = idx + 5; i < tbs.children.length; i += 1) {
    const field = tbs.children[i]!;
    if (field.tag !== 0xa3 || !field.children?.[0]?.children) continue;
    for (const extNode of field.children[0].children) {
      if (extNode.tag !== 0x30 || !extNode.children || extNode.children.length < 2) continue;
      const oid = safeOid(extNode.children[0]);
      const valNode = extNode.children[extNode.children.length - 1]!;
      if (valNode.tag !== 0x04) continue;
      if (oid === OID_EXT_SKI) {
        const inner = parseDer(valNode.content);
        if (inner.tag === 0x04) ski = Buffer.from(inner.content);
      } else if (oid === OID_EXT_BASIC_CONSTRAINTS) {
        const bc = parseDer(valNode.content);
        if (bc.tag === 0x30 && bc.children) {
          if (bc.children[0]?.tag === 0x01 && bc.children[0].content.length > 0 && bc.children[0].content[0] !== 0) {
            isCa = true;
            if (bc.children[1]?.tag === 0x02 && bc.children[1].content.length > 0) {
              pathLenConstraint = bc.children[1].content.readUIntBE(
                0,
                Math.min(4, bc.children[1].content.length),
              );
            }
          }
        }
      } else if (oid === OID_EXT_KEY_USAGE) {
        hasKeyUsageExt = true;
        const ku = parseDer(valNode.content);
        if (ku.tag === 0x03 && ku.content.length >= 2) {
          const unused = ku.content[0]!;
          const b0 = ku.content[1]!;
          const validBits = ku.content.length === 2 ? Math.max(0, 8 - unused) : 8;
          if (validBits >= 6 && (b0 & 0x04) !== 0) hasKeyCertSign = true;
        }
      }
    }
  }

  return {
    cert,
    issuerRaw: Buffer.from(issuerNode.raw),
    serialContent: Buffer.from(serialNode.content),
    ski,
    isCa,
    pathLenConstraint,
    hasKeyUsageExt,
    hasKeyCertSign,
    notBeforeMs: Date.parse(cert.validFrom),
    notAfterMs: Date.parse(cert.validTo),
  };
}

function matchSignerCertBySid(
  sidNode: DerNode,
  certMetas: readonly ParsedX509Meta[],
): ParsedX509Meta | null {
  if (sidNode.tag === 0x30 && sidNode.children && sidNode.children.length === 2) {
    const issuerNode = sidNode.children[0]!;
    const serialNode = sidNode.children[1]!;
    if (issuerNode.tag !== 0x30 || serialNode.tag !== 0x02) return null;
    const issuerRaw = issuerNode.raw;
    const serialNorm = trimLeadingZeros(serialNode.content);
    return (
      certMetas.find(
        (m) => m.issuerRaw.equals(issuerRaw) && trimLeadingZeros(m.serialContent).equals(serialNorm),
      ) ?? null
    );
  }
  if (sidNode.tag === 0x80 && sidNode.content.length > 0) {
    return certMetas.find((m) => m.ski !== null && m.ski.equals(sidNode.content)) ?? null;
  }
  return null;
}

function verifyEssCertIdV2(
  attrValueSet: DerNode,
  leafMeta: ParsedX509Meta,
): { readonly ok: boolean; readonly reason?: string } {
  const vals = attrValueSet.children;
  if (!vals || vals.length !== 1 || vals[0]!.tag !== 0x30 || !vals[0]!.children) {
    return { ok: false, reason: 'malformed_signing_certificate_v2' };
  }
  const scv2Children = vals[0]!.children;
  if (scv2Children.length < 1 || scv2Children[0]!.tag !== 0x30 || !scv2Children[0]!.children) {
    return { ok: false, reason: 'malformed_signing_certificate_v2_certs' };
  }
  const essCertIds = scv2Children[0]!.children;
  if (essCertIds.length === 0 || essCertIds[0]!.tag !== 0x30 || !essCertIds[0]!.children) {
    return { ok: false, reason: 'empty_signing_certificate_v2' };
  }
  const firstEss = essCertIds[0]!.children;
  if (firstEss.length === 0) {
    return { ok: false, reason: 'empty_ess_cert_id_v2' };
  }

  let idx = 0;
  let hashName: SupportedHashName = 'sha256';
  if (firstEss[idx]!.tag === 0x30) {
    const algChildren = firstEss[idx]!.children;
    if (!algChildren?.[0] || algChildren[0].tag !== 0x06) {
      return { ok: false, reason: 'invalid_ess_cert_id_v2_hash_alg' };
    }
    const resolved = hashNameForOid(safeOid(algChildren[0]));
    if (!resolved) {
      return { ok: false, reason: 'unsupported_ess_cert_id_v2_hash_alg' };
    }
    hashName = resolved;
    idx += 1;
  }

  const certHashNode = firstEss[idx];
  if (!certHashNode || certHashNode.tag !== 0x04) {
    return { ok: false, reason: 'missing_ess_cert_id_v2_hash' };
  }
  const expectedHash = createHash(hashName).update(leafMeta.cert.raw).digest();
  if (
    certHashNode.content.length !== expectedHash.length ||
    !timingSafeEqual(certHashNode.content, expectedHash)
  ) {
    return { ok: false, reason: 'signing_certificate_v2_hash_mismatch' };
  }

  const issuerSerialNode = firstEss[idx + 1];
  if (issuerSerialNode) {
    if (
      issuerSerialNode.tag !== 0x30 ||
      !issuerSerialNode.children ||
      issuerSerialNode.children.length !== 2 ||
      issuerSerialNode.children[0]!.tag !== 0x30 ||
      !issuerSerialNode.children[0]!.children ||
      issuerSerialNode.children[1]!.tag !== 0x02
    ) {
      return { ok: false, reason: 'malformed_ess_cert_id_v2_issuer_serial' };
    }
    if (!trimLeadingZeros(issuerSerialNode.children[1]!.content).equals(trimLeadingZeros(leafMeta.serialContent))) {
      return { ok: false, reason: 'signing_certificate_v2_serial_mismatch' };
    }
    const dirName = issuerSerialNode.children[0]!.children.find((g) => g.tag === 0xa4);
    if (!dirName || !dirName.content.equals(leafMeta.issuerRaw)) {
      return { ok: false, reason: 'signing_certificate_v2_issuer_mismatch' };
    }
  }

  return { ok: true };
}

function parseAsn1SigningTime(node: DerNode): Date | null {
  const raw = node.content.toString('ascii');
  if (node.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(raw);
    if (!m) return null;
    const yy = Number.parseInt(m[1]!, 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return new Date(
      Date.UTC(
        year,
        Number.parseInt(m[2]!, 10) - 1,
        Number.parseInt(m[3]!, 10),
        Number.parseInt(m[4]!, 10),
        Number.parseInt(m[5]!, 10),
        Number.parseInt(m[6]!, 10),
      ),
    );
  }
  if (node.tag === 0x18) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(raw);
    if (!m) return null;
    return new Date(
      Date.UTC(
        Number.parseInt(m[1]!, 10),
        Number.parseInt(m[2]!, 10) - 1,
        Number.parseInt(m[3]!, 10),
        Number.parseInt(m[4]!, 10),
        Number.parseInt(m[5]!, 10),
        Number.parseInt(m[6]!, 10),
      ),
    );
  }
  return null;
}

function parsePemCertBlocks(pem: string): X509Certificate[] {
  const matches = pem.match(PEM_CERT_BLOCK_RE);
  if (!matches || matches.length === 0) {
    throw new Error('No PEM CERTIFICATE blocks found');
  }
  return matches.map((block) => new X509Certificate(block));
}

function isCertValidAt(meta: ParsedX509Meta, atMs: number): boolean {
  return Number.isFinite(meta.notBeforeMs) && Number.isFinite(meta.notAfterMs) && atMs >= meta.notBeforeMs && atMs <= meta.notAfterMs;
}

function verifyChainToPinnedCa(
  leaf: ParsedX509Meta,
  intermediates: readonly ParsedX509Meta[],
  anchors: readonly ParsedX509Meta[],
  atMs: number,
): boolean {
  if (anchors.length === 0 || !isCertValidAt(leaf, atMs)) return false;
  if (anchors.some((a) => a.cert.fingerprint256 === leaf.cert.fingerprint256 && isCertValidAt(a, atMs))) {
    return true;
  }

  const visited = new Set<string>([leaf.cert.fingerprint256]);
  let current = leaf;
  let intermediatesTraversed = 0;

  for (let depth = 0; depth < MAX_CERT_CHAIN_DEPTH; depth += 1) {
    for (const anchor of anchors) {
      if (!isCertValidAt(anchor, atMs)) continue;
      if (anchor.pathLenConstraint !== null && intermediatesTraversed > anchor.pathLenConstraint) {
        continue;
      }
      try {
        if (current.cert.checkIssued(anchor.cert) && current.cert.verify(anchor.cert.publicKey)) {
          return true;
        }
      } catch {
      }
    }

    let nextCa: ParsedX509Meta | null = null;
    for (const candidate of intermediates) {
      if (visited.has(candidate.cert.fingerprint256)) continue;
      if (!candidate.isCa) continue;
      if (candidate.hasKeyUsageExt && !candidate.hasKeyCertSign) continue;
      if (!isCertValidAt(candidate, atMs)) continue;
      if (candidate.pathLenConstraint !== null && intermediatesTraversed > candidate.pathLenConstraint) {
        continue;
      }
      try {
        if (current.cert.checkIssued(candidate.cert) && current.cert.verify(candidate.cert.publicKey)) {
          nextCa = candidate;
          break;
        }
      } catch {
      }
    }

    if (!nextCa) return false;
    visited.add(nextCa.cert.fingerprint256);
    current = nextCa;
    intermediatesTraversed += 1;
  }
  return false;
}

/**
 * Checks a PDF's detached PAdES (`ETSI.CAdES.detached` or `adbe.pkcs7.detached`) signature.
 * `/ByteRange` selects the signed bytes and `/Contents` holds the CMS `SignedData`.
 * The result separates signature integrity from optional certificate pinning.
 * The CA path check can use the signing time asserted in the CMS attributes.
 * It does not check revocation or render pages. A digest mismatch alone cannot
 * establish the cause of the mismatch.
 *
 * The checks cover these failure cases.
 *   - unsigned PDFs (missing `/Type /Sig` or `/ByteRange`),
 *   - duplicate matches for `/ByteRange` or `/Type /Sig` that could indicate shadowing,
 *   - ByteRange gaps misaligned with `/Contents <...>` or trailing unsigned bytes after `/ByteRange`,
 *   - non-zero padding inside `/Contents`,
 *   - CMS DER parse failures, SHA-1 signature or digest algorithms, absent or mismatched `contentType` (`id-data`) or `messageDigest`,
 *   - missing or mismatched RFC 5035 `ESSCertIDv2` under `ETSI.CAdES.detached`,
 *   - invalid RSA/ECDSA cryptographic signature over DER `SET`-encoded `signedAttrs`,
 *   - mismatch against optional `--pdf-cert` or untrusted chain against optional `--pdf-ca`.
 */
export function verifyPdfPadesIntegrity(
  pdfBytes: Buffer | Uint8Array,
  opts: VerifyPdfPadesOptions = {},
): PdfPadesIntegrityResult {
  const buf = Buffer.isBuffer(pdfBytes) ? pdfBytes : Buffer.from(pdfBytes);

  // 1. The ByteRange gap must match the hex string in /Contents.
  const parsedSig = parsePdfSignatureDictionaryStrict(buf);
  if (!parsedSig.ok) {
    return failPades(parsedSig.reason, parsedSig.detail, {
      ...(parsedSig.byteRange ? { byteRange: parsedSig.byteRange } : {}),
      ...(parsedSig.subFilter !== undefined ? { subFilter: parsedSig.subFilter } : {}),
    });
  }

  const { subFilter, byteRange, hexContents } = parsedSig.sig;
  const [a, b, c, d] = byteRange;
  const isPadesSubFilter = subFilter === SUBFILTER_ETSI_CADES_DETACHED;

  // 2. The hex /Contents must decode to DER + zero-only padding.
  const rawContents = Buffer.from(hexContents, 'hex');
  let outerNode: DerNode;
  try {
    const parsed = parseAt(rawContents, 0);
    if (parsed.node.tag !== 0x30) {
      return failPades('cms_not_sequence', 'CMS /Contents does not start with ASN.1 SEQUENCE', {
        byteRange,
        subFilter,
      });
    }
    for (let i = parsed.next; i < rawContents.length; i += 1) {
      if (rawContents[i] !== 0) {
        return failPades(
          'non_zero_signature_padding',
          'Non-zero trailing bytes found inside PDF /Contents signature container',
          { byteRange, subFilter },
        );
      }
    }
    outerNode = parsed.node;
  } catch (err) {
    return failPades(
      'malformed_cms_der',
      `Malformed CMS DER inside PDF /Contents: ${err instanceof Error ? err.message : String(err)}`,
      { byteRange, subFilter },
    );
  }

  // 3. CMS ContentInfo holds SignedData with certificates + SignerInfo (exactly one signer).
  let certMetas: ParsedX509Meta[];
  let leafMeta: ParsedX509Meta;
  let digestOid: string;
  let digestHashName: SupportedHashName;
  let signedAttrsNode: DerNode;
  let signatureBytes: Buffer;

  try {
    const ciChildren = outerNode.children;
    if (!ciChildren || ciChildren.length !== 2 || ciChildren[0]!.tag !== 0x06 || ciChildren[1]!.tag !== 0xa0) {
      return failPades('invalid_content_info', 'CMS ContentInfo is malformed', { byteRange, subFilter });
    }
    if (safeOid(ciChildren[0]) !== OID_SIGNED_DATA) {
      return failPades('unsupported_content_type', 'CMS ContentInfo contentType is not id-signedData', {
        byteRange,
        subFilter,
      });
    }

    const signedData = ciChildren[1]!.children?.[0];
    if (!signedData || signedData.tag !== 0x30 || !signedData.children || signedData.children.length < 4) {
      return failPades('invalid_signed_data', 'CMS SignedData is malformed or truncated', {
        byteRange,
        subFilter,
      });
    }
    const sdChildren = signedData.children;

    const encapNode = sdChildren[2]!;
    if (
      encapNode.tag !== 0x30 ||
      !encapNode.children ||
      encapNode.children.length !== 1 ||
      safeOid(encapNode.children[0]) !== OID_DATA
    ) {
      return failPades(
        'non_detached_or_invalid_econtent',
        'CMS encapContentInfo must be detached id-data (1.2.840.113549.1.7.1)',
        { byteRange, subFilter },
      );
    }

    const certsNode = sdChildren.find((n) => n.tag === 0xa0);
    const signerInfosNode = sdChildren[sdChildren.length - 1]!;
    if (!certsNode?.children?.length || signerInfosNode.tag !== 0x31 || !signerInfosNode.children) {
      return failPades('missing_certs_or_signer_infos', 'CMS SignedData lacks embedded certificates or signerInfos', {
        byteRange,
        subFilter,
      });
    }

    certMetas = certsNode.children
      .filter((n) => n.tag === 0x30)
      .map((n) => parseX509Meta(new X509Certificate(n.raw)));
    if (certMetas.length === 0) {
      return failPades('no_signer_certificate', 'CMS SignedData embeds zero X.509 certificates', {
        byteRange,
        subFilter,
      });
    }

    if (signerInfosNode.children.length !== 1) {
      return failPades('invalid_signer_info_count', 'CMS SignedData must contain exactly one SignerInfo', {
        byteRange,
        subFilter,
      });
    }
    const signerInfo = signerInfosNode.children[0]!;
    if (signerInfo.tag !== 0x30 || !signerInfo.children || signerInfo.children.length < 6) {
      return failPades('truncated_signer_info', 'CMS SignerInfo is malformed or truncated', {
        byteRange,
        subFilter,
      });
    }
    const siChildren = signerInfo.children;

    const matchedLeaf = matchSignerCertBySid(siChildren[1]!, certMetas);
    if (!matchedLeaf) {
      return failPades(
        'signer_sid_certificate_mismatch',
        'CMS SignerInfo.sid does not match any embedded X.509 certificate',
        { byteRange, subFilter },
      );
    }
    leafMeta = matchedLeaf;

    const digestAlgNode = siChildren[2]!;
    if (digestAlgNode.tag !== 0x30 || !digestAlgNode.children?.[0]) {
      return failPades('invalid_digest_algorithm', 'CMS SignerInfo lacks digestAlgorithm', {
        byteRange,
        subFilter,
        signerSubject: leafMeta.cert.subject,
        signerFingerprint256: leafMeta.cert.fingerprint256,
      });
    }
    digestOid = safeOid(digestAlgNode.children[0]);
    const resolvedHash = hashNameForOid(digestOid);
    if (!resolvedHash) {
      return failPades(
        'unsupported_digest_algorithm',
        `Unsupported or weak CMS digestAlgorithm OID ${digestOid} (SHA-256/384/512 required)`,
        {
          byteRange,
          subFilter,
          signerSubject: leafMeta.cert.subject,
          signerFingerprint256: leafMeta.cert.fingerprint256,
        },
      );
    }
    digestHashName = resolvedHash;

    const maybeSignedAttrs = siChildren[3];
    if (!maybeSignedAttrs || maybeSignedAttrs.tag !== 0xa0 || !maybeSignedAttrs.children) {
      return failPades('missing_signed_attributes', 'CMS SignerInfo lacks mandatory signedAttrs', {
        byteRange,
        subFilter,
        digestAlgorithm: digestHashName,
        signerSubject: leafMeta.cert.subject,
        signerFingerprint256: leafMeta.cert.fingerprint256,
      });
    }
    signedAttrsNode = maybeSignedAttrs;

    const sigAlgNode = siChildren[4];
    const sigNode = siChildren[5];
    if (
      !sigAlgNode ||
      sigAlgNode.tag !== 0x30 ||
      !sigAlgNode.children?.[0] ||
      !sigNode ||
      sigNode.tag !== 0x04
    ) {
      return failPades('missing_signature_octets', 'CMS SignerInfo lacks signatureAlgorithm or signature bytes', {
        byteRange,
        subFilter,
        digestAlgorithm: digestHashName,
        signerSubject: leafMeta.cert.subject,
        signerFingerprint256: leafMeta.cert.fingerprint256,
      });
    }
    const sigAlgOid = safeOid(sigAlgNode.children[0]);
    if (!validateCmsSignatureAlgorithm(sigAlgOid, digestOid, leafMeta.cert.publicKey.asymmetricKeyType)) {
      return failPades(
        'signature_algorithm_mismatch',
        `CMS signatureAlgorithm ${sigAlgOid} is weak or incompatible with digest ${digestOid} / key type ${String(leafMeta.cert.publicKey.asymmetricKeyType)}`,
        {
          byteRange,
          subFilter,
          digestAlgorithm: digestHashName,
          signerSubject: leafMeta.cert.subject,
          signerFingerprint256: leafMeta.cert.fingerprint256,
        },
      );
    }
    signatureBytes = sigNode.content;
  } catch (err) {
    return failPades(
      'cms_parse_failed',
      `Failed to parse CMS SignedData: ${err instanceof Error ? err.message : String(err)}`,
      { byteRange, subFilter },
    );
  }

  // 4. The message digest in signedAttrs covers the two ByteRange segments in order.
  const signedBytes = Buffer.concat([buf.subarray(a, a + b), buf.subarray(c, c + d)]);
  const signedBytesSha256Hex = createHash('sha256').update(signedBytes).digest('hex');
  const computedDigest = createHash(digestHashName).update(signedBytes).digest();

  const basePartial = {
    byteRange,
    subFilter,
    digestAlgorithm: digestHashName,
    signedBytesSha256Hex,
    signerSubject: leafMeta.cert.subject,
    signerFingerprint256: leafMeta.cert.fingerprint256,
  };

  let attrContentTypeOid: string | null = null;
  let attrMessageDigest: Buffer | null = null;
  let attrSigningTime: Date | null = null;
  let hasSigningCertificateV2 = false;

  try {
    const seenAttrOids = new Set<string>();
    for (const attr of signedAttrsNode.children ?? []) {
      if (
        attr.tag !== 0x30 ||
        !attr.children ||
        attr.children.length !== 2 ||
        attr.children[0]!.tag !== 0x06 ||
        attr.children[1]!.tag !== 0x31 ||
        !attr.children[1]!.children
      ) {
        return failPades('malformed_signed_attributes', 'CMS signedAttrs contains a malformed attribute', basePartial);
      }
      const oid = safeOid(attr.children[0]);
      if (seenAttrOids.has(oid)) {
        return failPades('duplicate_signed_attribute', `Duplicate CMS signed attribute OID ${oid}`, basePartial);
      }
      seenAttrOids.add(oid);

      const vals = attr.children[1]!.children;
      if (oid === OID_CONTENT_TYPE) {
        if (vals.length !== 1 || vals[0]!.tag !== 0x06) {
          return failPades('invalid_content_type_attribute', 'CMS contentType signed attribute is malformed', basePartial);
        }
        attrContentTypeOid = safeOid(vals[0]);
      } else if (oid === OID_MESSAGE_DIGEST) {
        if (vals.length !== 1 || vals[0]!.tag !== 0x04) {
          return failPades('invalid_message_digest_attribute', 'CMS messageDigest signed attribute is malformed', basePartial);
        }
        attrMessageDigest = vals[0]!.content;
      } else if (oid === OID_SIGNING_TIME) {
        if (vals.length === 1) {
          attrSigningTime = parseAsn1SigningTime(vals[0]!);
        }
      } else if (oid === OID_SIGNING_CERTIFICATE_V2) {
        const ess = verifyEssCertIdV2(attr.children[1]!, leafMeta);
        if (!ess.ok) {
          return failPades(
            ess.reason ?? 'invalid_signing_certificate_v2',
            `PAdES ESSCertIDv2 verification failed (${ess.reason ?? 'invalid'})`,
            basePartial,
          );
        }
        hasSigningCertificateV2 = true;
      }
    }
  } catch (err) {
    return failPades(
      'malformed_signed_attributes',
      `Failed parsing CMS signedAttrs: ${err instanceof Error ? err.message : String(err)}`,
      basePartial,
    );
  }

  if (attrContentTypeOid !== OID_DATA) {
    return failPades(
      'content_type_attribute_mismatch',
      `CMS contentType signedAttr is ${attrContentTypeOid ?? 'missing'}, expected id-data (${OID_DATA})`,
      { ...basePartial, hasSigningCertificateV2 },
    );
  }

  if (
    !attrMessageDigest ||
    attrMessageDigest.length !== computedDigest.length ||
    !timingSafeEqual(attrMessageDigest, computedDigest)
  ) {
    return failPades(
      'digest_mismatch',
      'PDF ByteRange digest does not match CMS messageDigest signed attribute',
      { ...basePartial, hasSigningCertificateV2 },
    );
  }

  if (isPadesSubFilter && !hasSigningCertificateV2) {
    return failPades(
      'missing_signing_certificate_v2',
      'ETSI.CAdES.detached signature lacks mandatory RFC 5035 signingCertificateV2 (ESSCertIDv2) attribute',
      { ...basePartial, hasSigningCertificateV2: false },
    );
  }

  // 5. The RSA/ECDSA signature covers the DER SET (0x31) encoding of signedAttrs, without the context tag.
  const setEncodedAttrs = Buffer.concat([Buffer.from([0x31]), signedAttrsNode.raw.subarray(1)]);
  let sigOk = false;
  try {
    sigOk = cryptoVerify(digestHashName, setEncodedAttrs, leafMeta.cert.publicKey, signatureBytes);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return failPades(
      'signature_invalid',
      'CMS cryptographic signature over DER SET-encoded signedAttrs failed verification',
      { ...basePartial, hasSigningCertificateV2 },
    );
  }

  // 6. Pinning is optional. When both --pdf-cert and --pdf-ca are given, both checks apply.
  let pinnedVerified = false;
  if (opts.pinnedCertPem !== undefined && opts.pinnedCertPem.trim().length > 0) {
    let pinnedCerts: X509Certificate[];
    try {
      pinnedCerts = parsePemCertBlocks(opts.pinnedCertPem);
    } catch (err) {
      return failPades(
        'invalid_pinned_pdf_cert',
        `Invalid --pdf-cert PEM: ${err instanceof Error ? err.message : String(err)}`,
        { ...basePartial, hasSigningCertificateV2 },
      );
    }
    const matched = pinnedCerts.some((c) => c.fingerprint256 === leafMeta.cert.fingerprint256);
    if (!matched) {
      return failPades(
        'pdf_cert_pin_mismatch',
        `PDF signer certificate fingerprint ${leafMeta.cert.fingerprint256} does not match pinned --pdf-cert`,
        { ...basePartial, hasSigningCertificateV2 },
      );
    }
    pinnedVerified = true;
  }

  if (opts.pinnedCaPems !== undefined && opts.pinnedCaPems.length > 0) {
    let anchorMetas: ParsedX509Meta[];
    try {
      anchorMetas = opts.pinnedCaPems.flatMap((pem) => parsePemCertBlocks(pem)).map(parseX509Meta);
    } catch (err) {
      return failPades(
        'invalid_pinned_pdf_ca',
        `Invalid --pdf-ca PEM: ${err instanceof Error ? err.message : String(err)}`,
        { ...basePartial, hasSigningCertificateV2 },
      );
    }
    const intermediates = certMetas.filter((m) => m.cert.fingerprint256 !== leafMeta.cert.fingerprint256);
    const checkTimeMs = (opts.verificationTime ?? attrSigningTime ?? new Date()).getTime();
    if (!verifyChainToPinnedCa(leafMeta, intermediates, anchorMetas, checkTimeMs)) {
      return failPades(
        'pdf_ca_chain_untrusted',
        'PDF signer certificate chain does not verify to any pinned --pdf-ca certificate',
        { ...basePartial, hasSigningCertificateV2 },
      );
    }
    pinnedVerified = true;
  }

  return {
    valid: true,
    reason: null,
    detail: `PDF ${subFilter} signature verifies (${digestHashName}, signer ${leafMeta.cert.subject}${pinnedVerified ? ', pinned' : ''})`,
    subFilter,
    byteRange,
    digestAlgorithm: digestHashName,
    signedBytesSha256Hex,
    signerSubject: leafMeta.cert.subject,
    signerFingerprint256: leafMeta.cert.fingerprint256,
    hasSigningCertificateV2,
    pinnedVerified,
  };
}
