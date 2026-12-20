/**
 * `hvr verify` command implementation.
 *
 * Detects the input format and dispatches cryptographic checks for each case.
 *   1. Binary `.hvr` bundle (format 1 COSE_Sign1 or format 2 CBOR bundle)
 *   2. JSON receipt bundle (`ReceiptBundleJson`, `{ bundle, ... }`, `{ bundle_cbor, ... }`,
 *      `{ statement, receipt?, checkpoint? }`, or `{ entry, checkpoint? }`)
 *   3. Console Evidence Pack JSON (`schema_version: "hivemind.evidence_pack.v1"`). Each embedded
 *      receipt gets its own result. FAILED takes precedence over CANNOT_CHECK in the aggregate.
 *   4. Signed PDF Evidence Pack (`.pdf`). After the signature check, the CLI reads the JSON
 *      attachment from `/EmbeddedFiles` (`receipt-bundle.hvr.json` or `evidence-bundle.json`)
 *      and checks its receipts individually.
 *
 * Exit codes:
 *   0 - VERIFIED (all required cryptographic checks passed)
 *   1 - FAILED (a check failed, or the receipt bundle in the file is malformed)
 *   2 - INVALID_INPUT: unreadable or invalid input, or a usage error
 *   3 - CANNOT_CHECK (a required check could not run, including unpinned trust), as the Rust command
 */
import { promises as fs } from 'node:fs';
import { bundleFromJson, encodeBundle, type ReceiptBundleJson } from '../core/bundle.js';
import type { Disclosure } from '../core/capsule.js';
import type { Verdict } from '../core/checks.js';
import { attachReceipts } from '../core/cose.js';
import { decodeSignedNoteBytes } from '../core/strict.js';
import {
  formatReport,
  verifyBundle,
  verifyReceiptBundle,
  type TrustRoots,
  type VerifyReport,
} from '../core/verify.js';
import {
  extractEmbeddedReceiptAttachmentFromPdf,
  isPdfBytes,
  verifyPdfPadesIntegrity,
  type PdfPadesIntegrityResult,
} from './pdf-extract.js';
import { resolveCliTrust } from './trust-loader.js';

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}

export const DEFAULT_CLI_IO: CliIo = {
  stdout: (s) => {
    process.stdout.write(`${s}\n`);
  },
  stderr: (s) => {
    process.stderr.write(`${s}\n`);
  },
};

/** Maps `hvr` verdicts to exit codes. Unknown verdicts return 1. */
export function hvrExitCodeOf(verdict: string): number {
  if (verdict === 'VERIFIED' || verdict === 'CONSISTENT') return 0;
  // The Rust command uses the same codes: 3 when a check could not run, 2 when the input is invalid.
  if (verdict === 'CANNOT_CHECK') return 3;
  if (verdict === 'INVALID_INPUT') return 2;
  return 1;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function decodeBase64Flexible(raw: string): Buffer {
  const s = raw.trim();
  if (s.includes('-') || s.includes('_')) {
    return Buffer.from(s, 'base64url');
  }
  return Buffer.from(s, 'base64');
}

function serializeReportJson(value: unknown): string {
  return JSON.stringify(
    value,
    (_k, v) => (Buffer.isBuffer(v) ? v.toString('base64') : v),
    2,
  );
}

function flagValue(argv: readonly string[], name: string): string | undefined {
  const flag = `--${name}`;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && i + 1 < argv.length) {
      return argv[i + 1];
    }
    if (argv[i]?.startsWith(`${flag}=`)) {
      return argv[i]!.slice(flag.length + 1);
    }
  }
  return undefined;
}

function flagValues(argv: readonly string[], name: string): string[] {
  const flag = `--${name}`;
  const out: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && i + 1 < argv.length) {
      out.push(argv[i + 1]!);
      i += 1;
    } else if (argv[i]?.startsWith(`${flag}=`)) {
      out.push(argv[i]!.slice(flag.length + 1));
    }
  }
  return out;
}

function firstPositional(argv: readonly string[]): string | undefined {
  const valueFlags = new Set([
    '--trust',
    '--trust-root',
    '--tsa-cert',
    '--pdf-cert',
    '--pdf-ca',
    '--checkpoint',
    '--disclosure',
  ]);
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (valueFlags.has(token)) {
      i += 1;
      continue;
    }
    if (token.startsWith('--')) continue;
    return token;
  }
  return undefined;
}

function isReceiptBundleJsonShape(v: unknown): v is ReceiptBundleJson {
  return isPlainRecord(v) && v['v'] === 2 && typeof v['statement'] === 'string';
}

function verifySingleJsonReceiptObject(
  obj: Record<string, unknown>,
  trust: TrustRoots,
  opts: {
    readonly checkpoint?: string;
    readonly disclosure?: Disclosure;
  },
): VerifyReport | null {
  // 1. Direct format-2 JSON bundle (`{ v: 2, statement: "<b64u>", ... }`)
  if (isReceiptBundleJsonShape(obj)) {
    const bytes = encodeBundle(bundleFromJson(obj));
    return verifyBundle(bytes, trust, {
      ...(opts.checkpoint ? { checkpoint: opts.checkpoint } : {}),
      ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
    });
  }

  // 2. Wrapper with `bundle` (either format-2 JSON object or base64url CBOR string)
  if (obj['bundle'] !== undefined && obj['bundle'] !== null) {
    const b = obj['bundle'];
    let bytes: Buffer;
    if (typeof b === 'string' && b.trim().length > 0) {
      bytes = decodeBase64Flexible(b);
    } else if (isReceiptBundleJsonShape(b)) {
      bytes = encodeBundle(bundleFromJson(b));
    } else {
      throw new Error('JSON "bundle" field must be a base64url .hvr string or a format-2 bundle object');
    }
    const cp = typeof obj['checkpoint'] === 'string' ? obj['checkpoint'] : opts.checkpoint;
    return verifyBundle(bytes, trust, {
      ...(cp ? { checkpoint: cp } : {}),
      ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
    });
  }

  // 3. `bundle_cbor` field (base64url/base64 .hvr bytes)
  if (typeof obj['bundle_cbor'] === 'string' && obj['bundle_cbor'].trim().length > 0) {
    const bytes = decodeBase64Flexible(obj['bundle_cbor']);
    const cp = typeof obj['checkpoint'] === 'string' ? obj['checkpoint'] : opts.checkpoint;
    return verifyBundle(bytes, trust, {
      ...(cp ? { checkpoint: cp } : {}),
      ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
    });
  }

  // 4. Raw statement (`statement` or `entry`) + optional `receipt` + optional `checkpoint`
  const rawStmt =
    typeof obj['statement'] === 'string' && obj['statement'].trim().length > 0
      ? obj['statement']
      : typeof obj['entry'] === 'string' && obj['entry'].trim().length > 0
        ? obj['entry']
        : null;
  if (rawStmt !== null) {
    let stmtBytes = decodeBase64Flexible(rawStmt);
    if (typeof obj['receipt'] === 'string' && obj['receipt'].trim().length > 0) {
      stmtBytes = attachReceipts(stmtBytes, [decodeBase64Flexible(obj['receipt'])]);
    }
    const cp = typeof obj['checkpoint'] === 'string' ? obj['checkpoint'] : opts.checkpoint;
    return verifyReceiptBundle(
      {
        statement: stmtBytes,
        ...(cp ? { checkpoint: cp } : {}),
        ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
      },
      trust,
    );
  }

  return null;
}

export interface EvidencePackReceiptVerificationItem {
  readonly index: number;
  readonly receipt_id: string;
  readonly verdict: Verdict;
  readonly confirmation_level: string | null;
  readonly failure_summary: string | null;
  readonly report: VerifyReport | null;
  readonly detail: string | null;
}

export interface PdfSignatureSummary {
  readonly status: 'pass' | 'fail';
  readonly reason: string | null;
  readonly detail: string;
  readonly sub_filter: string | null;
  readonly byte_range: readonly [number, number, number, number] | null;
  readonly digest_algorithm: string | null;
  readonly signer_subject: string | null;
  readonly signer_fingerprint256: string | null;
  readonly has_signing_certificate_v2: boolean;
  readonly pinned_verified: boolean;
}

function toPdfSignatureSummary(res: PdfPadesIntegrityResult): PdfSignatureSummary {
  return {
    status: res.valid ? 'pass' : 'fail',
    reason: res.reason,
    detail: res.detail,
    sub_filter: res.subFilter,
    byte_range: res.byteRange,
    digest_algorithm: res.digestAlgorithm,
    signer_subject: res.signerSubject,
    signer_fingerprint256: res.signerFingerprint256,
    has_signing_certificate_v2: res.hasSigningCertificateV2,
    pinned_verified: res.pinnedVerified,
  };
}

export interface EvidencePackVerificationSummary {
  readonly format: 'evidence_pack_json' | 'evidence_pack_pdf';
  readonly schema_version: 'hivemind.evidence_pack.v1';
  readonly pack_id: string | null;
  readonly embedded_attachment?: string;
  readonly pdf_signature?: PdfSignatureSummary;
  readonly verdict: Verdict;
  readonly trust_warning: string | null;
  readonly counts: {
    readonly total: number;
    readonly verified: number;
    readonly failed: number;
    readonly cannot_check: number;
  };
  readonly receipts: readonly EvidencePackReceiptVerificationItem[];
}

function verifyEvidencePackObject(
  pack: Record<string, unknown>,
  trust: TrustRoots,
  opts: {
    readonly format: 'evidence_pack_json' | 'evidence_pack_pdf';
    readonly embeddedAttachment?: string;
    readonly pdfSignature?: PdfSignatureSummary;
    readonly unpinnedReason: string | null;
    readonly signatureInvalid: boolean;
    readonly checkpoint?: string;
    readonly disclosure?: Disclosure;
  },
): EvidencePackVerificationSummary {
  const packId = typeof pack['pack_id'] === 'string' ? pack['pack_id'] : null;
  const rawReceipts = Array.isArray(pack['receipts']) ? pack['receipts'] : [];

  const items: EvidencePackReceiptVerificationItem[] = [];
  let verifiedCount = 0;
  let failedCount = 0;
  let cannotCheckCount = 0;

  for (let i = 0; i < rawReceipts.length; i += 1) {
    const rawItem = rawReceipts[i];
    if (!isPlainRecord(rawItem)) {
      cannotCheckCount += 1;
      items.push({
        index: i + 1,
        receipt_id: `item-${i + 1}`,
        verdict: 'CANNOT_CHECK',
        confirmation_level: null,
        failure_summary: null,
        report: null,
        detail: 'Receipt entry in evidence pack is not a JSON object.',
      });
      continue;
    }

    const receiptId =
      typeof rawItem['receipt_id'] === 'string' && rawItem['receipt_id'].trim().length > 0
        ? rawItem['receipt_id'].trim()
        : `item-${i + 1}`;

    let report: VerifyReport | null = null;
    let itemError: string | null = null;
    try {
      report = verifySingleJsonReceiptObject(rawItem, trust, {
        ...(opts.checkpoint ? { checkpoint: opts.checkpoint } : {}),
        ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
      });
    } catch (err) {
      itemError = err instanceof Error ? err.message : String(err);
    }

    if (itemError !== null) {
      failedCount += 1;
      items.push({
        index: i + 1,
        receipt_id: receiptId,
        verdict: 'FAILED',
        confirmation_level: null,
        failure_summary: `Malformed embedded receipt: ${itemError}`,
        report: null,
        detail: itemError,
      });
    } else if (report === null) {
      cannotCheckCount += 1;
      items.push({
        index: i + 1,
        receipt_id: receiptId,
        verdict: 'CANNOT_CHECK',
        confirmation_level: null,
        failure_summary: null,
        report: null,
        detail:
          'Evidence pack item carries no verifiable cryptographic bundle_cbor, bundle, or statement bytes.',
      });
    } else {
      if (report.verdict === 'VERIFIED') verifiedCount += 1;
      else if (report.verdict === 'FAILED') failedCount += 1;
      else cannotCheckCount += 1;
      items.push({
        index: i + 1,
        receipt_id: receiptId,
        verdict: report.verdict,
        confirmation_level: report.confirmation_level,
        failure_summary: report.failure_summary,
        report,
        detail: null,
      });
    }
  }

  let overallVerdict: Verdict;
  if (opts.pdfSignature?.status === 'fail' || opts.signatureInvalid || failedCount > 0) {
    overallVerdict = 'FAILED';
  } else if (opts.unpinnedReason !== null || items.length === 0 || cannotCheckCount > 0) {
    overallVerdict = 'CANNOT_CHECK';
  } else {
    overallVerdict = 'VERIFIED';
  }

  return {
    format: opts.format,
    schema_version: 'hivemind.evidence_pack.v1',
    pack_id: packId,
    ...(opts.embeddedAttachment ? { embedded_attachment: opts.embeddedAttachment } : {}),
    ...(opts.pdfSignature ? { pdf_signature: opts.pdfSignature } : {}),
    verdict: overallVerdict,
    trust_warning: opts.unpinnedReason,
    counts: {
      total: items.length,
      verified: verifiedCount,
      failed: failedCount,
      cannot_check: cannotCheckCount,
    },
    receipts: items,
  };
}

function formatEvidencePackSummary(summary: EvidencePackVerificationSummary): string {
  const lines = [
    `VERDICT: ${summary.verdict}`,
    `Format: ${summary.format}${summary.embedded_attachment ? ` (attachment: ${summary.embedded_attachment})` : ''}`,
    ...(summary.pack_id ? [`Pack ID: ${summary.pack_id}`] : []),
    ...(summary.pdf_signature
      ? [`PDF signature: [${summary.pdf_signature.status.toUpperCase()}] ${summary.pdf_signature.detail}`]
      : []),
    `Receipts: ${summary.counts.verified}/${summary.counts.total} VERIFIED, ${summary.counts.failed} FAILED, ${summary.counts.cannot_check} CANNOT_CHECK`,
  ];
  if (summary.trust_warning) {
    lines.push(`Trust notice: ${summary.trust_warning}`);
  }
  for (const item of summary.receipts) {
    const extra = item.failure_summary ?? item.detail ?? '';
    const level = item.confirmation_level ? ` [${item.confirmation_level}]` : '';
    lines.push(
      `  [${item.verdict.padEnd(12)}] #${item.index} ${item.receipt_id}${level}${extra ? `: ${extra}` : ''}`,
    );
  }
  return lines.join('\n');
}

function tryParseJsonUtf8(bytes: Buffer): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  // Fast reject non-JSON binary payloads (e.g., CBOR starting with 0xa0..0xbf or 0xd2).
  let start = 0;
  while (start < bytes.length && (bytes[start] === 0x20 || bytes[start] === 0x09 || bytes[start] === 0x0a || bytes[start] === 0x0d)) {
    start += 1;
  }
  // Skip UTF-8 BOM if present
  if (bytes[start] === 0xef && bytes[start + 1] === 0xbb && bytes[start + 2] === 0xbf) {
    start += 3;
  }
  const first = bytes[start];
  if (first !== 0x7b /* { */ && first !== 0x5b /* [ */) {
    return { ok: false };
  }
  try {
    return { ok: true, value: JSON.parse(bytes.subarray(start).toString('utf8')) };
  } catch {
    return { ok: false };
  }
}

/**
 * Verifies receipts and returns the exit code for the resulting verdict or input error.
 * `hvr verify <file> [--trust <keys.json>] [--trust-root <root.cose>] [--tsa-cert <ca.pem>]
 * [--pdf-cert <cert.pem>] [--pdf-ca <ca.pem>] [--checkpoint <file>] [--disclosure <file.json>]
 * [--json] [--allow-unpinned]`
 */
export async function runVerifyCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
): Promise<number> {
  const target = firstPositional(args);
  if (!target) {
    io.stderr(
      'usage: hvr verify <file> [--trust <keys.json>] [--trust-root <root.cose>] [--tsa-cert <ca.pem>] [--pdf-cert <cert.pem>] [--pdf-ca <ca.pem>] [--checkpoint <file>] [--disclosure <file.json>] [--json] [--allow-unpinned]',
    );
    return 2;
  }

  const jsonOutput = args.includes('--json');
  const allowUnpinned = args.includes('--allow-unpinned');
  const trustPath = flagValue(args, 'trust');
  const trustRootPaths = flagValues(args, 'trust-root');
  const tsaCertPaths = flagValues(args, 'tsa-cert');
  const pdfCertPath = flagValue(args, 'pdf-cert');
  const pdfCaPaths = flagValues(args, 'pdf-ca');
  const checkpointPath = flagValue(args, 'checkpoint');
  const disclosurePath = flagValue(args, 'disclosure');

  let rawBytes: Buffer;
  try {
    rawBytes = await fs.readFile(target);
  } catch (err) {
    const msg = `Cannot read input file "${target}": ${err instanceof Error ? err.message : String(err)}`;
    if (jsonOutput) {
      io.stdout(JSON.stringify({ verdict: 'INVALID_INPUT', error: msg }, null, 2));
    } else {
      io.stderr(msg);
    }
    return 2;
  }

  let checkpoint: string | undefined;
  let disclosure: Disclosure | undefined;
  let pinnedPdfCertPem: string | undefined;
  const pinnedPdfCaPems: string[] = [];
  try {
    if (checkpointPath) {
      checkpoint = decodeSignedNoteBytes(await fs.readFile(checkpointPath), 'checkpoint file');
    }
    if (disclosurePath) {
      disclosure = JSON.parse(await fs.readFile(disclosurePath, 'utf8')) as Disclosure;
    }
    if (pdfCertPath) {
      pinnedPdfCertPem = (await fs.readFile(pdfCertPath, 'utf8')).trim();
    }
    for (const caPath of pdfCaPaths) {
      pinnedPdfCaPems.push((await fs.readFile(caPath, 'utf8')).trim());
    }
  } catch (err) {
    const msg = `Invalid auxiliary input: ${err instanceof Error ? err.message : String(err)}`;
    if (jsonOutput) {
      io.stdout(JSON.stringify({ verdict: 'INVALID_INPUT', error: msg }, null, 2));
    } else {
      io.stderr(msg);
    }
    return 2;
  }

  // 1. Auto-detect Signed PDF Evidence Pack (`.pdf` extension or `%PDF-` header).
  let pdfAttachmentName: string | undefined;
  let pdfSignatureSummary: PdfSignatureSummary | undefined;
  let parsedJson: unknown | undefined;
  let isPdfInput = false;

  if (isPdfBytes(rawBytes) || target.toLowerCase().endsWith('.pdf')) {
    isPdfInput = true;
    // A PDF Evidence Pack needs the PAdES checks (/Type /Sig, /ByteRange, CMS SignedData,
    // ESSCertIDv2 under ETSI.CAdES.detached, and the signature) before an embedded receipt can yield VERIFIED.
    const padesResult = verifyPdfPadesIntegrity(rawBytes, {
      ...(pinnedPdfCertPem !== undefined ? { pinnedCertPem: pinnedPdfCertPem } : {}),
      ...(pinnedPdfCaPems.length > 0 ? { pinnedCaPems: pinnedPdfCaPems } : {}),
    });
    pdfSignatureSummary = toPdfSignatureSummary(padesResult);
    if (!padesResult.valid) {
      const failureSummary = `First failing check: pdf_signature (${padesResult.detail}).`;
      if (jsonOutput) {
        io.stdout(
          JSON.stringify(
            {
              format: 'evidence_pack_pdf',
              verdict: 'FAILED',
              pdf_signature: pdfSignatureSummary,
              checks: [
                {
                  check: 'pdf_signature',
                  status: 'fail',
                  detail: padesResult.detail,
                },
              ],
              failure_summary: failureSummary,
            },
            null,
            2,
          ),
        );
      } else {
        io.stdout(
          `VERDICT: FAILED\nFailure: ${failureSummary}\n  [FAIL       ] pdf_signature: ${padesResult.detail}`,
        );
      }
      return 1;
    }

    const extracted = extractEmbeddedReceiptAttachmentFromPdf(rawBytes);
    if (extracted.status === 'corrupted') {
      const failureSummary = `First failing check: embedded_bundle (${extracted.detail}).`;
      if (jsonOutput) {
        io.stdout(
          JSON.stringify(
            {
              format: 'evidence_pack_pdf',
              verdict: 'FAILED',
              reason: 'embedded_bundle_corrupted',
              corrupted_stream: true,
              embedded_attachment: extracted.filename,
              pdf_signature: pdfSignatureSummary,
              checks: [
                { check: 'pdf_signature', status: 'pass', detail: padesResult.detail },
                { check: 'embedded_bundle', status: 'fail', detail: extracted.detail },
              ],
              failure_summary: failureSummary,
            },
            null,
            2,
          ),
        );
      } else {
        io.stdout(
          `VERDICT: FAILED\nFailure: ${failureSummary}\n  [FAIL       ] embedded_bundle: ${extracted.detail}`,
        );
      }
      return 1;
    }
    if (extracted.status === 'missing') {
      const msg =
        'PDF does not contain an embedded receipt bundle (receipt-bundle.hvr.json or evidence-bundle.json).';
      if (jsonOutput) {
        io.stdout(
          JSON.stringify(
            {
              format: 'evidence_pack_pdf',
              verdict: 'CANNOT_CHECK',
              reason: 'embedded_bundle_missing',
              pdf_signature: pdfSignatureSummary,
              detail: msg,
            },
            null,
            2,
          ),
        );
      } else {
        io.stdout(`VERDICT: CANNOT_CHECK\nDetail: ${msg}`);
      }
      return hvrExitCodeOf('CANNOT_CHECK');
    }
    pdfAttachmentName = extracted.filename;
    try {
      parsedJson = JSON.parse(extracted.content);
    } catch (err) {
      const msg = `Embedded PDF attachment "${extracted.filename}" is not valid JSON: ${err instanceof Error ? err.message : String(err)}`;
      if (jsonOutput) {
        io.stdout(
          JSON.stringify(
            {
              format: 'evidence_pack_pdf',
              verdict: 'FAILED',
              pdf_signature: pdfSignatureSummary,
              error: msg,
            },
            null,
            2,
          ),
        );
      } else {
        io.stdout(`VERDICT: FAILED\nFailure: ${msg}`);
      }
      return 1;
    }
  } else {
    const maybeJson = tryParseJsonUtf8(rawBytes);
    if (maybeJson.ok) {
      parsedJson = maybeJson.value;
    }
  }

  // 2. Explicit --trust takes precedence over parsed.trust and then parsed.trust_snapshot.
  // Unpinned trust normally leads to CANNOT_CHECK. The loader handles --allow-unpinned.
  const embeddedTrust = isPlainRecord(parsedJson)
    ? parsedJson['trust'] !== undefined && parsedJson['trust'] !== null
      ? parsedJson['trust']
      : parsedJson['trust_snapshot'] !== undefined && parsedJson['trust_snapshot'] !== null
        ? parsedJson['trust_snapshot']
        : undefined
    : undefined;

  let resolvedTrust: Awaited<ReturnType<typeof resolveCliTrust>>;
  try {
    resolvedTrust = await resolveCliTrust({
      ...(trustPath ? { trustFilePath: trustPath } : {}),
      trustRootPaths,
      tsaCertPaths,
      ...(embeddedTrust !== undefined ? { embeddedTrust } : {}),
      allowUnpinned,
    });
  } catch (err) {
    const msg = `Trust configuration error: ${err instanceof Error ? err.message : String(err)}`;
    if (jsonOutput) {
      io.stdout(JSON.stringify({ verdict: 'INVALID_INPUT', error: msg }, null, 2));
    } else {
      io.stderr(msg);
    }
    return 2;
  }

  // 3. JSON can contain a Console Evidence Pack or a single receipt bundle, directly or inside a PDF.
  if (parsedJson !== undefined) {
    if (!isPlainRecord(parsedJson)) {
      const msg = 'JSON receipt input must be a JSON object.';
      if (jsonOutput) {
        io.stdout(JSON.stringify({ verdict: 'INVALID_INPUT', error: msg }, null, 2));
      } else {
        io.stderr(msg);
      }
      return 2;
    }

    // 3a. Console Evidence Pack JSON (`hivemind.evidence_pack.v1`)
    if (parsedJson['schema_version'] === 'hivemind.evidence_pack.v1') {
      const summary = verifyEvidencePackObject(parsedJson, resolvedTrust.trust, {
        format: isPdfInput ? 'evidence_pack_pdf' : 'evidence_pack_json',
        ...(pdfAttachmentName ? { embeddedAttachment: pdfAttachmentName } : {}),
        ...(pdfSignatureSummary ? { pdfSignature: pdfSignatureSummary } : {}),
        unpinnedReason: resolvedTrust.unpinnedReason,
        signatureInvalid: resolvedTrust.signatureInvalid,
        ...(checkpoint ? { checkpoint } : {}),
        ...(disclosure ? { disclosure } : {}),
      });
      io.stdout(jsonOutput ? serializeReportJson(summary) : formatEvidencePackSummary(summary));
      return hvrExitCodeOf(summary.verdict);
    }

    // 3b. Single JSON receipt bundle (`bundle`, `bundle_cbor`, `v: 2`, `statement`, or `entry`)
    let report: VerifyReport | null;
    try {
      report = verifySingleJsonReceiptObject(parsedJson, resolvedTrust.trust, {
        ...(checkpoint ? { checkpoint } : {}),
        ...(disclosure ? { disclosure } : {}),
      });
    } catch (err) {
      const msg = `Malformed JSON receipt bundle: ${err instanceof Error ? err.message : String(err)}`;
      if (jsonOutput) {
        io.stdout(JSON.stringify({ verdict: 'FAILED', error: msg }, null, 2));
      } else {
        io.stdout(`VERDICT: FAILED\nFailure: ${msg}`);
      }
      return 1;
    }

    if (report === null) {
      const msg =
        'Unrecognized JSON format: expected hivemind.evidence_pack.v1 or a receipt bundle with bundle, bundle_cbor, statement, or entry.';
      if (jsonOutput) {
        io.stdout(JSON.stringify({ verdict: 'INVALID_INPUT', error: msg }, null, 2));
      } else {
        io.stderr(msg);
      }
      return 2;
    }

    // An unresolved trust warning rules out VERIFIED (exit 0).
    let effectiveReport = report;
    if (resolvedTrust.unpinnedReason !== null && effectiveReport.verdict === 'VERIFIED') {
      effectiveReport = {
        ...effectiveReport,
        verdict: 'CANNOT_CHECK',
      };
    }

    if (jsonOutput) {
      io.stdout(
        serializeReportJson({
          ...(isPdfInput
            ? {
                source_format: 'evidence_pack_pdf',
                embedded_attachment: pdfAttachmentName,
                ...(pdfSignatureSummary ? { pdf_signature: pdfSignatureSummary } : {}),
              }
            : {}),
          ...(resolvedTrust.unpinnedReason ? { trust_warning: resolvedTrust.unpinnedReason } : {}),
          ...effectiveReport,
        }),
      );
    } else {
      const out = [
        ...(isPdfInput && pdfAttachmentName ? [`PDF attachment: ${pdfAttachmentName}`] : []),
        ...(pdfSignatureSummary
          ? [`PDF signature: [${pdfSignatureSummary.status.toUpperCase()}] ${pdfSignatureSummary.detail}`]
          : []),
        formatReport(effectiveReport),
        `Confirmation level: ${effectiveReport.confirmation_level}`,
        ...(resolvedTrust.unpinnedReason ? [`Trust notice: ${resolvedTrust.unpinnedReason}`] : []),
      ];
      io.stdout(out.join('\n'));
    }
    return hvrExitCodeOf(effectiveReport.verdict);
  }

  // 4. Binary `.hvr` bundle (format 1 or format 2).
  let report = verifyBundle(rawBytes, resolvedTrust.trust, {
    ...(checkpoint ? { checkpoint } : {}),
    ...(disclosure ? { disclosure } : {}),
  });
  if (resolvedTrust.unpinnedReason !== null && report.verdict === 'VERIFIED') {
    report = { ...report, verdict: 'CANNOT_CHECK' };
  }

  if (jsonOutput) {
    io.stdout(
      serializeReportJson({
        ...(resolvedTrust.unpinnedReason ? { trust_warning: resolvedTrust.unpinnedReason } : {}),
        ...report,
      }),
    );
  } else {
    const out = [
      formatReport(report),
      `Confirmation level: ${report.confirmation_level}`,
      ...(resolvedTrust.unpinnedReason ? [`Trust notice: ${resolvedTrust.unpinnedReason}`] : []),
    ];
    io.stdout(out.join('\n'));
  }
  return hvrExitCodeOf(report.verdict);
}
