/**
 * `hvr inspect <file> [--json]` displays the structure of receipt files, Console Evidence Packs
 * and PDF Evidence Packs without verifying signatures or proofs. Successful reports carry
 * the banner `"UNVERIFIED INSPECTION - run hvr verify"` to distinguish them from verification.
 */
import { promises as fs } from 'node:fs';
import { actionLine } from '../core/action-line.js';
import {
  bundleFromJson,
  decodeBundleAnyFormat,
  encodeBundle,
  type ReceiptBundle,
  type ReceiptBundleJson,
} from '../core/bundle.js';
import { parseCapsule, type Capsule } from '../core/capsule.js';
import { parseCheckpoint } from '../core/checkpoint.js';
import { attachReceipts, extractReceipts, parseSign1 } from '../core/cose.js';
import { extractEmbeddedReceiptJsonFromPdf, isPdfBytes } from './pdf-extract.js';
import { DEFAULT_CLI_IO, type CliIo } from './verify-cmd.js';

export const UNVERIFIED_INSPECTION_BANNER = 'UNVERIFIED INSPECTION - run hvr verify';

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function decodeBase64Flexible(raw: string): Buffer {
  const s = raw.trim();
  return s.includes('-') || s.includes('_') ? Buffer.from(s, 'base64url') : Buffer.from(s, 'base64');
}

function summarizeCheckpoint(note: string | null): {
  readonly origin: string;
  readonly tree_size: number;
  readonly root_hash: string;
  readonly signature_count: number;
} | null {
  if (!note) return null;
  try {
    const parsed = parseCheckpoint(note);
    return {
      origin: parsed.checkpoint.origin,
      tree_size: parsed.checkpoint.treeSize,
      root_hash: parsed.checkpoint.root.toString('hex'),
      signature_count: parsed.note.signatures.length,
    };
  } catch {
    return null;
  }
}

export interface InspectedBundleView {
  readonly format: 'hvr-format-1' | 'hvr-format-2';
  readonly statement: {
    readonly kid: string | null;
    readonly alg: number | null;
    readonly iss: string | null;
    readonly sub: string | null;
    readonly iat: number | null;
    readonly receipt_count: number;
  } | null;
  readonly capsule: {
    readonly capsule_id: string;
    readonly phase: string | null;
    readonly action_id: string;
    readonly issued_at: string;
    readonly operation: {
      readonly kind: string;
      readonly method: string;
      readonly risk_tier: string;
    };
    readonly verdict_class: string | null;
    readonly action_line: string;
  } | null;
  readonly checkpoints: {
    readonly shard: ReturnType<typeof summarizeCheckpoint>;
    readonly anchor: ReturnType<typeof summarizeCheckpoint>;
  };
  readonly proofs_attached: {
    readonly anchor_inclusion: boolean;
    readonly anchor_consistency_steps: number;
    readonly timestamp_token: boolean;
    readonly counterparty_confirmation: boolean;
  };
  /** UNVERIFIED during inspection. Verification assigns the W0-W3 confirmation level. */
  readonly confirmation_level: 'UNVERIFIED';
}

function inspectDecodedBundle(format: 1 | 2, bundle: ReceiptBundle): InspectedBundleView {
  let statementInfo: InspectedBundleView['statement'] = null;
  let capsuleInfo: InspectedBundleView['capsule'] = null;

  try {
    const sign1 = parseSign1(bundle.statement);
    const receipts = extractReceipts(bundle.statement);
    statementInfo = {
      kid: sign1.kid ?? null,
      alg: sign1.alg ?? null,
      iss: sign1.cwt?.iss ?? null,
      sub: sign1.cwt?.sub ?? null,
      iat: sign1.cwt?.iat ?? null,
      receipt_count: receipts.length,
    };
    if (sign1.payload) {
      const cap: Capsule = parseCapsule(sign1.payload);
      const line = actionLine(cap);
      capsuleInfo = {
        capsule_id: cap.capsule_id,
        phase: cap.phase ?? null,
        action_id: cap.action_id,
        issued_at: cap.issued_at,
        operation: {
          kind: cap.operation.kind,
          method: cap.operation.method,
          risk_tier: cap.operation.risk_tier,
        },
        verdict_class: cap.verdict_class ?? null,
        action_line: line.state === 'line' ? line.text : `Action details unavailable (${line.reason})`,
      };
    }
  } catch {
    // A malformed capsule can leave the parsed statement intact. Missing details stay null.
  }

  return {
    format: format === 2 ? 'hvr-format-2' : 'hvr-format-1',
    statement: statementInfo,
    capsule: capsuleInfo,
    checkpoints: {
      shard: summarizeCheckpoint(bundle.shardCheckpoint),
      anchor: summarizeCheckpoint(bundle.anchorCheckpoint),
    },
    proofs_attached: {
      anchor_inclusion: bundle.anchorInclusion !== null,
      anchor_consistency_steps: bundle.anchorConsistency.length,
      timestamp_token: bundle.timestampToken !== null,
      counterparty_confirmation:
        bundle.counterpartyConfirmation !== undefined && bundle.counterpartyConfirmation !== null,
    },
    confirmation_level: 'UNVERIFIED',
  };
}

function extractBundleBytesFromJsonObject(obj: Record<string, unknown>): Buffer | null {
  if (obj['v'] === 2 && typeof obj['statement'] === 'string') {
    return encodeBundle(bundleFromJson(obj as unknown as ReceiptBundleJson));
  }
  if (obj['bundle'] !== undefined && obj['bundle'] !== null) {
    if (typeof obj['bundle'] === 'string' && obj['bundle'].trim().length > 0) {
      return decodeBase64Flexible(obj['bundle']);
    }
    if (isPlainRecord(obj['bundle']) && obj['bundle']['v'] === 2 && typeof obj['bundle']['statement'] === 'string') {
      return encodeBundle(bundleFromJson(obj['bundle'] as unknown as ReceiptBundleJson));
    }
  }
  if (typeof obj['bundle_cbor'] === 'string' && obj['bundle_cbor'].trim().length > 0) {
    return decodeBase64Flexible(obj['bundle_cbor']);
  }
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
    const shardCp = typeof obj['checkpoint'] === 'string' ? obj['checkpoint'] : null;
    return encodeBundle({
      statement: stmtBytes,
      shardCheckpoint: shardCp,
      anchorInclusion: null,
      anchorCheckpoint: null,
      anchorConsistency: [],
      timestampToken: null,
    });
  }
  return null;
}

function formatSingleInspection(
  view: InspectedBundleView,
  headerExtras: readonly string[] = [],
): string {
  const lines: string[] = [
    UNVERIFIED_INSPECTION_BANNER,
    ...headerExtras,
    `Format: ${view.format}`,
    `Confirmation level: ${view.confirmation_level} (run hvr verify to confirm W0-W3)`,
  ];
  if (view.capsule) {
    lines.push(`Action line: ${view.capsule.action_line}`);
    lines.push(
      `Capsule: id=${view.capsule.capsule_id} phase=${view.capsule.phase ?? 'unspecified'} method=${view.capsule.operation.method} risk=${view.capsule.operation.risk_tier}${view.capsule.verdict_class ? ` verdict=${view.capsule.verdict_class}` : ''}`,
    );
    lines.push(`Issued at (asserted): ${view.capsule.issued_at}`);
  }
  if (view.statement) {
    lines.push(
      `Key: kid=${view.statement.kid ?? 'unknown'} alg=${view.statement.alg ?? 'unknown'} iss=${view.statement.iss ?? 'none'} receipts=${view.statement.receipt_count}`,
    );
  }
  if (view.checkpoints.shard) {
    const s = view.checkpoints.shard;
    lines.push(
      `Shard checkpoint: origin=${s.origin} size=${s.tree_size} sigs=${s.signature_count} root=${s.root_hash}`,
    );
  }
  if (view.checkpoints.anchor) {
    const a = view.checkpoints.anchor;
    lines.push(
      `Anchor checkpoint: origin=${a.origin} size=${a.tree_size} sigs=${a.signature_count} root=${a.root_hash}`,
    );
  }
  lines.push(
    `Attached proofs: anchor_inclusion=${view.proofs_attached.anchor_inclusion} consistency=${view.proofs_attached.anchor_consistency_steps} rfc3161=${view.proofs_attached.timestamp_token} bilateral=${view.proofs_attached.counterparty_confirmation}`,
  );
  return lines.join('\n');
}

/** Runs `hvr inspect <file> [--json]`. Exit 0 means the file could be displayed. */
export async function runInspectCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
): Promise<number> {
  const jsonOutput = args.includes('--json');
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) {
    io.stderr('usage: hvr inspect <file> [--json]');
    return 2;
  }

  let rawBytes: Buffer;
  try {
    rawBytes = await fs.readFile(target);
  } catch (err) {
    io.stderr(`Cannot read "${target}": ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  let sourceFormat: 'binary_hvr' | 'json' | 'pdf' = 'binary_hvr';
  let pdfAttachment: string | undefined;
  let parsedJson: unknown | undefined;

  if (isPdfBytes(rawBytes) || target.toLowerCase().endsWith('.pdf')) {
    sourceFormat = 'pdf';
    const extracted = extractEmbeddedReceiptJsonFromPdf(rawBytes);
    if (!extracted) {
      io.stderr('PDF does not contain an embedded receipt bundle (receipt-bundle.hvr.json or evidence-bundle.json).');
      return 2;
    }
    pdfAttachment = extracted.filename;
    try {
      parsedJson = JSON.parse(extracted.content);
    } catch (err) {
      io.stderr(
        `Embedded PDF attachment "${extracted.filename}" is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      );
      return 2;
    }
  } else {
    const text = rawBytes.toString('utf8').trim();
    if (text.startsWith('{')) {
      try {
        parsedJson = JSON.parse(text);
        sourceFormat = 'json';
      } catch {
        // A failed JSON parse leaves the binary CBOR decoder a chance to read the bundle.
      }
    }
  }

  if (parsedJson !== undefined) {
    if (!isPlainRecord(parsedJson)) {
      io.stderr('Input JSON must be an object.');
      return 2;
    }

    if (parsedJson['schema_version'] === 'hivemind.evidence_pack.v1') {
      const packId = typeof parsedJson['pack_id'] === 'string' ? parsedJson['pack_id'] : null;
      const rawReceipts = Array.isArray(parsedJson['receipts']) ? parsedJson['receipts'] : [];
      const inspectedItems = rawReceipts.map((item, idx) => {
        if (!isPlainRecord(item)) {
          return { index: idx + 1, receipt_id: `item-${idx + 1}`, bundle: null };
        }
        const receiptId =
          typeof item['receipt_id'] === 'string' ? item['receipt_id'] : `item-${idx + 1}`;
        let bundleView: InspectedBundleView | null = null;
        try {
          const bytes = extractBundleBytesFromJsonObject(item);
          if (bytes) {
            const decoded = decodeBundleAnyFormat(bytes);
            bundleView = inspectDecodedBundle(decoded.format, decoded.bundle);
          }
        } catch {
          bundleView = null;
        }
        return {
          index: idx + 1,
          receipt_id: receiptId,
          action_line_claimed: typeof item['action_line'] === 'string' ? item['action_line'] : null,
          bundle: bundleView,
        };
      });

      const payload = {
        unverified: true,
        notice: UNVERIFIED_INSPECTION_BANNER,
        source_format: sourceFormat === 'pdf' ? 'evidence_pack_pdf' : 'evidence_pack_json',
        ...(pdfAttachment ? { embedded_attachment: pdfAttachment } : {}),
        schema_version: 'hivemind.evidence_pack.v1',
        pack_id: packId,
        receipt_count: inspectedItems.length,
        confirmation_level: 'UNVERIFIED',
        receipts: inspectedItems,
      };
      if (jsonOutput) {
        io.stdout(JSON.stringify(payload, null, 2));
      } else {
        const lines = [
          UNVERIFIED_INSPECTION_BANNER,
          `Format: ${payload.source_format}${pdfAttachment ? ` (attachment: ${pdfAttachment})` : ''}`,
          ...(packId ? [`Pack ID: ${packId}`] : []),
          `Receipts: ${inspectedItems.length}`,
          `Confirmation level: UNVERIFIED (run hvr verify to confirm)`,
        ];
        for (const it of inspectedItems) {
          const desc = it.bundle?.capsule?.action_line ?? it.action_line_claimed ?? 'unparsed';
          lines.push(`  #${it.index} ${it.receipt_id}: ${desc}`);
        }
        io.stdout(lines.join('\n'));
      }
      return 0;
    }

    let bytes: Buffer | null;
    try {
      bytes = extractBundleBytesFromJsonObject(parsedJson);
    } catch (err) {
      io.stderr(`Invalid JSON receipt bundle: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
    if (!bytes) {
      io.stderr('JSON file does not contain a recognizable receipt bundle or evidence pack.');
      return 2;
    }
    let decoded: ReturnType<typeof decodeBundleAnyFormat>;
    try {
      decoded = decodeBundleAnyFormat(bytes);
    } catch (err) {
      io.stderr(`Failed to decode embedded receipt bundle: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
    const view = inspectDecodedBundle(decoded.format, decoded.bundle);
    if (jsonOutput) {
      io.stdout(
        JSON.stringify(
          {
            unverified: true,
            notice: UNVERIFIED_INSPECTION_BANNER,
            source_format: sourceFormat,
            ...(pdfAttachment ? { embedded_attachment: pdfAttachment } : {}),
            ...view,
          },
          null,
          2,
        ),
      );
    } else {
      io.stdout(
        formatSingleInspection(
          view,
          pdfAttachment ? [`PDF attachment: ${pdfAttachment}`] : [],
        ),
      );
    }
    return 0;
  }

  let decoded: ReturnType<typeof decodeBundleAnyFormat>;
  try {
    decoded = decodeBundleAnyFormat(rawBytes);
  } catch (err) {
    io.stderr(`Failed to decode .hvr file: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const view = inspectDecodedBundle(decoded.format, decoded.bundle);
  if (jsonOutput) {
    io.stdout(
      JSON.stringify(
        {
          unverified: true,
          notice: UNVERIFIED_INSPECTION_BANNER,
          source_format: 'binary_hvr',
          ...view,
        },
        null,
        2,
      ),
    );
  } else {
    io.stdout(formatSingleInspection(view));
  }
  return 0;
}
