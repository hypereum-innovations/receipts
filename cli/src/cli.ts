#!/usr/bin/env node
/**
 * `hvr` - the Hivemind Receipts CLI. The help text below lists command syntax.
 *
 * The verify command performs offline Class-1 verification for binary `.hvr` bundles, JSON
 * receipt bundles, Console Evidence Pack JSON (`hivemind.evidence_pack.v1`) and signed PDF
 * evidence packs. It also accepts --checkpoint and --disclosure files. The equivocation
 * command compares two signed checkpoints, with optional --proof and --trust-root files.
 * Inspection labels capsule, key, checkpoint and proof metadata UNVERIFIED.
 *
 * The wrap command intercepts `tools/call` on a local stdio MCP server to sign
 * intent + outcome receipts. It can take --api-key, --issuer and --key options. Hook installation
 * generates or writes Claude Code or Cursor settings for `hvr hook run`, including an optional
 * --socket path. The hook handler reads JSON events on stdin.
 *
 * Status fetches transparency log and witness status from `GET /v1/status`. The keys command
 * checks a version 2 trust file against BUILT_IN_TRUST_ROOTS and any supplied root. Saving
 * unsigned or unknown-root files requires --allow-unpinned.
 * Local commands also verify bundles and log entries, inspect capsule contents, generate keys
 * and write action-line, format2 and strict decoding vectors.
 *
 * Verification exits with 0 for VERIFIED or CONSISTENT, 1 for FAILED or EQUIVOCATION_PROVEN,
 * 2 for INVALID_INPUT and 3 for CANNOT_CHECK. The CLI also uses 0 for success and 2 for usage errors.
 */
import { promises as fs, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { writeActionLineVectors } from './cli/action-line-vectors.js';
import { runEquivocationCommand } from './cli/equivocation-cmd.js';
import { writeFormat2Vectors } from './cli/format2-vectors.js';
import { runHookCommand } from './cli/hook-cmd.js';
import { runInspectCommand } from './cli/inspect-cmd.js';
import { runKeysCommand, runStatusCommand } from './cli/remote-cmd.js';
import { writeStrictVectors } from './cli/strict-vectors.js';
import { loadTrustRootKeyFile, trustFromFileV1, type TrustFileV1 } from './cli/trust-loader.js';
import {
  DEFAULT_CLI_IO,
  hvrExitCodeOf,
  runVerifyCommand,
  type CliIo,
} from './cli/verify-cmd.js';
import { runWrapCommand } from './cli/wrap-cmd.js';
import { capsuleJsonView, parseCapsule, type Disclosure } from './core/capsule.js';
import { parseSign1 } from './core/cose.js';
import { decodeBase64Strict } from './core/strict.js';
import {
  LocalSigner,
  builtInTrustRoots,
  cborEncodeTrustKey,
  isTrustFileV2,
  parseTrustFileV2,
  trustRootsFromV2,
  type TrustFileV2,
  type TrustRootKey,
} from './core/trust.js';
import {
  formatReport,
  verifyLogEntry,
  verifyReceiptBundle,
  type LogEntryProof,
  type TrustRoots,
} from './core/verify.js';

export type TrustFile = TrustFileV1;
export { hvrExitCodeOf, type CliIo };

/**
 * Trust roots from a parsed trust file of either version. A version 2 file is
 * read by its strict parser, and its signature is checked against the
 * built-in trust roots plus `roots`.
 */
export function trustFromFile(
  file: TrustFile | TrustFileV2,
  roots: readonly TrustRootKey[] = [],
): TrustRoots {
  if (isTrustFileV2(file)) {
    return trustRootsFromV2(parseTrustFileV2(file), [...builtInTrustRoots(), ...roots]);
  }
  return trustFromFileV1(file as TrustFile);
}

/** Decodes the log's standard base64 entry and audit path and returns them with the checkpoint. */
export function logEntryProofFromJson(json: unknown): LogEntryProof {
  const j = json as {
    entry?: unknown;
    inclusion?: { treeSize?: unknown; leafIndex?: unknown; hashes?: unknown };
    checkpoint?: unknown;
  };
  if (typeof j?.entry !== 'string') throw new Error('entry proof lacks the entry');
  if (typeof j.checkpoint !== 'string') throw new Error('entry proof lacks the checkpoint');
  const inc = j.inclusion;
  if (
    !inc ||
    typeof inc.treeSize !== 'number' ||
    typeof inc.leafIndex !== 'number' ||
    !Array.isArray(inc.hashes)
  ) {
    throw new Error('entry proof lacks the inclusion proof {treeSize, leafIndex, hashes}');
  }
  return {
    entry: decodeBase64Strict(j.entry, 'entry'),
    inclusion: {
      treeSize: inc.treeSize,
      leafIndex: inc.leafIndex,
      hashes: inc.hashes.map((h, i) => {
        if (typeof h !== 'string') throw new Error(`inclusion hash ${i} is not text`);
        return decodeBase64Strict(h, `inclusion hash ${i}`);
      }),
    },
    checkpoint: j.checkpoint,
  };
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

/**
 * Legacy exit code helper preserved for `hv` API callers:
 * 0 VERIFIED, 1 FAILED, 3 CANNOT_CHECK. A verdict this build does not know never exits 0.
 * New `hvr` commands use `hvrExitCodeOf` (0 VERIFIED/CONSISTENT, 1 FAILED/EQUIVOCATION_PROVEN, 2 INVALID_INPUT, 3 CANNOT_CHECK).
 */
export function exitCodeOf(verdict: string): number {
  if (verdict === 'VERIFIED') return 0;
  if (verdict === 'CANNOT_CHECK') return 3;
  return 1;
}

const USAGE_TEXT = [
  'hvr checks signed Hivemind Receipts offline, and can wrap an agent command to record what it does.',
  '',
  'Usage:',
  '  hvr verify <file> [--trust <keys.json>] [--trust-root <root.cose>] [--tsa-cert <ca.pem>] [--json] [--allow-unpinned]',
  '  hvr equivocation <checkpoint-a.txt> <checkpoint-b.txt> --trust <keys.json> [--proof <consistency.json>] [--json]',
  '  hvr wrap [--enforce] [--endpoint <url>] [--out-dir <dir>] -- <command> [args...]',
  '  hvr hook install <claude-code|cursor> [--mode enforce|observe] [--endpoint <url>] [--dry-run]',
  '  hvr hook run <claude-code|cursor> [--mode enforce|observe] [--socket <path>] [--url <url>]',
  '  hvr inspect <file> [--json]',
  '  hvr status [--url <api-url>] [--json]',
  '  hvr keys [--url <api-url>] [--out <keys.json>] [--trust-root <root.cose>] [--json]',
  '  hvr verify-bundle <bundle.json> --trust <keys.json> [--json]',
  '  hvr verify-entry <proof.json> --trust <keys.json> [--json]',
  '  hvr capsule <statement.scitt>',
  '  hvr keygen --kid <kid> [--ed25519]',
  '  hvr vectors [all|action-line|comparison|format2|strict]',
  '',
  'Exit codes:',
  '  0  VERIFIED / CONSISTENT / ok',
  '  1  FAILED / EQUIVOCATION_PROVEN',
  '  2  INVALID_INPUT / usage error',
  '  3  CANNOT_CHECK',
].join('\n');

export interface HvrMainOptions {
  readonly io?: CliIo;
  readonly fetchImpl?: typeof fetch;
  readonly env?: NodeJS.ProcessEnv;
}

/** Dispatches the `hvr` command and returns its exit code. */
export async function hvrMain(
  argv: readonly string[],
  options: HvrMainOptions = {},
): Promise<number> {
  const io = options.io ?? DEFAULT_CLI_IO;
  const fetchImpl = options.fetchImpl ?? fetch;
  const [cmd, ...rest] = argv;

  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    if (!cmd) {
      io.stderr(USAGE_TEXT);
      return 2;
    }
    io.stdout(USAGE_TEXT);
    return 0;
  }

  if (cmd === 'verify') {
    return await runVerifyCommand(rest, io);
  }

  if (cmd === 'equivocation') {
    return await runEquivocationCommand(rest, io);
  }

  if (cmd === 'wrap') {
    return await runWrapCommand(rest, options.env ?? process.env);
  }

  if (cmd === 'hook') {
    return await runHookCommand(rest, io);
  }

  if (cmd === 'inspect') {
    return await runInspectCommand(rest, io);
  }

  if (cmd === 'status') {
    return await runStatusCommand(rest, io, fetchImpl);
  }

  if (cmd === 'keys') {
    return await runKeysCommand(rest, io, fetchImpl);
  }

  if (cmd === 'vectors') {
    const suite = rest[0] ?? 'all';
    const written: string[] = [];
    if (suite === 'action-line' || suite === 'all') {
      written.push(...(await writeActionLineVectors()));
    }
    if (suite === 'format2' || suite === 'all') {
      written.push(...(await writeFormat2Vectors()));
    }
    if (suite === 'strict' || suite === 'all') {
      written.push(...(await writeStrictVectors()));
    }
    if (suite === 'comparison' || suite === 'all') {
      const { writeComparisonVectors } = await import('./cli/comparison-vectors.js');
      written.push(...(await writeComparisonVectors()));
    }
    if (written.length === 0) {
      io.stderr(`Unknown vectors target "${suite}". Expected all, action-line, comparison, format2, or strict.`);
      return 2;
    }
    for (const w of written) io.stdout(`wrote ${w}`);
    return 0;
  }

  const target = rest[0];

  if (cmd === 'keygen') {
    const kid = arg(argv, 'kid') ?? 'issuer-1';
    const signer = LocalSigner.generate(argv.includes('--ed25519') ? 'Ed25519' : 'ES256', kid);
    await fs.writeFile(`${kid}.pem`, signer.exportPrivatePem(), { mode: 0o600 });
    await fs.writeFile(`${kid}.cose`, cborEncodeTrustKey(signer));
    io.stdout(`wrote ${kid}.pem (private) and ${kid}.cose (public COSE_Key, kid=${kid})`);
    return 0;
  }

  if (cmd === 'capsule' && target) {
    const parsed = parseSign1(await fs.readFile(target));
    if (!parsed.payload) throw new Error('detached statement: the file carries no payload to inspect');
    io.stdout(capsuleJsonView(parseCapsule(parsed.payload)));
    return 0;
  }

  if (cmd === 'verify-entry' && target) {
    const trustPath = arg(argv, 'trust');
    if (!trustPath) throw new Error('--trust trust.json is required (verification never trusts the network)');
    const rootPath = arg(argv, 'trust-root');
    const roots = rootPath ? [await loadTrustRootKeyFile(rootPath)] : [];
    const trust = trustFromFile(
      JSON.parse(await fs.readFile(trustPath, 'utf8')) as TrustFile | TrustFileV2,
      roots,
    );
    const report = verifyLogEntry(
      logEntryProofFromJson(JSON.parse(await fs.readFile(target, 'utf8'))),
      trust,
    );
    io.stdout(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatReport(report));
    return hvrExitCodeOf(report.verdict);
  }

  if (cmd === 'verify-bundle' && target) {
    const trustPath = arg(argv, 'trust');
    if (!trustPath) throw new Error('--trust roots.json is required (verification never trusts the network)');
    const rootPath = arg(argv, 'trust-root');
    const roots = rootPath ? [await loadTrustRootKeyFile(rootPath)] : [];
    const trust = trustFromFile(
      JSON.parse(await fs.readFile(trustPath, 'utf8')) as TrustFile | TrustFileV2,
      roots,
    );
    const disclosurePath = arg(argv, 'disclosure');
    const disclosure = disclosurePath
      ? (JSON.parse(await fs.readFile(disclosurePath, 'utf8')) as Disclosure)
      : undefined;
    const bundle = JSON.parse(await fs.readFile(target, 'utf8')) as {
      entry: string;
      checkpoint?: string;
    };
    const report = verifyReceiptBundle(
      {
        statement: Buffer.from(bundle.entry, 'base64'),
        ...(bundle.checkpoint ? { checkpoint: bundle.checkpoint } : {}),
        ...(disclosure ? { disclosure } : {}),
      },
      trust,
    );
    io.stdout(
      argv.includes('--json')
        ? JSON.stringify(report, (_k, v) => (Buffer.isBuffer(v) ? v.toString('base64') : v), 2)
        : formatReport(report),
    );
    return hvrExitCodeOf(report.verdict);
  }

  io.stderr(`Unknown command "${cmd}".\n\n${USAGE_TEXT}`);
  return 2;
}

/** Backwards-compatible alias for `hvrMain`. */
export async function hvMain(
  argv: string[],
  options: HvrMainOptions = {},
): Promise<number> {
  return await hvrMain(argv, options);
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return import.meta.url === pathToFileURL(entry).href;
  }
}

if (isMainModule()) {
  void hvrMain(process.argv.slice(2)).then((code) => process.exit(code));
}
