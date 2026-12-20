/**
 * `hvr status` reads the transparency log status from `GET <api-url>/v1/status`.
 * `hvr keys` fetches `GET <api-url>/v1/keys` and parses it with `parseTrustFileV2`.
 * Before saving, it checks the root signature against `BUILT_IN_TRUST_ROOTS` plus any
 * explicit `--trust-root`. A failed signature stops the write. Unsigned files and files
 * signed by unknown roots require `--allow-unpinned`.
 * With that option the human output can say Verified even when the displayed signature
 * status is `unsigned` or `root_missing`. The status command treats a missing witness list as empty.
 */
import { promises as fs } from 'node:fs';
import { dirname } from 'node:path';
import {
  builtInTrustRoots,
  parseTrustFileV2,
  verifyTrustFileSignature,
  type TrustRootKey,
} from '../core/trust.js';
import { loadTrustRootKeyFile } from './trust-loader.js';
import { DEFAULT_CLI_IO, type CliIo } from './verify-cmd.js';

export const DEFAULT_RECEIPTS_API_ORIGIN = 'https://api.receipts.hivemindax.com';
const DEFAULT_REMOTE_TIMEOUT_MS = 10_000;

function flagValue(argv: readonly string[], name: string): string | undefined {
  const flag = `--${name}`;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && i + 1 < argv.length) return argv[i + 1];
    if (argv[i]?.startsWith(`${flag}=`)) return argv[i]!.slice(flag.length + 1);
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

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function formatStatusHuman(data: Record<string, unknown>): string {
  const lines: string[] = ['Hivemind Receipts Log Status'];
  const log = isPlainRecord(data['log']) ? data['log'] : null;
  if (log) {
    lines.push(`Origin: ${String(log['origin'] ?? 'unknown')}`);
    lines.push(`Tree size: ${String(log['tree_size'] ?? 'unknown')}`);
    lines.push(`Last checkpoint: ${String(log['last_checkpoint_at'] ?? 'none')}`);
  }
  const witnesses = Array.isArray(data['witnesses']) ? data['witnesses'] : [];
  lines.push(`Witnesses (${witnesses.length}):`);
  for (const w of witnesses) {
    if (!isPlainRecord(w)) continue;
    const lastCosigned = isPlainRecord(w['last_cosigned'])
      ? `size=${String(w['last_cosigned']['size'])} at=${String(w['last_cosigned']['at'])}`
      : 'never cosigned';
    lines.push(
      `  - ${String(w['name'] ?? 'unknown')} (${String(w['operator'] ?? 'unknown')}, independent=${String(Boolean(w['independent']))}): ${lastCosigned}`,
    );
  }
  const fault = isPlainRecord(data['last_signing_fault']) ? data['last_signing_fault'] : null;
  lines.push(
    fault
      ? `Last signing fault: ${String(fault['error_code'])} (${String(fault['phase'])}) at ${String(fault['at'])}`
      : 'Last signing fault: none',
  );
  return lines.join('\n');
}

/** Runs `hvr status [--url <api-url>] [--json]`. Exit 0 means the status was displayed. */
export async function runStatusCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
  fetchImpl: typeof fetch = fetch,
): Promise<number> {
  const baseUrl = (
    flagValue(args, 'url') ??
    process.env['RECEIPTS_API_URL']?.trim() ??
    DEFAULT_RECEIPTS_API_ORIGIN
  ).replace(/\/+$/, '');
  const jsonOutput = args.includes('--json');

  let res: Response;
  try {
    res = await fetchImpl(`${baseUrl}/v1/status`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_REMOTE_TIMEOUT_MS),
    });
  } catch (err) {
    io.stderr(
      `Failed to fetch status from ${baseUrl}/v1/status: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 2;
  }

  if (!res.ok) {
    io.stderr(`Status endpoint ${baseUrl}/v1/status returned HTTP ${res.status}.`);
    return 2;
  }

  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    io.stderr(`Status endpoint ${baseUrl}/v1/status returned non-JSON body.`);
    return 2;
  }

  if (jsonOutput) {
    io.stdout(JSON.stringify(parsed, null, 2));
  } else if (isPlainRecord(parsed)) {
    io.stdout(formatStatusHuman(parsed));
  } else {
    io.stdout(JSON.stringify(parsed, null, 2));
  }
  return 0;
}

/**
 * Prints or saves the Trust File v2 document and returns 0 on success.
 * `hvr keys [--url <api-url>] [--out <keys.json>] [--trust-root <root.cose>] [--allow-unpinned] [--json]`
 */
export async function runKeysCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
  fetchImpl: typeof fetch = fetch,
): Promise<number> {
  const baseUrl = (
    flagValue(args, 'url') ??
    process.env['RECEIPTS_API_URL']?.trim() ??
    DEFAULT_RECEIPTS_API_ORIGIN
  ).replace(/\/+$/, '');
  const outPath = flagValue(args, 'out');
  const trustRootPaths = flagValues(args, 'trust-root');
  const allowUnpinned = args.includes('--allow-unpinned');
  const jsonOutput = args.includes('--json');

  const extraRoots: TrustRootKey[] = [];
  try {
    for (const rp of trustRootPaths) {
      extraRoots.push(await loadTrustRootKeyFile(rp));
    }
  } catch (err) {
    io.stderr(`Failed to load --trust-root: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const pinnedRoots = [...builtInTrustRoots(), ...extraRoots];

  let res: Response;
  try {
    res = await fetchImpl(`${baseUrl}/v1/keys`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_REMOTE_TIMEOUT_MS),
    });
  } catch (err) {
    io.stderr(
      `Failed to fetch trust keys from ${baseUrl}/v1/keys: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 2;
  }

  if (!res.ok) {
    io.stderr(`Keys endpoint ${baseUrl}/v1/keys returned HTTP ${res.status}.`);
    return 2;
  }

  let rawJson: unknown;
  try {
    rawJson = await res.json();
  } catch {
    io.stderr(`Keys endpoint ${baseUrl}/v1/keys returned non-JSON body.`);
    return 2;
  }

  let trustFile: ReturnType<typeof parseTrustFileV2>;
  try {
    trustFile = parseTrustFileV2(rawJson);
  } catch (err) {
    io.stderr(
      `Fetched trust file failed strict Trust File v2 validation: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const sigStatus = verifyTrustFileSignature(trustFile, pinnedRoots);
  if (sigStatus === 'fail') {
    io.stderr(
      `Refusing trust file from ${baseUrl}/v1/keys: Ed25519 trust root signature verification FAILED.`,
    );
    return 1;
  }
  if (sigStatus !== 'pass' && !allowUnpinned) {
    io.stderr(
      `Refusing unpinned trust file from ${baseUrl}/v1/keys (signature status: ${sigStatus}). Supply --trust-root <root.cose> or --allow-unpinned.`,
    );
    return 2;
  }

  const pretty = `${JSON.stringify(trustFile, null, 2)}\n`;
  if (outPath) {
    await fs.mkdir(dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, pretty, 'utf8');
    if (jsonOutput) {
      io.stdout(
        JSON.stringify(
          {
            saved: outPath,
            signature_status: sigStatus,
            keys: trustFile.keys.length,
            logs: trustFile.logs.length,
            issuers: trustFile.issuers.length,
            witnesses: trustFile.witness_policy.witnesses.length,
          },
          null,
          2,
        ),
      );
    } else {
      io.stdout(
        `Verified Trust File v2 (signature=${sigStatus}, keys=${trustFile.keys.length}, logs=${trustFile.logs.length}, witnesses=${trustFile.witness_policy.witnesses.length}) and wrote ${outPath}`,
      );
    }
    return 0;
  }

  io.stdout(pretty.trimEnd());
  return 0;
}
