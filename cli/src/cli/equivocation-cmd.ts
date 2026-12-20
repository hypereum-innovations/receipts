/**
 * `hvr equivocation` command implementation.
 *
 * Verifies two C2SP signed checkpoints (and an optional RFC 9162 consistency proof)
 * using `verifyEquivocation()` from `cli/src/core/equivocation.ts`.
 *
 * Exit codes:
 *   0 - CONSISTENT
 *   1 - EQUIVOCATION_PROVEN
 *   2 - INVALID_INPUT / usage error
 *   3 - CANNOT_CHECK, as in the Rust command
 */
import { promises as fs } from 'node:fs';
import { verifyEquivocation, type EquivocationReport } from '../core/equivocation.js';
import type { ConsistencyProof } from '../core/merkle.js';
import { decodeSignedNoteBytes } from '../core/strict.js';
import { resolveCliTrust } from './trust-loader.js';
import { DEFAULT_CLI_IO, hvrExitCodeOf, type CliIo } from './verify-cmd.js';

function decodeHash32(raw: string, index: number): Buffer {
  const s = raw.trim();
  const buf = s.includes('-') || s.includes('_') ? Buffer.from(s, 'base64url') : Buffer.from(s, 'base64');
  if (buf.length !== 32) {
    throw new Error(`consistency proof hash[${index}] must decode to 32 bytes (got ${buf.length})`);
  }
  return buf;
}

function parseConsistencyProofJson(raw: unknown): ConsistencyProof {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('consistency proof must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const firstSize = obj['firstSize'] ?? obj['first_size'];
  const secondSize = obj['secondSize'] ?? obj['second_size'];
  const hashes = obj['hashes'];
  if (typeof firstSize !== 'number' || !Number.isSafeInteger(firstSize) || firstSize < 0) {
    throw new Error('consistency proof requires non-negative safe integer firstSize / first_size');
  }
  if (typeof secondSize !== 'number' || !Number.isSafeInteger(secondSize) || secondSize < 0) {
    throw new Error('consistency proof requires non-negative safe integer secondSize / second_size');
  }
  if (!Array.isArray(hashes)) {
    throw new Error('consistency proof requires hashes array');
  }
  const decoded = hashes.map((h, i) => {
    if (typeof h !== 'string') throw new Error(`consistency proof hash[${i}] must be a string`);
    return decodeHash32(h, i);
  });
  return { firstSize, secondSize, hashes: decoded };
}

function formatEquivocationReport(report: EquivocationReport): string {
  const lines = [
    `VERDICT: ${report.verdict}`,
    `Equivocation proven: ${report.equivocation_proven ? 'YES' : 'NO'}`,
    ...(report.origin ? [`Origin: ${report.origin}`] : []),
    ...(report.checkpoint_a
      ? [
          `Checkpoint A: size=${report.checkpoint_a.tree_size} root=${report.checkpoint_a.root_hash}`,
        ]
      : []),
    ...(report.checkpoint_b
      ? [
          `Checkpoint B: size=${report.checkpoint_b.tree_size} root=${report.checkpoint_b.root_hash}`,
        ]
      : []),
    `Reason: ${report.reason}`,
  ];
  return lines.join('\n');
}

function parseEquivocationArgs(argv: readonly string[]): {
  readonly positionals: string[];
  readonly trustPath?: string;
  readonly trustRootPaths: string[];
  readonly proofPath?: string;
  readonly json: boolean;
  readonly allowUnpinned: boolean;
} {
  const positionals: string[] = [];
  let trustPath: string | undefined;
  const trustRootPaths: string[] = [];
  let proofPath: string | undefined;
  let json = false;
  let allowUnpinned = false;

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--trust' && argv[i + 1]) {
      trustPath = argv[i + 1];
      i += 1;
    } else if (a.startsWith('--trust=')) {
      trustPath = a.slice('--trust='.length);
    } else if (a === '--trust-root' && argv[i + 1]) {
      trustRootPaths.push(argv[i + 1]!);
      i += 1;
    } else if (a.startsWith('--trust-root=')) {
      trustRootPaths.push(a.slice('--trust-root='.length));
    } else if (a === '--proof' && argv[i + 1]) {
      proofPath = argv[i + 1];
      i += 1;
    } else if (a.startsWith('--proof=')) {
      proofPath = a.slice('--proof='.length);
    } else if (a === '--json') {
      json = true;
    } else if (a === '--allow-unpinned') {
      allowUnpinned = true;
    } else if (!a.startsWith('--')) {
      positionals.push(a);
    }
  }

  return {
    positionals,
    ...(trustPath ? { trustPath } : {}),
    trustRootPaths,
    ...(proofPath ? { proofPath } : {}),
    json,
    allowUnpinned,
  };
}

/**
 * Compares two signed notes and returns the exit code for their verdict.
 * `hvr equivocation <checkpoint-a.txt> <checkpoint-b.txt> --trust <keys.json>
 * [--proof <consistency.json>] [--trust-root <root.cose>] [--allow-unpinned] [--json]`
 */
export async function runEquivocationCommand(
  args: readonly string[],
  io: CliIo = DEFAULT_CLI_IO,
): Promise<number> {
  const parsed = parseEquivocationArgs(args);
  const [cpAPath, cpBPath] = parsed.positionals;

  if (!cpAPath || !cpBPath || !parsed.trustPath) {
    io.stderr(
      'usage: hvr equivocation <checkpoint-a.txt> <checkpoint-b.txt> --trust <keys.json> [--proof <consistency.json>] [--trust-root <root.cose>] [--allow-unpinned] [--json]',
    );
    return 2;
  }

  let checkpointA: string;
  let checkpointB: string;
  let consistencyProof: ConsistencyProof | undefined;
  let resolvedTrust: Awaited<ReturnType<typeof resolveCliTrust>>;

  try {
    checkpointA = decodeSignedNoteBytes(await fs.readFile(cpAPath), 'checkpoint A');
    checkpointB = decodeSignedNoteBytes(await fs.readFile(cpBPath), 'checkpoint B');
    if (parsed.proofPath) {
      const rawProof: unknown = JSON.parse(await fs.readFile(parsed.proofPath, 'utf8'));
      consistencyProof = parseConsistencyProofJson(rawProof);
    }
    resolvedTrust = await resolveCliTrust({
      trustFilePath: parsed.trustPath,
      trustRootPaths: parsed.trustRootPaths,
      allowUnpinned: parsed.allowUnpinned,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errReport: EquivocationReport = {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: null,
      checkpoint_b: null,
      reason: msg,
    };
    io.stdout(parsed.json ? JSON.stringify(errReport, null, 2) : formatEquivocationReport(errReport));
    return 2;
  }

  if (resolvedTrust.signatureInvalid) {
    const failReport: EquivocationReport = {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: null,
      checkpoint_b: null,
      reason: 'Trust file signature failed verification against pinned trust roots.',
    };
    io.stdout(parsed.json ? JSON.stringify(failReport, null, 2) : formatEquivocationReport(failReport));
    return 2;
  }

  if (resolvedTrust.unpinnedReason !== null) {
    const unpinnedReport: EquivocationReport = {
      verdict: 'CANNOT_CHECK',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: null,
      checkpoint_b: null,
      reason: resolvedTrust.unpinnedReason,
    };
    io.stdout(
      parsed.json ? JSON.stringify(unpinnedReport, null, 2) : formatEquivocationReport(unpinnedReport),
    );
    return hvrExitCodeOf(unpinnedReport.verdict);
  }

  const report = verifyEquivocation(checkpointA, checkpointB, resolvedTrust.trust, consistencyProof);
  io.stdout(parsed.json ? JSON.stringify(report, null, 2) : formatEquivocationReport(report));
  return hvrExitCodeOf(report.verdict);
}
