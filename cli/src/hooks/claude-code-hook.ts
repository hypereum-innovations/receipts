/**
 * Local agent hook handler for `PreToolUse` and `PostToolUse` stdin JSON events,
 * invoked via `hvr hook run claude-code` (configured by `hvr hook install claude-code`).
 *
 * The stdin JSON supplies `session_id`, `tool_use_id`, `tool_name`, `tool_input` and `tool_response`.
 * Each phase uses a fresh 256-bit random salt for its HMAC-SHA-256 commitment to canonical JSON.
 * PreToolUse commits to `tool_input` and PostToolUse to `tool_response`. The hook writes reveal
 * records to `~/.hivemind-receipts/salts/<id>.json` by default for local verification or reveal.
 * The file ID includes a phase suffix. On POSIX, the hook requests mode `0600`.
 * A separate .inflight record links the two phases.
 *
 * The request to the signer carries commitment hashes + structured tool metadata, including the tool
 * name and call ID and, when supplied, a session ID. It omits the raw input, output and reveal
 * salt fields. The signer may forward the metadata in the signed statement.
 *
 * When the daemon request fails or returns an error, `enforce` blocks a `PreToolUse` intent with
 * exit code `2`. In `observe`, the hook warns on stderr by default and returns exit code `0`.
 * A daemon in observe mode can accept a request without logging it. The two modes are independent.
 * Failure to submit an outcome cannot block a call that already ran.
 */
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { canonicalizeJson } from '../core/canonical-json.js';
import type { RiskTier, VerdictClass } from '../core/capsule.js';
import {
  sendDaemonRequest,
  type DaemonSignResponse,
  type DaemonTarget,
  type HookMode,
} from './daemon.js';

export interface ClaudeCodeHookInput {
  readonly hook_event_name?: 'PreToolUse' | 'PostToolUse' | string;
  readonly session_id?: string;
  readonly tool_use_id?: string;
  readonly tool_name: string;
  readonly tool_input?: unknown;
  readonly tool_response?: unknown;
  readonly is_error?: boolean;
}

export interface LocalSaltRecord {
  readonly call_id: string;
  readonly phase: 'intent' | 'outcome';
  readonly session_id: string | null;
  readonly tool_name: string;
  readonly field: 'tool_input' | 'tool_response';
  readonly commitment: string;
  readonly salt_b64u: string;
  readonly salt_commitment: string;
  readonly created_at: string;
}

export interface ClaudeCodeHookOptions {
  readonly daemon: DaemonTarget;
  readonly mode: HookMode;
  /** Directory for `0600` salt reveal files (default `~/.hivemind-receipts/salts`). */
  readonly saltsDir?: string;
  readonly riskTierForTool?: (toolName: string) => RiskTier;
  readonly warn?: (msg: string) => void;
  readonly timeoutMs?: number;
}

export interface ClaudeCodeHookResult {
  readonly exitCode: number;
  readonly decision: 'allow' | 'block';
  readonly callId: string;
  readonly phase: 'intent' | 'outcome';
  readonly status: 'logged' | 'spooled' | 'enforcement_failed' | 'unreceipted';
  readonly entryId: string | null;
  readonly verifyUrl: string | null;
  readonly saltFilePath: string;
  readonly reason?: string;
}

interface InflightCallState {
  readonly call_id: string;
  readonly request_digest: string;
  readonly intent_entry_id: string | null;
}

/**
 * Computes a local salted HMAC-SHA-256 commitment over canonical JSON bytes.
 * The HMAC input is the field name, a zero byte and the value in UTF-8. The result includes
 * the base64url salt for the hook's local reveal file (`0600` on POSIX) and its SHA-256 digest.
 */
export function computeLocalCommitment(
  field: 'tool_input' | 'tool_response',
  value: unknown,
  salt: Buffer = randomBytes(32),
): { readonly commitment: string; readonly saltB64u: string; readonly saltCommitment: string } {
  const canonical = canonicalizeJson(value === undefined ? null : value);
  const mac = createHmac('sha256', salt);
  mac.update(Buffer.from(field, 'utf8'));
  mac.update(Buffer.from([0]));
  mac.update(Buffer.from(canonical, 'utf8'));
  const commitment = `sha256:${mac.digest('hex')}`;
  const saltCommitment = `sha256:${createHash('sha256').update(salt).digest('hex')}`;
  return {
    commitment,
    saltB64u: salt.toString('base64url'),
    saltCommitment,
  };
}

/**
 * Locally verifies a revealed payload against a saved `LocalSaltRecord`.
 */
export function verifyLocalSaltRecord(record: LocalSaltRecord, revealedValue: unknown): boolean {
  const salt = Buffer.from(record.salt_b64u, 'base64url');
  if (salt.length !== 32) return false;
  const expectedSaltCommit = `sha256:${createHash('sha256').update(salt).digest('hex')}`;
  if (expectedSaltCommit !== record.salt_commitment) return false;
  const recomputed = computeLocalCommitment(record.field, revealedValue, salt).commitment;
  const a = Buffer.from(recomputed, 'utf8');
  const b = Buffer.from(record.commitment, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function defaultSaltsDir(): string {
  return join(homedir(), '.hivemind-receipts', 'salts');
}

function writeSecureJson(filePath: string, data: unknown): void {
  mkdirSync(join(filePath, '..'), { recursive: true, mode: 0o700 });
  writeFileSync(filePath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    chmodSync(filePath, 0o600);
  }
}

function safeFileSegment(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 96);
}

function inflightKey(sessionId: string | undefined, toolUseId: string | undefined, toolName: string): string {
  if (toolUseId && toolUseId.trim().length > 0) {
    return createHash('sha256').update(`use:${toolUseId.trim()}`).digest('hex').slice(0, 32);
  }
  return createHash('sha256')
    .update(`sess:${sessionId ?? 'default'}\0${toolName}`)
    .digest('hex')
    .slice(0, 32);
}

/** Risk tier inferred from a local CLI tool's name. Unrecognized names default to write. */
export function defaultLocalToolRiskTier(toolName: string): RiskTier {
  const lower = toolName.toLowerCase();
  if (
    lower === 'read' ||
    lower === 'glob' ||
    lower === 'grep' ||
    lower === 'ls' ||
    lower === 'search' ||
    lower.startsWith('read_') ||
    lower.startsWith('get_') ||
    lower.startsWith('list_')
  ) {
    return 'read';
  }
  if (lower.includes('delete') || lower.includes('remove') || lower.includes('drop')) {
    return 'destructive';
  }
  if (lower.includes('webfetch') || lower.includes('websearch') || lower.includes('send')) {
    return 'external_communication';
  }
  return 'write';
}

function inferPhase(input: ClaudeCodeHookInput): 'intent' | 'outcome' {
  if (input.hook_event_name === 'PostToolUse') return 'outcome';
  if (input.hook_event_name === 'PreToolUse') return 'intent';
  return input.tool_response !== undefined ? 'outcome' : 'intent';
}

/**
 * Processes one `PreToolUse` or `PostToolUse` hook event. Commits locally, saves a `0600` salt
 * file on POSIX and sends commitments and metadata to the signer. The result records both the
 * enforcement decision and whether the daemon logged the event.
 */
export async function handleClaudeCodeHookEvent(
  input: ClaudeCodeHookInput,
  options: ClaudeCodeHookOptions,
): Promise<ClaudeCodeHookResult> {
  const saltsDir = options.saltsDir ?? defaultSaltsDir();
  const inflightDir = join(saltsDir, '.inflight');
  const phase = inferPhase(input);
  const key = inflightKey(input.session_id, input.tool_use_id, input.tool_name);
  const inflightPath = join(inflightDir, `${key}.json`);
  const riskTier = options.riskTierForTool
    ? options.riskTierForTool(input.tool_name)
    : defaultLocalToolRiskTier(input.tool_name);
  const warn =
    options.warn ??
    ((msg: string) => {
      process.stderr.write(`${msg}\n`);
    });

  if (phase === 'intent') {
    const callId =
      input.tool_use_id && /^[A-Za-z0-9_.:-]{1,128}$/.test(input.tool_use_id)
        ? input.tool_use_id
        : randomUUID();
    const committed = computeLocalCommitment('tool_input', input.tool_input ?? {});
    const saltFilePath = join(saltsDir, `${safeFileSegment(callId)}-intent.json`);
    const saltRecord: LocalSaltRecord = {
      call_id: callId,
      phase: 'intent',
      session_id: input.session_id ?? null,
      tool_name: input.tool_name,
      field: 'tool_input',
      commitment: committed.commitment,
      salt_b64u: committed.saltB64u,
      salt_commitment: committed.saltCommitment,
      created_at: new Date().toISOString(),
    };
    writeSecureJson(saltFilePath, saltRecord);

    let daemonRes: { readonly status: number; readonly data: DaemonSignResponse };
    try {
      daemonRes = await sendDaemonRequest<DaemonSignResponse>(
        options.daemon,
        'POST',
        '/sign-intent',
        {
          call_id: callId,
          ...(input.session_id ? { session_id: input.session_id } : {}),
          agent: 'local-hook',
          platform: 'claude-code',
          tool_name: input.tool_name,
          risk_tier: riskTier,
          request_digest: committed.commitment,
          salt_commitment: committed.saltCommitment,
        },
        options.timeoutMs ?? 5_000,
      );
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'daemon_unreachable';
      if (options.mode === 'enforce') {
        return {
          exitCode: 2,
          decision: 'block',
          callId,
          phase: 'intent',
          status: 'enforcement_failed',
          entryId: null,
          verifyUrl: null,
          saltFilePath,
          reason: `Receipt enforcement failed: ${reason}`,
        };
      }
      warn(`[hivemind-receipts] observe warning (intent unreceipted): ${reason}`);
      const inflight: InflightCallState = {
        call_id: callId,
        request_digest: committed.commitment,
        intent_entry_id: null,
      };
      writeSecureJson(inflightPath, inflight);
      return {
        exitCode: 0,
        decision: 'allow',
        callId,
        phase: 'intent',
        status: 'unreceipted',
        entryId: null,
        verifyUrl: null,
        saltFilePath,
        reason,
      };
    }

    const ok = daemonRes.status >= 200 && daemonRes.status < 300 && daemonRes.data.ok;
    if (!ok) {
      const reason = daemonRes.data.error ?? `daemon_http_${daemonRes.status}`;
      if (options.mode === 'enforce') {
        return {
          exitCode: 2,
          decision: 'block',
          callId,
          phase: 'intent',
          status: 'enforcement_failed',
          entryId: null,
          verifyUrl: null,
          saltFilePath,
          reason: `Receipt enforcement failed: ${reason}`,
        };
      }
      warn(`[hivemind-receipts] observe warning (intent unreceipted): ${reason}`);
      writeSecureJson(inflightPath, {
        call_id: callId,
        request_digest: committed.commitment,
        intent_entry_id: null,
      } satisfies InflightCallState);
      return {
        exitCode: 0,
        decision: 'allow',
        callId,
        phase: 'intent',
        status: 'unreceipted',
        entryId: null,
        verifyUrl: null,
        saltFilePath,
        reason,
      };
    }

    writeSecureJson(inflightPath, {
      call_id: callId,
      request_digest: committed.commitment,
      intent_entry_id: daemonRes.data.entry_id,
    } satisfies InflightCallState);

    return {
      exitCode: 0,
      decision: 'allow',
      callId,
      phase: 'intent',
      status: daemonRes.data.status,
      entryId: daemonRes.data.entry_id,
      verifyUrl: daemonRes.data.verify_url,
      saltFilePath,
    };
  }

  // A PostToolUse event can arrive without a matching intent, so both lookups have fallbacks.
  let inflight: InflightCallState | null = null;
  if (existsSync(inflightPath)) {
    try {
      inflight = JSON.parse(readFileSync(inflightPath, 'utf8')) as InflightCallState;
      unlinkSync(inflightPath);
    } catch {
      inflight = null;
    }
  }

  const callId =
    inflight?.call_id ??
    (input.tool_use_id && /^[A-Za-z0-9_.:-]{1,128}$/.test(input.tool_use_id)
      ? input.tool_use_id
      : randomUUID());
  const requestDigest =
    inflight?.request_digest ??
    computeLocalCommitment('tool_input', input.tool_input ?? {}).commitment;
  const responseCommit = computeLocalCommitment('tool_response', input.tool_response ?? null);
  const saltFilePath = join(saltsDir, `${safeFileSegment(callId)}-outcome.json`);
  const saltRecord: LocalSaltRecord = {
    call_id: callId,
    phase: 'outcome',
    session_id: input.session_id ?? null,
    tool_name: input.tool_name,
    field: 'tool_response',
    commitment: responseCommit.commitment,
    salt_b64u: responseCommit.saltB64u,
    salt_commitment: responseCommit.saltCommitment,
    created_at: new Date().toISOString(),
  };
  writeSecureJson(saltFilePath, saltRecord);

  const verdict: VerdictClass = input.is_error === true ? 'errored' : 'executed';

  try {
    const daemonRes = await sendDaemonRequest<DaemonSignResponse>(
      options.daemon,
      'POST',
      '/sign-outcome',
      {
        call_id: callId,
        ...(inflight?.intent_entry_id ? { intent_entry_id: inflight.intent_entry_id } : {}),
        ...(input.session_id ? { session_id: input.session_id } : {}),
        agent: 'local-hook',
        platform: 'claude-code',
        tool_name: input.tool_name,
        risk_tier: riskTier,
        verdict_class: verdict,
        request_digest: requestDigest,
        response_digest: responseCommit.commitment,
        salt_commitment: responseCommit.saltCommitment,
      },
      options.timeoutMs ?? 5_000,
    );
    const ok = daemonRes.status >= 200 && daemonRes.status < 300 && daemonRes.data.ok;
    if (!ok) {
      const reason = daemonRes.data.error ?? `daemon_http_${daemonRes.status}`;
      warn(`[hivemind-receipts] outcome receipt warning: ${reason}`);
      return {
        exitCode: 0,
        decision: 'allow',
        callId,
        phase: 'outcome',
        status: daemonRes.data.status,
        entryId: daemonRes.data.entry_id,
        verifyUrl: daemonRes.data.verify_url,
        saltFilePath,
        reason,
      };
    }
    return {
      exitCode: 0,
      decision: 'allow',
      callId,
      phase: 'outcome',
      status: daemonRes.data.status,
      entryId: daemonRes.data.entry_id,
      verifyUrl: daemonRes.data.verify_url,
      saltFilePath,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'daemon_unreachable';
    warn(`[hivemind-receipts] outcome receipt warning: ${reason}`);
    return {
      exitCode: 0,
      decision: 'allow',
      callId,
      phase: 'outcome',
      status: 'unreceipted',
      entryId: null,
      verifyUrl: null,
      saltFilePath,
      reason,
    };
  }
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string, 'utf8'));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseCliArgs(argv: readonly string[]): { mode: HookMode; socketPath?: string; daemonUrl?: string } {
  let mode: HookMode =
    (process.env['RECEIPTS_HOOK_MODE']?.trim().toLowerCase() === 'enforce' ? 'enforce' : 'observe');
  let socketPath = process.env['RECEIPTS_DAEMON_SOCKET']?.trim();
  let daemonUrl = process.env['RECEIPTS_DAEMON_URL']?.trim();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--mode' && argv[i + 1]) {
      mode = argv[i + 1] === 'enforce' ? 'enforce' : 'observe';
      i += 1;
    } else if (arg === '--socket' && argv[i + 1]) {
      socketPath = argv[i + 1];
      i += 1;
    } else if (arg === '--url' && argv[i + 1]) {
      daemonUrl = argv[i + 1];
      i += 1;
    }
  }
  return { mode, ...(socketPath ? { socketPath } : {}), ...(daemonUrl ? { daemonUrl } : {}) };
}

export async function runClaudeCodeHookCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cli = parseCliArgs(argv);
  const raw = await readStdinText();
  let input: ClaudeCodeHookInput;
  try {
    input = JSON.parse(raw) as ClaudeCodeHookInput;
  } catch {
    process.stderr.write('[hivemind-receipts] hook received invalid JSON on stdin.\n');
    return cli.mode === 'enforce' ? 2 : 0;
  }

  const baseDir = process.env['HIVEMIND_RECEIPTS_DIR']?.trim() || join(homedir(), '.hivemind-receipts');
  const token = process.env['RECEIPTS_DAEMON_TOKEN']?.trim();
  const daemon: DaemonTarget = cli.daemonUrl
    ? { kind: 'http', url: cli.daemonUrl, ...(token ? { token } : {}) }
    : {
        kind: 'unix',
        socketPath: cli.socketPath ?? join(baseDir, 'signer.sock'),
        ...(token ? { token } : {}),
      };

  const result = await handleClaudeCodeHookEvent(input, {
    daemon,
    mode: cli.mode,
    saltsDir: join(baseDir, 'salts'),
  });

  if (result.decision === 'block') {
    process.stderr.write(`${result.reason ?? 'Receipt enforcement failed'}\n`);
    process.stdout.write(
      `${JSON.stringify({ decision: 'block', reason: result.reason ?? 'Receipt enforcement failed' })}\n`,
    );
  }
  return result.exitCode;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  void runClaudeCodeHookCli().then((code) => {
    process.exitCode = code;
  });
}
