/**
 * Local agent hook handler for Cursor hook events, invoked via `hvr hook run cursor`
 * (configured by `hvr hook install cursor`). The `beforeShellExecution` and `beforeMCPExecution`
 * events request intent receipts. The `afterShellExecution` and `afterMCPExecution` events request
 * outcome receipts.
 *
 * Uses the same local-salt HMAC-SHA-256 commitment protocol and signer daemon as
 * `claude-code-hook.ts`. The hook sends commitments for commands, working directories, tool
 * arguments and outputs. The request omits those plaintext fields and the reveal salt. The
 * signer receives metadata including the tool name, call ID and, when present, the session ID.
 * An outcome may also carry a duration and an intent reference.
 */
import { createHash, randomUUID } from 'node:crypto';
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
import type { RiskTier, VerdictClass } from '../core/capsule.js';
import {
  computeLocalCommitment,
  defaultLocalToolRiskTier,
  type LocalSaltRecord,
} from './claude-code-hook.js';
import {
  sendDaemonRequest,
  type DaemonSignResponse,
  type DaemonTarget,
  type HookMode,
} from './daemon.js';

export type CursorHookEventName =
  | 'beforeShellExecution'
  | 'afterShellExecution'
  | 'beforeMCPExecution'
  | 'afterMCPExecution';

export interface CursorHookInput {
  readonly hook_event_name: CursorHookEventName | string;
  readonly conversation_id?: string;
  readonly generation_id?: string;
  readonly tool_call_id?: string;
  /** Shell command committed locally together with the working directory. */
  readonly command?: string;
  /** Working directory in the local shell commitment, or null if omitted. */
  readonly cwd?: string;
  /** MCP tool name for beforeMCPExecution / afterMCPExecution. */
  readonly tool_name?: string;
  /** MCP tool arguments committed locally as the request value. */
  readonly tool_input?: unknown;
  /** MCP outcome committed locally. Falls back to output. Shell outcomes use exit_code and output. */
  readonly result_json?: unknown;
  readonly output?: unknown;
  readonly exit_code?: number;
  readonly duration_ms?: number;
}

export interface CursorHookOptions {
  readonly daemon: DaemonTarget;
  readonly mode: HookMode;
  readonly saltsDir?: string;
  readonly riskTierForTool?: (toolName: string) => RiskTier;
  readonly warn?: (msg: string) => void;
  readonly timeoutMs?: number;
}

export interface CursorHookResult {
  readonly exitCode: number;
  readonly permission: 'allow' | 'deny';
  readonly userMessage?: string;
  readonly agentMessage?: string;
  readonly callId: string;
  readonly phase: 'intent' | 'outcome';
  readonly status: 'logged' | 'spooled' | 'enforcement_failed' | 'unreceipted';
  readonly entryId: string | null;
  readonly verifyUrl: string | null;
  readonly saltFilePath: string;
}

interface CursorInflightState {
  readonly call_id: string;
  readonly request_digest: string;
  readonly intent_entry_id: string | null;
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

function cursorInflightKey(input: CursorHookInput, toolName: string): string {
  if (input.tool_call_id && input.tool_call_id.trim().length > 0) {
    return createHash('sha256').update(`cursor-call:${input.tool_call_id.trim()}`).digest('hex').slice(0, 32);
  }
  const kind = input.hook_event_name.includes('Shell') ? 'shell' : 'mcp';
  const scope = input.generation_id ?? input.conversation_id ?? 'default';
  return createHash('sha256').update(`cursor:${scope}\0${kind}\0${toolName}`).digest('hex').slice(0, 32);
}

function resolveCursorPhaseAndTool(input: CursorHookInput): {
  readonly phase: 'intent' | 'outcome';
  readonly isShell: boolean;
  readonly toolName: string;
} {
  const ev = input.hook_event_name;
  const isShell = ev === 'beforeShellExecution' || ev === 'afterShellExecution';
  const phase: 'intent' | 'outcome' =
    ev === 'beforeShellExecution' || ev === 'beforeMCPExecution' ? 'intent' : 'outcome';
  const toolName = isShell ? 'shell_execution' : (input.tool_name?.trim() || 'mcp_tool');
  return { phase, isShell, toolName };
}

/**
 * Processes one Cursor hook event (`beforeShellExecution`, `afterShellExecution`,
 * `beforeMCPExecution`, `afterMCPExecution`) using local-salt commitments and the signer daemon.
 */
export async function handleCursorHookEvent(
  input: CursorHookInput,
  options: CursorHookOptions,
): Promise<CursorHookResult> {
  const saltsDir = options.saltsDir ?? join(homedir(), '.hivemind-receipts', 'salts');
  const inflightDir = join(saltsDir, '.inflight');
  const { phase, isShell, toolName } = resolveCursorPhaseAndTool(input);
  const key = cursorInflightKey(input, toolName);
  const inflightPath = join(inflightDir, `${key}.json`);
  const riskTier: RiskTier = options.riskTierForTool
    ? options.riskTierForTool(toolName)
    : isShell
      ? 'write'
      : defaultLocalToolRiskTier(toolName);
  const sessionId = input.conversation_id ?? input.generation_id;
  const warn =
    options.warn ??
    ((msg: string) => {
      process.stderr.write(`${msg}\n`);
    });

  if (phase === 'intent') {
    const callId =
      input.tool_call_id && /^[A-Za-z0-9_.:-]{1,128}$/.test(input.tool_call_id)
        ? input.tool_call_id
        : randomUUID();
    const rawIntentPayload = isShell
      ? { command: input.command ?? '', cwd: input.cwd ?? null }
      : (input.tool_input ?? {});
    const committed = computeLocalCommitment('tool_input', rawIntentPayload);
    const saltFilePath = join(saltsDir, `${safeFileSegment(callId)}-cursor-intent.json`);
    const saltRecord: LocalSaltRecord = {
      call_id: callId,
      phase: 'intent',
      session_id: sessionId ?? null,
      tool_name: toolName,
      field: 'tool_input',
      commitment: committed.commitment,
      salt_b64u: committed.saltB64u,
      salt_commitment: committed.saltCommitment,
      created_at: new Date().toISOString(),
    };
    writeSecureJson(saltFilePath, saltRecord);

    try {
      const daemonRes = await sendDaemonRequest<DaemonSignResponse>(
        options.daemon,
        'POST',
        '/sign-intent',
        {
          call_id: callId,
          ...(sessionId ? { session_id: sessionId } : {}),
          agent: 'cursor-hook',
          platform: 'cursor',
          tool_name: toolName,
          risk_tier: riskTier,
          request_digest: committed.commitment,
          salt_commitment: committed.saltCommitment,
        },
        options.timeoutMs ?? 5_000,
      );
      const ok = daemonRes.status >= 200 && daemonRes.status < 300 && daemonRes.data.ok;
      if (!ok) {
        const reason = daemonRes.data.error ?? `daemon_http_${daemonRes.status}`;
        if (options.mode === 'enforce') {
          return {
            exitCode: 2,
            permission: 'deny',
            userMessage: `Receipt enforcement failed: ${reason}`,
            agentMessage: 'Blocked by Hivemind Receipts enforce policy: intent could not be logged.',
            callId,
            phase: 'intent',
            status: 'enforcement_failed',
            entryId: null,
            verifyUrl: null,
            saltFilePath,
          };
        }
        warn(`[hivemind-receipts] cursor observe warning (intent unreceipted): ${reason}`);
        writeSecureJson(inflightPath, {
          call_id: callId,
          request_digest: committed.commitment,
          intent_entry_id: null,
        } satisfies CursorInflightState);
        return {
          exitCode: 0,
          permission: 'allow',
          callId,
          phase: 'intent',
          status: 'unreceipted',
          entryId: null,
          verifyUrl: null,
          saltFilePath,
        };
      }

      writeSecureJson(inflightPath, {
        call_id: callId,
        request_digest: committed.commitment,
        intent_entry_id: daemonRes.data.entry_id,
      } satisfies CursorInflightState);
      return {
        exitCode: 0,
        permission: 'allow',
        callId,
        phase: 'intent',
        status: daemonRes.data.status,
        entryId: daemonRes.data.entry_id,
        verifyUrl: daemonRes.data.verify_url,
        saltFilePath,
      };
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'daemon_unreachable';
      if (options.mode === 'enforce') {
        return {
          exitCode: 2,
          permission: 'deny',
          userMessage: `Receipt enforcement failed: ${reason}`,
          agentMessage: 'Blocked by Hivemind Receipts enforce policy: local signer daemon unreachable.',
          callId,
          phase: 'intent',
          status: 'enforcement_failed',
          entryId: null,
          verifyUrl: null,
          saltFilePath,
        };
      }
      warn(`[hivemind-receipts] cursor observe warning (intent unreceipted): ${reason}`);
      writeSecureJson(inflightPath, {
        call_id: callId,
        request_digest: committed.commitment,
        intent_entry_id: null,
      } satisfies CursorInflightState);
      return {
        exitCode: 0,
        permission: 'allow',
        callId,
        phase: 'intent',
        status: 'unreceipted',
        entryId: null,
        verifyUrl: null,
        saltFilePath,
      };
    }
  }

  // afterShellExecution and afterMCPExecution can arrive without a matching intent.
  let inflight: CursorInflightState | null = null;
  if (existsSync(inflightPath)) {
    try {
      inflight = JSON.parse(readFileSync(inflightPath, 'utf8')) as CursorInflightState;
      unlinkSync(inflightPath);
    } catch {
      inflight = null;
    }
  }

  const callId =
    inflight?.call_id ??
    (input.tool_call_id && /^[A-Za-z0-9_.:-]{1,128}$/.test(input.tool_call_id)
      ? input.tool_call_id
      : randomUUID());
  const rawIntentFallback = isShell
    ? { command: input.command ?? '', cwd: input.cwd ?? null }
    : (input.tool_input ?? {});
  const requestDigest =
    inflight?.request_digest ?? computeLocalCommitment('tool_input', rawIntentFallback).commitment;
  const rawOutcomePayload = isShell
    ? { exit_code: input.exit_code ?? null, output: input.output ?? null }
    : (input.result_json ?? input.output ?? null);
  const responseCommit = computeLocalCommitment('tool_response', rawOutcomePayload);
  const saltFilePath = join(saltsDir, `${safeFileSegment(callId)}-cursor-outcome.json`);
  const saltRecord: LocalSaltRecord = {
    call_id: callId,
    phase: 'outcome',
    session_id: sessionId ?? null,
    tool_name: toolName,
    field: 'tool_response',
    commitment: responseCommit.commitment,
    salt_b64u: responseCommit.saltB64u,
    salt_commitment: responseCommit.saltCommitment,
    created_at: new Date().toISOString(),
  };
  writeSecureJson(saltFilePath, saltRecord);

  const verdict: VerdictClass =
    typeof input.exit_code === 'number' && input.exit_code !== 0 ? 'errored' : 'executed';

  try {
    const daemonRes = await sendDaemonRequest<DaemonSignResponse>(
      options.daemon,
      'POST',
      '/sign-outcome',
      {
        call_id: callId,
        ...(inflight?.intent_entry_id ? { intent_entry_id: inflight.intent_entry_id } : {}),
        ...(sessionId ? { session_id: sessionId } : {}),
        agent: 'cursor-hook',
        platform: 'cursor',
        tool_name: toolName,
        risk_tier: riskTier,
        verdict_class: verdict,
        request_digest: requestDigest,
        response_digest: responseCommit.commitment,
        salt_commitment: responseCommit.saltCommitment,
        ...(typeof input.duration_ms === 'number' &&
        Number.isSafeInteger(input.duration_ms) &&
        input.duration_ms >= 0
          ? { execution_ms: input.duration_ms }
          : {}),
      },
      options.timeoutMs ?? 5_000,
    );
    const ok = daemonRes.status >= 200 && daemonRes.status < 300 && daemonRes.data.ok;
    if (!ok) {
      warn(`[hivemind-receipts] cursor outcome receipt warning: ${daemonRes.data.error ?? daemonRes.status}`);
    }
    return {
      exitCode: 0,
      permission: 'allow',
      callId,
      phase: 'outcome',
      status: daemonRes.data.status,
      entryId: daemonRes.data.entry_id,
      verifyUrl: daemonRes.data.verify_url,
      saltFilePath,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'daemon_unreachable';
    warn(`[hivemind-receipts] cursor outcome receipt warning: ${reason}`);
    return {
      exitCode: 0,
      permission: 'allow',
      callId,
      phase: 'outcome',
      status: 'unreceipted',
      entryId: null,
      verifyUrl: null,
      saltFilePath,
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
    process.env['RECEIPTS_HOOK_MODE']?.trim().toLowerCase() === 'enforce' ? 'enforce' : 'observe';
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

export async function runCursorHookCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cli = parseCliArgs(argv);
  const raw = await readStdinText();
  let input: CursorHookInput;
  try {
    input = JSON.parse(raw) as CursorHookInput;
  } catch {
    process.stderr.write('[hivemind-receipts] cursor hook received invalid JSON on stdin.\n');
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

  const result = await handleCursorHookEvent(input, {
    daemon,
    mode: cli.mode,
    saltsDir: join(baseDir, 'salts'),
  });

  if (result.phase === 'intent') {
    process.stdout.write(
      `${JSON.stringify({
        permission: result.permission,
        ...(result.userMessage ? { userMessage: result.userMessage } : {}),
        ...(result.agentMessage ? { agentMessage: result.agentMessage } : {}),
      })}\n`,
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
  void runCursorHookCli().then((code) => {
    process.exitCode = code;
  });
}
