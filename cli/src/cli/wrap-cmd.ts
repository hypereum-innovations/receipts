/**
 * `hvr wrap -- <command> [args...]` - local stdio MCP proxy wrapper.
 *
 * Launches a child stdio MCP server and proxies newline-delimited JSON-RPC 2.0 messages
 * between parent stdin/stdout and the child. For intercepted `tools/call` requests it computes
 * canonical hashes (SHA-256 + local salted commitments) over tool arguments (intent) and observed
 * tool results (outcome). The child receives the arguments and the client receives the result.
 * The receipt fields carry hashes, commitments and metadata such as the tool name and request ID.
 * The wrapper omits plaintext arguments, outputs and salts from those fields. Unsalted
 * SHA-256 digests in extensions still permit comparison with guessed inputs or results.
 *
 * The CLI signs COSE_Sign1 `intent` and chained `outcome` capsules with an Ed25519 key.
 * It can send statements to `RECEIPTS_ENDPOINT` (`POST /v1/entries`), write binary `.hvr`
 * bundles locally (`--out-dir`, `0700` for new directories and `0600` for files), or do both.
 * With `--enforce`, a reported intent emission failure returns JSON-RPC error `-32001`
 * immediately without forwarding that intercepted request to the child.
 */
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import { encodeBundle } from '../core/bundle.js';
import { canonicalizeJson } from '../core/canonical-json.js';
import {
  buildCapsule,
  buildIntentCapsule,
  buildOutcomeCapsule,
  saltedCommitment,
  type Capsule,
  type VerdictClass,
} from '../core/capsule.js';
import { CONTENT_TYPE_CAPSULE, coseSign1 } from '../core/cose.js';
import type { ReceiptSigner } from '../core/keys.js';
import { defaultLocalToolRiskTier } from '../hooks/claude-code-hook.js';
import { loadOrCreateLocalKey } from '../hooks/daemon.js';

const JSONRPC_VERSION = '2.0';
const JSONRPC_INTERNAL_ERROR = -32603;
const RECEIPT_ENFORCEMENT_ERROR_CODE = -32001;
const RECEIPT_ENFORCEMENT_ERROR_MESSAGE =
  'Receipt enforcement failed: intent could not be logged';
const ENTRY_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

type JsonObject = Record<string, unknown>;
type JsonRpcId = string | number;

function isJsonObject(v: unknown): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export interface WrapReceiptSubmitInput {
  readonly phase: 'intent' | 'outcome';
  readonly statement: Buffer;
  readonly capsule: Capsule;
  readonly intentReceiptId?: string | null;
}

export type WrapReceiptSubmitResult =
  | { readonly ok: true; readonly entryId: string }
  | { readonly ok: false; readonly reason: string };

export interface WrapReceiptsClient {
  submit(input: WrapReceiptSubmitInput): Promise<WrapReceiptSubmitResult>;
}

function createHttpWrapClient(
  baseUrl: string,
  apiKey: string | undefined,
  fetchImpl: typeof fetch,
): WrapReceiptsClient {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  return {
    async submit(input: WrapReceiptSubmitInput): Promise<WrapReceiptSubmitResult> {
      if (!apiKey) {
        return { ok: false, reason: 'receipts_api_missing_write_key' };
      }
      const headers: Record<string, string> = {
        authorization: `Bearer ${apiKey}`,
        'content-type': 'application/cose',
        'x-hivemind-receipt-phase': input.phase,
      };
      if (input.intentReceiptId) {
        headers['x-hivemind-intent-receipt-id'] = input.intentReceiptId;
      }
      let res: Response;
      try {
        res = await fetchImpl(`${cleanBase}/v1/entries`, {
          method: 'POST',
          headers,
          body: new Uint8Array(input.statement),
          redirect: 'error',
          signal: AbortSignal.timeout(10_000),
        });
      } catch (err) {
        const name = err instanceof Error ? err.name : 'network_error';
        return { ok: false, reason: `receipts_api_unreachable:${name}` };
      }
      let parsed: unknown = null;
      try {
        parsed = await res.json();
      } catch {
        parsed = null;
      }
      if (res.status === 202 || res.status === 200) {
        const rawId =
          isJsonObject(parsed) && typeof parsed['entry_id'] === 'string'
            ? parsed['entry_id']
            : isJsonObject(parsed) && typeof parsed['receipt_id'] === 'string'
              ? parsed['receipt_id']
              : null;
        if (rawId !== null && ENTRY_ID_RE.test(rawId)) {
          return { ok: true, entryId: rawId };
        }
        return { ok: false, reason: `receipts_api_${res.status}_missing_entry_id` };
      }
      const code =
        isJsonObject(parsed) && typeof parsed['error'] === 'string' && /^[a-z0-9_]{1,64}$/i.test(parsed['error'])
          ? parsed['error']
          : 'rejected';
      return { ok: false, reason: `receipts_api_${res.status}_${code}` };
    },
  };
}

export interface StdioMcpWrapperOptions {
  readonly clientIn: Readable;
  readonly clientOut: Writable;
  readonly childIn: Writable;
  readonly childOut: Readable;
  readonly signer: ReceiptSigner;
  readonly issuer: string;
  readonly enforce: boolean;
  readonly endpoint?: string;
  readonly apiKey?: string;
  readonly outDir?: string;
  readonly receiptsClient?: WrapReceiptsClient;
  readonly fetchImpl?: typeof fetch;
  readonly stderr?: (msg: string) => void;
  readonly now?: () => Date;
}

export interface WrapReceiptEmitResult {
  readonly ok: boolean;
  readonly entryId: string | null;
  readonly bundlePath: string | null;
  readonly reason?: string;
}

interface PendingToolCall {
  readonly rpcId: JsonRpcId;
  readonly toolName: string;
  readonly argsCommitment: string;
  readonly requestSha256: string;
  readonly intentCapsule: Capsule;
  readonly intentEntryId: string | null;
  readonly intentBundlePath: string | null;
}

function isRpcId(v: unknown): v is JsonRpcId {
  return typeof v === 'string' || (typeof v === 'number' && Number.isSafeInteger(v));
}

function canonicalSha256(value: unknown): string {
  const canonical = canonicalizeJson(value === undefined ? null : value);
  return `sha256:${createHash('sha256').update(canonical, 'utf8').digest('hex')}`;
}

function safeFilePart(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 64);
}

/**
 * Runs the `hvr wrap` stdio MCP proxy on caller-supplied streams. It returns counts of intercepted
 * and blocked calls, so tests can exercise the loop without starting a child process.
 */
export async function runStdioMcpWrapper(
  options: StdioMcpWrapperOptions,
): Promise<{ readonly interceptedCalls: number; readonly blockedCalls: number }> {
  const stderr = options.stderr ?? ((m: string) => { process.stderr.write(`${m}\n`); });
  const nowFn = options.now ?? (() => new Date());
  const outDir = options.outDir;

  const client: WrapReceiptsClient | null =
    options.receiptsClient ??
    (options.endpoint
      ? createHttpWrapClient(options.endpoint, options.apiKey, options.fetchImpl ?? fetch)
      : null);

  let seq = 0;
  let interceptedCalls = 0;
  let blockedCalls = 0;
  // JSON-RPC keeps numeric and string identifiers distinct, including 1 and "1".
  const pending = new Map<JsonRpcId, PendingToolCall>();

  async function emitReceipt(
    phase: 'intent' | 'outcome',
    capsule: Capsule,
    capsuleBytes: Buffer,
    intentEntryId: string | null,
    at: Date,
  ): Promise<WrapReceiptEmitResult> {
    let statement: Buffer;
    try {
      statement = await coseSign1(options.signer, capsuleBytes, {
        contentType: CONTENT_TYPE_CAPSULE,
        cwt: {
          iss: options.issuer,
          sub: capsule.capsule_id,
          iat: Math.floor(at.getTime() / 1000),
        },
      });
    } catch (err) {
      return {
        ok: false,
        entryId: null,
        bundlePath: null,
        reason: `signing_failed:${err instanceof Error ? err.name : 'error'}`,
      };
    }

    let bundlePath: string | null = null;
    if (outDir) {
      try {
        mkdirSync(outDir, { recursive: true, mode: 0o700 });
        seq += 1;
        const bundleBytes = encodeBundle({
          statement,
          shardCheckpoint: null,
          anchorInclusion: null,
          anchorCheckpoint: null,
          anchorConsistency: [],
          timestampToken: null,
        });
        const fileName = `${String(seq).padStart(4, '0')}-${phase}-${safeFilePart(capsule.capsule_id)}.hvr`;
        bundlePath = join(outDir, fileName);
        writeFileSync(bundlePath, bundleBytes, { mode: 0o600 });
        if (process.platform !== 'win32') chmodSync(bundlePath, 0o600);
      } catch (err) {
        return {
          ok: false,
          entryId: null,
          bundlePath: null,
          reason: `local_write_failed:${err instanceof Error ? err.message : 'io_error'}`,
        };
      }
    }

    if (client) {
      const submitted = await client.submit({
        phase,
        statement,
        capsule,
        intentReceiptId: intentEntryId,
      });
      if (!submitted.ok) {
        return {
          ok: false,
          entryId: null,
          bundlePath,
          reason: submitted.reason,
        };
      }
      return { ok: true, entryId: submitted.entryId, bundlePath };
    }

    if (bundlePath !== null) {
      return { ok: true, entryId: null, bundlePath };
    }

    return { ok: false, entryId: null, bundlePath: null, reason: 'no_receipt_sink_configured' };
  }

  async function handleClientLine(rawLine: string): Promise<void> {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      options.childIn.write(`${rawLine}\n`);
      return;
    }

    if (
      !isJsonObject(parsed) ||
      parsed['method'] !== 'tools/call' ||
      !isRpcId(parsed['id']) ||
      !isJsonObject(parsed['params']) ||
      typeof parsed['params']['name'] !== 'string' ||
      parsed['params']['name'].length === 0
    ) {
      options.childIn.write(`${rawLine}\n`);
      return;
    }

    interceptedCalls += 1;
    const rpcId = parsed['id'];
    const params = parsed['params'];
    const toolName = params['name'] as string;
    const toolArgs: JsonObject = isJsonObject(params['arguments']) ? params['arguments'] : {};
    const riskTier = defaultLocalToolRiskTier(toolName);
    const requestSha256 = canonicalSha256({ tool: toolName, arguments: toolArgs });
    const argsCommitment = saltedCommitment(randomBytes(32), 'request', {
      tool: toolName,
      arguments: toolArgs,
    });
    const intentTime = nowFn();
    const intentBuilt = buildIntentCapsule({
      salt: randomBytes(32),
      agent: { framework: 'hvr-wrap' },
      principalSubject: `hvr-wrap:${options.issuer}`,
      operation: { kind: 'mcp', method: toolName, risk_tier: riskTier },
      requestArgs: { args_commitment: argsCommitment, request_sha256: requestSha256 },
      disposition: { authority: 'hvr-wrap' },
      causality: { mcp_request_id: String(rpcId) },
      issuedAt: intentTime.toISOString(),
      extensions: {
        'io.hivemind.mcp.mode': options.enforce ? 'enforce' : 'observe',
        'io.hivemind.mcp.args_commitment': argsCommitment,
        'io.hivemind.mcp.request_sha256': requestSha256,
      },
    });

    const emitted = await emitReceipt(
      'intent',
      intentBuilt.capsule,
      intentBuilt.capsuleBytes,
      null,
      intentTime,
    );

    if (!emitted.ok) {
      if (options.enforce) {
        blockedCalls += 1;
        stderr(`[hvr wrap] enforce blocked tools/call "${toolName}": ${emitted.reason ?? 'unknown'}`);
        const errReply = {
          jsonrpc: JSONRPC_VERSION,
          id: rpcId,
          error: {
            code: RECEIPT_ENFORCEMENT_ERROR_CODE,
            message: RECEIPT_ENFORCEMENT_ERROR_MESSAGE,
            data: { mode: 'enforce', reason: emitted.reason ?? 'intent_failed' },
          },
        };
        options.clientOut.write(`${JSON.stringify(errReply)}\n`);
        return;
      }
      stderr(`[hvr wrap] observe warning (intent unreceipted): ${emitted.reason ?? 'unknown'}`);
    }

    pending.set(rpcId, {
      rpcId,
      toolName,
      argsCommitment,
      requestSha256,
      intentCapsule: intentBuilt.capsule,
      intentEntryId: emitted.entryId,
      intentBundlePath: emitted.bundlePath,
    });

    options.childIn.write(`${rawLine}\n`);
  }

  async function handleChildLine(rawLine: string): Promise<void> {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      options.clientOut.write(`${rawLine}\n`);
      return;
    }

    if (!isJsonObject(parsed) || !isRpcId(parsed['id'])) {
      options.clientOut.write(`${rawLine}\n`);
      return;
    }

    const key = parsed['id'];
    const call = pending.get(key);
    if (!call || (!('result' in parsed) && !('error' in parsed))) {
      options.clientOut.write(`${rawLine}\n`);
      return;
    }
    pending.delete(key);

    let verdict: VerdictClass = 'executed';
    let responsePayload: unknown = null;
    if ('error' in parsed) {
      verdict = 'errored';
      responsePayload = {
        error_code: isJsonObject(parsed['error']) ? parsed['error']['code'] : JSONRPC_INTERNAL_ERROR,
      };
    } else if (isJsonObject(parsed['result'])) {
      if (parsed['result']['isError'] === true) {
        verdict = 'errored';
      }
      responsePayload = parsed['result'];
    } else {
      responsePayload = parsed['result'] ?? null;
    }

    const responseSha256 = canonicalSha256(responsePayload);
    const responseCommitment = saltedCommitment(randomBytes(32), 'response', responsePayload);
    const riskTier = defaultLocalToolRiskTier(call.toolName);
    const outcomeTime = nowFn();
    const outcomeBase = {
      salt: randomBytes(32),
      agent: { framework: 'hvr-wrap' },
      principalSubject: `hvr-wrap:${options.issuer}`,
      operation: { kind: 'mcp' as const, method: call.toolName, risk_tier: riskTier },
      requestArgs: { args_commitment: call.argsCommitment, request_sha256: call.requestSha256 },
      verdict,
      ...(verdict === 'executed'
        ? { observedResponse: { response_commitment: responseCommitment, response_sha256: responseSha256 } }
        : {}),
      disposition: { authority: 'hvr-wrap' },
      causality: { mcp_request_id: String(key) },
      issuedAt: outcomeTime.toISOString(),
      extensions: {
        'io.hivemind.mcp.mode': options.enforce ? 'enforce' : 'observe',
        'io.hivemind.mcp.args_commitment': call.argsCommitment,
        'io.hivemind.mcp.response_commitment': responseCommitment,
        'io.hivemind.mcp.response_sha256': responseSha256,
        ...(call.intentEntryId ? { 'io.hivemind.mcp.intent_receipt_id': call.intentEntryId } : {}),
      },
    };
    const outcomeBuilt =
      call.intentCapsule !== null
        ? buildOutcomeCapsule(outcomeBase, call.intentCapsule)
        : buildCapsule({ ...outcomeBase, phase: 'outcome' });

    const outcomeEmitted = await emitReceipt(
      'outcome',
      outcomeBuilt.capsule,
      outcomeBuilt.capsuleBytes,
      call.intentEntryId,
      outcomeTime,
    );
    if (!outcomeEmitted.ok) {
      stderr(`[hvr wrap] outcome receipt warning: ${outcomeEmitted.reason ?? 'unknown'}`);
    }

    if (isJsonObject(parsed['result'])) {
      const existingMeta = isJsonObject(parsed['result']['_meta']) ? parsed['result']['_meta'] : {};
      const enriched = {
        ...parsed,
        result: {
          ...parsed['result'],
          _meta: {
            ...existingMeta,
            hivemind_receipt: {
              entry_id: outcomeEmitted.entryId ?? call.intentEntryId,
              intent_id: call.intentEntryId,
              outcome_id: outcomeEmitted.entryId,
              intent_bundle: call.intentBundlePath,
              outcome_bundle: outcomeEmitted.bundlePath,
              mode: options.enforce ? 'enforce' : 'observe',
            },
          },
        },
      };
      options.clientOut.write(`${JSON.stringify(enriched)}\n`);
      return;
    }

    options.clientOut.write(`${rawLine}\n`);
  }

  const clientRl = createInterface({ input: options.clientIn, crlfDelay: Infinity });
  const childRl = createInterface({ input: options.childOut, crlfDelay: Infinity });

  const clientLoop = (async () => {
    for await (const line of clientRl) {
      await handleClientLine(line);
    }
    options.childIn.end();
  })();

  const childLoop = (async () => {
    for await (const line of childRl) {
      await handleChildLine(line);
    }
  })();

  await Promise.all([clientLoop, childLoop]);
  return { interceptedCalls, blockedCalls };
}

export interface ParsedWrapArgs {
  readonly enforce: boolean;
  readonly endpoint?: string;
  readonly apiKey?: string;
  readonly issuer: string;
  readonly keyPath?: string;
  readonly outDir?: string;
  readonly command: string;
  readonly commandArgs: readonly string[];
}

export function parseWrapArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): ParsedWrapArgs | null {
  const sepIdx = argv.indexOf('--');
  const flagSlice = sepIdx >= 0 ? argv.slice(0, sepIdx) : [];
  const cmdSlice = sepIdx >= 0 ? argv.slice(sepIdx + 1) : argv;

  let enforce = false;
  let endpoint = env['RECEIPTS_ENDPOINT']?.trim() || env['RECEIPTS_API_URL']?.trim() || undefined;
  let apiKey = env['RECEIPTS_WRITE_KEY']?.trim() || undefined;
  let issuer = env['RECEIPTS_ISSUER']?.trim() || 'iss_local_wrap';
  let keyPath = env['RECEIPTS_DAEMON_KEY_PATH']?.trim() || undefined;
  let outDir = env['RECEIPTS_OUT_DIR']?.trim() || undefined;

  for (let i = 0; i < flagSlice.length; i += 1) {
    const a = flagSlice[i]!;
    if (a === '--enforce') {
      enforce = true;
    } else if (a === '--endpoint' && flagSlice[i + 1]) {
      endpoint = flagSlice[i + 1];
      i += 1;
    } else if (a.startsWith('--endpoint=')) {
      endpoint = a.slice('--endpoint='.length);
    } else if (a === '--api-key' && flagSlice[i + 1]) {
      apiKey = flagSlice[i + 1];
      i += 1;
    } else if (a.startsWith('--api-key=')) {
      apiKey = a.slice('--api-key='.length);
    } else if (a === '--issuer' && flagSlice[i + 1]) {
      issuer = flagSlice[i + 1]!;
      i += 1;
    } else if (a.startsWith('--issuer=')) {
      issuer = a.slice('--issuer='.length);
    } else if (a === '--key' && flagSlice[i + 1]) {
      keyPath = flagSlice[i + 1];
      i += 1;
    } else if (a.startsWith('--key=')) {
      keyPath = a.slice('--key='.length);
    } else if (a === '--out-dir' && flagSlice[i + 1]) {
      outDir = flagSlice[i + 1];
      i += 1;
    } else if (a.startsWith('--out-dir=')) {
      outDir = a.slice('--out-dir='.length);
    }
  }

  const command = cmdSlice[0];
  if (!command || command.startsWith('--')) return null;

  if (!endpoint && !outDir) {
    const baseDir = env['HIVEMIND_RECEIPTS_DIR']?.trim() || join(homedir(), '.hivemind-receipts');
    outDir = join(baseDir, 'wrap-receipts');
  }

  return {
    enforce,
    ...(endpoint ? { endpoint } : {}),
    ...(apiKey ? { apiKey } : {}),
    issuer,
    ...(keyPath ? { keyPath } : {}),
    ...(outDir ? { outDir } : {}),
    command,
    commandArgs: cmdSlice.slice(1),
  };
}

/**
 * Starts `hvr wrap [--enforce] [--endpoint <url>] [--out-dir <dir>] -- <command> [args...]`.
 * Returns the child exit code, 1 for a close without a code, or 2 for usage or launch errors.
 */
export async function runWrapCommand(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const parsed = parseWrapArgs(args, env);
  if (!parsed) {
    process.stderr.write(
      'usage: hvr wrap [--enforce] [--endpoint <url>] [--api-key <key>] [--issuer <id>] [--key <pem>] [--out-dir <dir>] -- <command> [args...]\n',
    );
    return 2;
  }

  const baseDir = env['HIVEMIND_RECEIPTS_DIR']?.trim() || join(homedir(), '.hivemind-receipts');
  const resolvedKeyPath = parsed.keyPath ?? join(baseDir, 'ed25519.pem');
  const signer = loadOrCreateLocalKey(resolvedKeyPath, env);

  const child = spawn(parsed.command, [...parsed.commandArgs], {
    stdio: ['pipe', 'pipe', 'inherit'],
    env,
  });

  if (!child.stdin || !child.stdout) {
    process.stderr.write('[hvr wrap] failed to attach stdio pipes to child process.\n');
    return 2;
  }

  const exitPromise = new Promise<number>((resolve) => {
    child.once('error', (err) => {
      process.stderr.write(`[hvr wrap] child process error: ${err.message}\n`);
      resolve(2);
    });
    child.once('close', (code) => {
      resolve(typeof code === 'number' ? code : 1);
    });
  });

  await runStdioMcpWrapper({
    clientIn: process.stdin,
    clientOut: process.stdout,
    childIn: child.stdin,
    childOut: child.stdout,
    signer,
    issuer: parsed.issuer,
    enforce: parsed.enforce,
    ...(parsed.endpoint ? { endpoint: parsed.endpoint } : {}),
    ...(parsed.apiKey ? { apiKey: parsed.apiKey } : {}),
    ...(parsed.outDir ? { outDir: parsed.outDir } : {}),
  });

  return await exitPromise;
}
