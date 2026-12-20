/**
 * Local signer daemon for agent hooks (`hvr hook run claude-code`, `hvr hook run cursor`,
 * and local CLI workflows).
 *
 * Running the daemon separately keeps the user's Ed25519 private key outside the agent process.
 * On POSIX, the CLI creates a `0600` key file and uses a `0600` Unix domain socket. The HTTP
 * listener binds to `127.0.0.1` and checks a bearer token on POST requests. It generates a
 * per-run token unless the caller supplies one.
 *
 * `GET  /health` returns `{ status: 'ok', service: 'receipts-signer-daemon', kid, issuer, mode, spooled }`
 * without checking the token. `POST /sign-intent` and `POST /sign-outcome` validate commitments
 * and metadata, sign the corresponding COSE_Sign1 capsule and submit it to `POST /v1/entries`
 * with the workspace write key. An outcome links to a cached intent when one is available.
 *
 * The signing endpoints check top-level keys. Unknown fields such as `tool_input`, `tool_response`,
 * `arguments`, `inputs`, `outputs`, `prompt`, `result`, `command`, `stdout`, `stderr`, `body`, `salt`
 * and `raw` produce `422 { error: 'raw_field_refused', field }`. This response names the key and
 * omits its value. The check cannot detect secrets embedded in accepted metadata.
 *
 * In `enforce`, a submission failure returns `502 { ok: false, status: 'enforcement_failed' }`.
 * In `observe`, a transient failure can queue the signed COSE_Sign1 bytes for later replay
 * via `flushSpool()`. The queue records the statement and metadata, omitting raw hook payloads.
 * New directories request `0700` and files `0600`. A missing or unwritable queue leaves the
 * event unreceipted. The standalone daemon does not automatically replay the queue.
 */
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  buildCapsule,
  buildIntentCapsule,
  buildOutcomeCapsule,
  type Capsule,
  type RiskTier,
  type VerdictClass,
} from '../core/capsule.js';
import { CONTENT_TYPE_CAPSULE, coseSign1 } from '../core/cose.js';
import { assertDevKeyCustodyAllowed, COSE_ALG, LocalSigner, type ReceiptSigner } from '../core/keys.js';

export type HookMode = 'enforce' | 'observe';

export const DEFAULT_RECEIPTS_API_URL = 'https://api.receipts.hivemindax.com';
export const DEFAULT_VERIFY_ORIGIN = 'https://receipts.hivemindax.com';
export const DEFAULT_CONSOLE_ORIGIN = 'https://ai.hivemindax.com';

const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const ENTRY_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const CALL_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const SAFE_TOOL_NAME_RE = /^[^\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]{1,256}$/u;

const VALID_RISK_TIERS = new Set<string>([
  'read',
  'write',
  'destructive',
  'financial',
  'external_communication',
]);

const VALID_VERDICT_CLASSES = new Set<string>([
  'executed',
  'blocked',
  'denied',
  'errored',
  'engine_failure',
  'timed_out',
]);

const ALLOWED_INTENT_KEYS = new Set<string>([
  'call_id',
  'session_id',
  'agent',
  'platform',
  'tool_name',
  'risk_tier',
  'request_digest',
  'salt_commitment',
  'principal_subject_hash',
  'issued_at',
]);

const ALLOWED_OUTCOME_KEYS = new Set<string>([
  'call_id',
  'intent_entry_id',
  'session_id',
  'agent',
  'platform',
  'tool_name',
  'risk_tier',
  'verdict_class',
  'request_digest',
  'response_digest',
  'salt_commitment',
  'principal_subject_hash',
  'execution_ms',
  'issued_at',
]);

export interface SignIntentRequest {
  readonly call_id: string;
  readonly session_id?: string;
  readonly agent?: string;
  readonly platform?: string;
  readonly tool_name: string;
  readonly risk_tier?: RiskTier;
  readonly request_digest: string;
  readonly salt_commitment?: string;
  readonly principal_subject_hash?: string;
  readonly issued_at?: string;
}

export interface SignOutcomeRequest {
  readonly call_id: string;
  readonly intent_entry_id?: string | null;
  readonly session_id?: string;
  readonly agent?: string;
  readonly platform?: string;
  readonly tool_name: string;
  readonly risk_tier?: RiskTier;
  readonly verdict_class?: VerdictClass;
  readonly request_digest: string;
  readonly response_digest?: string;
  readonly salt_commitment?: string;
  readonly principal_subject_hash?: string;
  readonly execution_ms?: number;
  readonly issued_at?: string;
}

export interface DaemonSignResponse {
  readonly ok: boolean;
  readonly mode: HookMode;
  readonly status: 'logged' | 'spooled' | 'enforcement_failed' | 'unreceipted';
  readonly entry_id: string | null;
  readonly capsule_id: string | null;
  readonly verify_url: string | null;
  readonly console_url?: string | null;
  readonly spooled?: boolean;
  readonly error?: string;
}

export type DaemonTarget =
  | { readonly kind: 'unix'; readonly socketPath: string; readonly token?: string }
  | { readonly kind: 'http'; readonly url: string; readonly token?: string };

export interface SignerDaemonOptions {
  /** Unix socket path (`0600` on POSIX). Takes precedence over `tcpPort`. */
  readonly socketPath?: string;
  /** Loopback HTTP port (0 for ephemeral) when binding `127.0.0.1` instead of Unix socket. */
  readonly tcpPort?: number;
  /** Optional bearer token required on POST requests (auto-generated for TCP if omitted). */
  readonly bearerToken?: string;
  /** Signer for the capsules. The standalone daemon uses the local Ed25519 private key. */
  readonly signer: ReceiptSigner;
  /** Issuer id registered with the Receipts log (CWT `iss`). */
  readonly issuer: string;
  /** Receipts API base URL (default `https://api.receipts.hivemindax.com`). */
  readonly receiptsApiUrl?: string;
  /** Workspace write API key (`hrk_live_...`). */
  readonly writeKey: string;
  /** Submission mode. `enforce` reports a failure. `observe` is best-effort + local spooling when configured. */
  readonly mode?: HookMode;
  /** Local spool directory for observe-mode transient outages (mode 0700 / files 0600). */
  readonly spoolDir?: string;
  /** Optional web origin (`https://receipts.hivemindax.com` by convention). The daemon uses links from the API instead. */
  readonly verifyOrigin?: string;
  /** Authenticated Console origin, used to build `console_url` (default `https://ai.hivemindax.com`). */
  readonly consoleOrigin?: string;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly now?: () => Date;
  readonly log?: (record: Record<string, unknown>) => void;
}

export interface RunningSignerDaemon {
  readonly target: DaemonTarget;
  readonly kid: string;
  readonly issuer: string;
  readonly mode: HookMode;
  readonly bearerToken: string | null;
  readonly flushSpool: () => Promise<{ readonly sent: number; readonly remaining: number }>;
  readonly close: () => Promise<void>;
}

/**
 * Loads an Ed25519 private key PEM from `keyPath`, rejecting group or other permissions on
 * POSIX. For a new key, requests mode `0600` on the file and `0700` on new directories.
 */
export function loadOrCreateLocalKey(keyPath: string, env: NodeJS.ProcessEnv = process.env): LocalSigner {
  // Neither the parent process nor a supplied child environment may opt the other into local keys.
  assertDevKeyCustodyAllowed('local signing key');
  if (env !== process.env) assertDevKeyCustodyAllowed('local signing key', env);
  if (existsSync(keyPath)) {
    if (process.platform !== 'win32') {
      const mode = statSync(keyPath).mode & 0o777;
      if ((mode & 0o077) !== 0) {
        throw new Error(
          `Private key ${keyPath} has insecure permissions (${mode.toString(8)}); expected 0600`,
        );
      }
    }
    const pem = readFileSync(keyPath, 'utf8');
    const signer = LocalSigner.fromPem(pem);
    if (signer.alg !== COSE_ALG.EdDSA) {
      throw new Error(`Private key ${keyPath} must be an Ed25519 key`);
    }
    return signer;
  }
  mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 });
  const signer = LocalSigner.generate('Ed25519');
  const pem = signer.exportPrivatePem();
  writeFileSync(keyPath, pem, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    chmodSync(keyPath, 0o600);
  }
  return signer;
}

function safeTokenCompare(expected: string, provided: string | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function extractBearer(authHeader: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(authHeader) ? authHeader[0] : authHeader;
  if (!raw || !raw.toLowerCase().startsWith('bearer ')) return undefined;
  return raw.slice(7).trim();
}

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validateCommonFields(
  body: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>,
): { readonly ok: true } | { readonly ok: false; readonly field: string; readonly error: string } {
  for (const key of Object.keys(body)) {
    if (!allowedKeys.has(key)) {
      return { ok: false, field: key, error: 'raw_field_refused' };
    }
  }
  if (typeof body['call_id'] !== 'string' || !CALL_ID_RE.test(body['call_id'])) {
    return { ok: false, field: 'call_id', error: 'invalid_field' };
  }
  if (typeof body['tool_name'] !== 'string' || !SAFE_TOOL_NAME_RE.test(body['tool_name'])) {
    return { ok: false, field: 'tool_name', error: 'invalid_field' };
  }
  if (typeof body['request_digest'] !== 'string' || !SHA256_DIGEST_RE.test(body['request_digest'])) {
    return { ok: false, field: 'request_digest', error: 'invalid_field' };
  }
  if (
    body['salt_commitment'] !== undefined &&
    (typeof body['salt_commitment'] !== 'string' || !SHA256_DIGEST_RE.test(body['salt_commitment']))
  ) {
    return { ok: false, field: 'salt_commitment', error: 'invalid_field' };
  }
  if (
    body['principal_subject_hash'] !== undefined &&
    (typeof body['principal_subject_hash'] !== 'string' ||
      !SHA256_DIGEST_RE.test(body['principal_subject_hash']))
  ) {
    return { ok: false, field: 'principal_subject_hash', error: 'invalid_field' };
  }
  if (
    body['risk_tier'] !== undefined &&
    (typeof body['risk_tier'] !== 'string' || !VALID_RISK_TIERS.has(body['risk_tier']))
  ) {
    return { ok: false, field: 'risk_tier', error: 'invalid_field' };
  }
  if (
    body['session_id'] !== undefined &&
    (typeof body['session_id'] !== 'string' || body['session_id'].length === 0 || body['session_id'].length > 128)
  ) {
    return { ok: false, field: 'session_id', error: 'invalid_field' };
  }
  if (
    body['agent'] !== undefined &&
    (typeof body['agent'] !== 'string' || !SAFE_TOOL_NAME_RE.test(body['agent']))
  ) {
    return { ok: false, field: 'agent', error: 'invalid_field' };
  }
  if (
    body['platform'] !== undefined &&
    (typeof body['platform'] !== 'string' || !SAFE_TOOL_NAME_RE.test(body['platform']))
  ) {
    return { ok: false, field: 'platform', error: 'invalid_field' };
  }
  return { ok: true };
}

interface SpooledStatement {
  readonly id: string;
  readonly phase: 'intent' | 'outcome';
  readonly statement_b64u: string;
  readonly capsule_id: string;
  readonly created_at: string;
}

/**
 * Starts a signer on a Unix domain socket (`0600` on POSIX) or loopback `127.0.0.1` HTTP port.
 * The returned handle includes the target, the token if configured or generated, and queue controls.
 */
export async function startSignerDaemon(options: SignerDaemonOptions): Promise<RunningSignerDaemon> {
  const mode: HookMode = options.mode ?? 'observe';
  const apiUrl = (options.receiptsApiUrl ?? DEFAULT_RECEIPTS_API_URL).replace(/\/+$/, '');
  const consoleOrigin = (options.consoleOrigin ?? DEFAULT_CONSOLE_ORIGIN).replace(/\/+$/, '');
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const nowFn = options.now ?? (() => new Date());
  const log = options.log ?? (() => undefined);

  const useUnix = options.socketPath !== undefined || options.tcpPort === undefined;
  const socketPath = useUnix
    ? options.socketPath ?? join(homedir(), '.hivemind-receipts', 'signer.sock')
    : undefined;
  const bearerToken =
    options.bearerToken ?? (useUnix ? null : randomBytes(32).toString('base64url'));

  const spoolDir = options.spoolDir ?? null;
  if (spoolDir !== null) {
    mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
  }

  // Bounded in-memory cache of recently signed intent capsules so outcome capsules chain cleanly.
  const intentCapsules = new Map<string, Capsule>();
  const MAX_INTENT_CACHE = 2048;

  function cacheIntent(callId: string, capsule: Capsule): void {
    if (intentCapsules.size >= MAX_INTENT_CACHE) {
      const oldest = intentCapsules.keys().next().value;
      if (oldest !== undefined) intentCapsules.delete(oldest);
    }
    intentCapsules.set(callId, capsule);
  }

  function spoolCount(): number {
    if (spoolDir === null || !existsSync(spoolDir)) return 0;
    try {
      return readdirSync(spoolDir).filter((f) => f.endsWith('.json')).length;
    } catch {
      return 0;
    }
  }

  function writeSpool(phase: 'intent' | 'outcome', statement: Buffer, capsuleId: string): boolean {
    if (spoolDir === null) return false;
    try {
      mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
      const id = `${Date.now()}-${randomUUID()}`;
      const record: SpooledStatement = {
        id,
        phase,
        statement_b64u: statement.toString('base64url'),
        capsule_id: capsuleId,
        created_at: nowFn().toISOString(),
      };
      const filePath = join(spoolDir, `${id}.json`);
      writeFileSync(filePath, JSON.stringify(record), { encoding: 'utf8', mode: 0o600 });
      if (process.platform !== 'win32') chmodSync(filePath, 0o600);
      return true;
    } catch {
      return false;
    }
  }

  async function submitToLog(
    statement: Buffer,
    phase: 'intent' | 'outcome',
    intentEntryId?: string | null,
  ): Promise<
    | { readonly ok: true; readonly entryId: string; readonly verifyUrl: string | null }
    | { readonly ok: false; readonly reason: string; readonly transient: boolean }
  > {
    const headers: Record<string, string> = {
      authorization: `Bearer ${options.writeKey}`,
      'content-type': 'application/cose',
      'x-hivemind-receipt-phase': phase,
    };
    if (intentEntryId) headers['x-hivemind-intent-receipt-id'] = intentEntryId;

    let res: Response;
    try {
      res = await fetchImpl(`${apiUrl}/v1/entries`, {
        method: 'POST',
        headers,
        body: new Uint8Array(statement),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      const name =
        typeof err === 'object' && err !== null && 'name' in err && typeof (err as { name: unknown }).name === 'string'
          ? (err as { name: string }).name
          : 'network_error';
      return { ok: false, reason: `api_unreachable:${name}`, transient: true };
    }

    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    if (res.status === 202 || res.status === 200) {
      const entryId =
        isPlainObj(json) && typeof json['entry_id'] === 'string' && ENTRY_ID_RE.test(json['entry_id'])
          ? json['entry_id']
          : null;
      if (entryId !== null) {
        const rawShare =
          isPlainObj(json) && typeof json['share_url'] === 'string'
            ? json['share_url']
            : isPlainObj(json) && typeof json['verify_url'] === 'string'
              ? json['verify_url']
              : null;
        let verifyUrl: string | null = null;
        if (rawShare) {
          try {
            const parsedUrl = new URL(rawShare);
            const hasCap =
              (parsedUrl.hash.length > 1 && parsedUrl.hash.slice(1).trim().length > 0) ||
              (parsedUrl.searchParams.get('k')?.trim().length ?? 0) > 0;
            if ((parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'http:') && hasCap) {
              verifyUrl = rawShare;
            }
          } catch {
            verifyUrl = null;
          }
        }
        return { ok: true, entryId, verifyUrl };
      }
      return { ok: false, reason: `api_${res.status}_no_entry_id`, transient: true };
    }
    const transient = res.status >= 500 || res.status === 429 || res.status === 408;
    const errCode =
      isPlainObj(json) && typeof json['error'] === 'string' && /^[a-z0-9_]{1,64}$/i.test(json['error'])
        ? json['error']
        : 'rejected';
    return { ok: false, reason: `api_${res.status}_${errCode}`, transient };
  }

  async function flushSpool(): Promise<{ readonly sent: number; readonly remaining: number }> {
    if (spoolDir === null || !existsSync(spoolDir)) return { sent: 0, remaining: 0 };
    const files = readdirSync(spoolDir)
      .filter((f) => f.endsWith('.json'))
      .sort();
    let sent = 0;
    for (const file of files) {
      const fullPath = join(spoolDir, file);
      let rec: SpooledStatement;
      try {
        rec = JSON.parse(readFileSync(fullPath, 'utf8')) as SpooledStatement;
      } catch {
        continue;
      }
      const stmt = Buffer.from(rec.statement_b64u, 'base64url');
      const res = await submitToLog(stmt, rec.phase);
      if (res.ok) {
        try {
          unlinkSync(fullPath);
        } catch {
        }
        sent += 1;
      }
    }
    return { sent, remaining: spoolCount() };
  }

  function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload));
  }

  const server = http.createServer((req, res) => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';
    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: 'receipts-signer-daemon',
        kid: options.signer.kid,
        issuer: options.issuer,
        mode,
        spooled: spoolCount(),
      });
      return;
    }

    if (req.method !== 'POST' || (pathname !== '/sign-intent' && pathname !== '/sign-outcome')) {
      sendJson(res, 404, { error: 'not_found' });
      return;
    }

    if (bearerToken !== null) {
      const presented = extractBearer(req.headers['authorization']);
      if (!safeTokenCompare(bearerToken, presented)) {
        sendJson(res, 401, { error: 'unauthorized' });
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    const MAX_REQ_BYTES = 64 * 1024;
    let overflow = false;

    req.on('data', (chunk: Buffer) => {
      if (overflow) return;
      total += chunk.length;
      if (total > MAX_REQ_BYTES) {
        overflow = true;
        sendJson(res, 413, { error: 'payload_too_large' });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (overflow) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
      if (!isPlainObj(parsed)) {
        sendJson(res, 400, { error: 'invalid_body' });
        return;
      }

      const isIntent = pathname === '/sign-intent';
      const check = validateCommonFields(parsed, isIntent ? ALLOWED_INTENT_KEYS : ALLOWED_OUTCOME_KEYS);
      if (!check.ok) {
        // The field name identifies the error without echoing the submitted value.
        sendJson(res, 422, { error: check.error, field: check.field });
        return;
      }

      const at = nowFn();
      const callId = parsed['call_id'] as string;
      const toolName = parsed['tool_name'] as string;
      const requestDigest = parsed['request_digest'] as string;
      const riskTier = ((parsed['risk_tier'] as RiskTier | undefined) ?? 'write');
      const platform = (parsed['platform'] as string | undefined) ?? 'local-hook';
      const agentName = (parsed['agent'] as string | undefined) ?? platform;
      const sessionId = parsed['session_id'] as string | undefined;
      const saltCommitment = parsed['salt_commitment'] as string | undefined;
      const principalSubject =
        (parsed['principal_subject_hash'] as string | undefined) ??
        `sha256:${createHash('sha256').update(`local:${options.issuer}`).digest('hex')}`;
      const opKind: 'mcp' | 'tool' | 'other' =
        platform === 'mcp' ? 'mcp' : 'tool';

      void (async () => {
        try {
          let capsule: Capsule;
          let capsuleBytes: Buffer;
          let intentEntryId: string | null = null;

          if (isIntent) {
            const built = buildIntentCapsule({
              salt: randomBytes(32),
              ...(sessionId ? { sessionId } : {}),
              agent: { framework: platform, model_id: agentName },
              principalSubject,
              operation: { kind: opKind, method: toolName, risk_tier: riskTier },
              requestArgs: { request_digest: requestDigest },
              disposition: { authority: 'local-signer-daemon' },
              issuedAt: (parsed['issued_at'] as string | undefined) ?? at.toISOString(),
              extensions: {
                'io.hivemind.hook.call_id': callId,
                'io.hivemind.hook.platform': platform,
                'io.hivemind.hook.mode': mode,
                'io.hivemind.hook.request_digest': requestDigest,
                ...(saltCommitment ? { 'io.hivemind.hook.salt_commitment': saltCommitment } : {}),
              },
            });
            capsule = built.capsule;
            capsuleBytes = built.capsuleBytes;
            cacheIntent(callId, capsule);
          } else {
            const verdict = ((parsed['verdict_class'] as VerdictClass | undefined) ?? 'executed');
            if (!VALID_VERDICT_CLASSES.has(verdict)) {
              sendJson(res, 422, { error: 'invalid_field', field: 'verdict_class' });
              return;
            }
            const responseDigest = parsed['response_digest'];
            if (verdict === 'executed') {
              if (typeof responseDigest !== 'string' || !SHA256_DIGEST_RE.test(responseDigest)) {
                sendJson(res, 422, { error: 'invalid_field', field: 'response_digest' });
                return;
              }
            } else if (
              responseDigest !== undefined &&
              (typeof responseDigest !== 'string' || !SHA256_DIGEST_RE.test(responseDigest))
            ) {
              sendJson(res, 422, { error: 'invalid_field', field: 'response_digest' });
              return;
            }
            const executionMs = parsed['execution_ms'];
            if (
              executionMs !== undefined &&
              (typeof executionMs !== 'number' || !Number.isSafeInteger(executionMs) || executionMs < 0)
            ) {
              sendJson(res, 422, { error: 'invalid_field', field: 'execution_ms' });
              return;
            }
            intentEntryId =
              typeof parsed['intent_entry_id'] === 'string' && ENTRY_ID_RE.test(parsed['intent_entry_id'])
                ? parsed['intent_entry_id']
                : null;
            const prevIntent = intentCapsules.get(callId) ?? null;
            const outcomeInput = {
              salt: randomBytes(32),
              ...(sessionId ? { sessionId } : {}),
              agent: { framework: platform, model_id: agentName },
              principalSubject,
              operation: { kind: opKind, method: toolName, risk_tier: riskTier },
              requestArgs: { request_digest: requestDigest },
              verdict,
              ...(verdict === 'executed' && typeof responseDigest === 'string'
                ? { observedResponse: { response_digest: responseDigest } }
                : {}),
              disposition: { authority: 'local-signer-daemon' },
              issuedAt: (parsed['issued_at'] as string | undefined) ?? at.toISOString(),
              extensions: {
                'io.hivemind.hook.call_id': callId,
                'io.hivemind.hook.platform': platform,
                'io.hivemind.hook.mode': mode,
                'io.hivemind.hook.request_digest': requestDigest,
                ...(typeof responseDigest === 'string'
                  ? { 'io.hivemind.hook.response_digest': responseDigest }
                  : {}),
                ...(saltCommitment ? { 'io.hivemind.hook.salt_commitment': saltCommitment } : {}),
                ...(intentEntryId ? { 'io.hivemind.hook.intent_entry_id': intentEntryId } : {}),
                ...(typeof executionMs === 'number' ? { 'io.hivemind.hook.execution_ms': executionMs } : {}),
              },
            };
            const built = prevIntent
              ? buildOutcomeCapsule(outcomeInput, prevIntent)
              : buildCapsule({ ...outcomeInput, phase: 'outcome' });
            capsule = built.capsule;
            capsuleBytes = built.capsuleBytes;
            if (prevIntent) intentCapsules.delete(callId);
          }

          const statement = await coseSign1(options.signer, capsuleBytes, {
            contentType: CONTENT_TYPE_CAPSULE,
            cwt: {
              iss: options.issuer,
              sub: capsule.capsule_id,
              iat: Math.floor(at.getTime() / 1000),
            },
          });

          const submitted = await submitToLog(
            statement,
            isIntent ? 'intent' : 'outcome',
            intentEntryId,
          );
          if (submitted.ok) {
            const reply: DaemonSignResponse = {
              ok: true,
              mode,
              status: 'logged',
              entry_id: submitted.entryId,
              capsule_id: capsule.capsule_id,
              verify_url: submitted.verifyUrl,
              console_url: `${consoleOrigin}/console/receipts/${encodeURIComponent(submitted.entryId)}`,
            };
            sendJson(res, 200, reply);
            return;
          }

          if (mode === 'enforce') {
            log({
              level: 'warn',
              event: 'daemon_enforce_blocked',
              phase: isIntent ? 'intent' : 'outcome',
              reason: submitted.reason,
            });
            const reply: DaemonSignResponse = {
              ok: false,
              mode,
              status: 'enforcement_failed',
              entry_id: null,
              capsule_id: capsule.capsule_id,
              verify_url: null,
              error: submitted.reason,
            };
            sendJson(res, 502, reply);
            return;
          }

          // Observe mode allows the call to proceed even if the local spool write fails.
          const spooled = submitted.transient
            ? writeSpool(isIntent ? 'intent' : 'outcome', statement, capsule.capsule_id)
            : false;
          log({
            level: 'warn',
            event: spooled ? 'daemon_observe_spooled' : 'daemon_observe_unreceipted',
            phase: isIntent ? 'intent' : 'outcome',
            reason: submitted.reason,
            spooled,
          });
          const reply: DaemonSignResponse = {
            ok: true,
            mode,
            status: spooled ? 'spooled' : 'unreceipted',
            entry_id: null,
            capsule_id: capsule.capsule_id,
            verify_url: null,
            spooled,
            error: submitted.reason,
          };
          sendJson(res, spooled ? 202 : 200, reply);
        } catch (err) {
          const message = err instanceof Error ? err.name : 'signing_error';
          sendJson(res, 500, {
            ok: false,
            mode,
            status: mode === 'enforce' ? 'enforcement_failed' : 'unreceipted',
            entry_id: null,
            capsule_id: null,
            verify_url: null,
            error: message,
          });
        }
      })();
    });
  });

  let target: DaemonTarget;
  if (socketPath !== undefined) {
    mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 });
    if (existsSync(socketPath)) {
      try {
        unlinkSync(socketPath);
      } catch {
        // A stale socket can disappear before unlink. The listen call will report a remaining conflict.
      }
    }
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(socketPath, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    if (process.platform !== 'win32') {
      chmodSync(socketPath, 0o600);
    }
    target = {
      kind: 'unix',
      socketPath,
      ...(bearerToken ? { token: bearerToken } : {}),
    };
  } else {
    const port = options.tcpPort ?? 0;
    const addr = await new Promise<AddressInfo>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve(server.address() as AddressInfo);
      });
    });
    target = {
      kind: 'http',
      url: `http://127.0.0.1:${addr.port}`,
      ...(bearerToken ? { token: bearerToken } : {}),
    };
  }

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (socketPath !== undefined && existsSync(socketPath)) {
      try {
        unlinkSync(socketPath);
      } catch {
      }
    }
  };

  return {
    target,
    kid: options.signer.kid,
    issuer: options.issuer,
    mode,
    bearerToken,
    flushSpool,
    close,
  };
}

/**
 * Sends JSON to the signer over a Unix domain socket or plain HTTP. The daemon binds to loopback,
 * but this client accepts a configured hostname and sends the token there if supplied.
 */
export function sendDaemonRequest<T = unknown>(
  target: DaemonTarget,
  method: 'GET' | 'POST',
  path: string,
  body?: unknown,
  timeoutMs = 5_000,
): Promise<{ readonly status: number; readonly data: T }> {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const headers: Record<string, string> = { accept: 'application/json' };
    if (payload !== null) {
      headers['content-type'] = 'application/json; charset=utf-8';
      headers['content-length'] = String(Buffer.byteLength(payload, 'utf8'));
    }
    if (target.token) {
      headers['authorization'] = `Bearer ${target.token}`;
    }

    const reqOpts: http.RequestOptions =
      target.kind === 'unix'
        ? { socketPath: target.socketPath, path, method, headers, timeout: timeoutMs }
        : (() => {
            const u = new URL(path, target.url);
            return {
              hostname: u.hostname,
              port: u.port,
              path: u.pathname + u.search,
              method,
              headers,
              timeout: timeoutMs,
            };
          })();

    const req = http.request(reqOpts, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const status = res.statusCode;
        if (status === undefined) {
          reject(new Error('Signer daemon closed connection without an HTTP status code'));
          return;
        }
        const text = Buffer.concat(chunks).toString('utf8');
        try {
          resolve({ status, data: JSON.parse(text) as T });
        } catch {
          reject(new Error(`Signer daemon returned non-JSON response (${status})`));
        }
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error('Signer daemon request timed out'));
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function runDaemonCli(): Promise<void> {
  const baseDir = process.env['HIVEMIND_RECEIPTS_DIR']?.trim() || join(homedir(), '.hivemind-receipts');
  const keyPath = process.env['RECEIPTS_DAEMON_KEY_PATH']?.trim() || join(baseDir, 'ed25519.pem');
  const socketPath = process.env['RECEIPTS_DAEMON_SOCKET']?.trim() || join(baseDir, 'signer.sock');
  const spoolDir = process.env['RECEIPTS_DAEMON_SPOOL_DIR']?.trim() || join(baseDir, 'spool');
  const apiUrl = process.env['RECEIPTS_API_URL']?.trim() || DEFAULT_RECEIPTS_API_URL;
  const writeKey = process.env['RECEIPTS_WRITE_KEY']?.trim();
  const issuer = process.env['RECEIPTS_ISSUER']?.trim();
  const modeRaw = (process.env['RECEIPTS_HOOK_MODE']?.trim() || 'observe').toLowerCase();

  if (!writeKey || !issuer) {
    process.stderr.write('RECEIPTS_WRITE_KEY and RECEIPTS_ISSUER are required to start the signer daemon.\n');
    process.exitCode = 1;
    return;
  }
  if (modeRaw !== 'enforce' && modeRaw !== 'observe') {
    process.stderr.write(`RECEIPTS_HOOK_MODE must be enforce or observe, got ${modeRaw}\n`);
    process.exitCode = 1;
    return;
  }

  const signer = loadOrCreateLocalKey(keyPath);
  const daemon = await startSignerDaemon({
    socketPath,
    signer,
    issuer,
    receiptsApiUrl: apiUrl,
    writeKey,
    mode: modeRaw,
    spoolDir,
  });

  process.stdout.write(
    `${JSON.stringify({ event: 'daemon_started', socketPath, kid: daemon.kid, issuer, mode: daemon.mode })}\n`,
  );

  const shutdown = (): void => {
    void daemon.close().finally(() => process.exit(0));
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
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
  void runDaemonCli();
}
