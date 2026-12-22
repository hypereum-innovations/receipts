/**
 * The Class-1 verifier core runs offline, with no model, network or clock heuristics.
 * Verification is deterministic for fixed inputs and build. The command line, the browser
 * module and the Rust verifier share conformance vectors. Run IDs can differ across builds.
 * The verifier never reads its own clock to decide recency. key_validity compares
 * the log-signed receipt time and witness quorum time with the key's trust file
 * window. The reported registration time is bounded above by the witness quorum
 * time. Expiry and revocation use the quorum time itself when available. The issuer's
 * own time never decides. The report names claims that remain only asserted.
 *
 * Each check is pass, fail, skip or unavailable (with a reason), and the
 * verdict is FAILED, CANNOT_CHECK or VERIFIED by `verdictOf` in checks.ts: a
 * check that could not run never reads as passed, and an input the caller
 * could not supply or fetch never reads as tampering.
 */
import { createHash, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeBundleAnyFormat, newerBundleVersion, type AnchorConsistencyStep } from './bundle.js';
import { canonicalizeJson } from './canonical-json.js';
import { parseCapsule, parseCapsuleAnyVersion, verifyDisclosure, type Capsule, type Disclosure } from './capsule.js';
import {
  CHECK_NAMES,
  settleStatuses,
  unavailable,
  verdictOf,
  V1_REQUIRED_CHECKS,
  type CheckName,
  type CheckResult,
  type FetchFailure,
  type Verdict,
} from './checks.js';
import {
  extractReceipts,
  parseReceipt,
  parseSign1,
  sigStructure,
  statementLeafBytes,
  verifyCountersignature,
  verifyCountersignatureMlDsa,
  verifyReceipt,
  verifySign1,
  type ParsedSign1,
  type ReceiptFormat,
  type ScittReceipt,
} from './cose.js';
import {
  NOTE_KEY_COSIGNATURE,
  NOTE_KEY_ED25519,
  noteVerifierString,
  parseCheckpoint,
  parseNoteVerifierString,
  quorumSatisfied,
  verifyCheckpointSignatures,
  type CosignatureResult,
  type WitnessPolicy,
} from './checkpoint.js';
import {
  leafHash,
  verifyConsistency,
  verifyInclusion as verifyInclusionProof,
  type InclusionProof,
} from './merkle.js';
import { mlDsaVerify } from './mldsa.js';
import { verifyTimestampToken } from './rfc3161.js';
import {
  capsuleDigestsForBilateral,
  computeConfirmationLevel,
  decodeCounterpartyConfirmation,
  verifyCounterpartyConfirmation,
  type ConfirmationLevel,
  type CounterpartyConfirmation,
  type CounterpartyKey,
} from './bilateral.js';
import { anchorEntryFromShardCheckpoint, anchorEntryLeafHash, parseLogOrigin, type ShardLogOrigin } from './shard.js';
import { isOutsideWitness } from './outside-witness.js';
import { ISSUER_ID_RE, type TrustFileSignatureStatus, type TrustKeyRecord } from './trust.js';
import { parseBatchPayload, verifyBatchInclusion, type BatchPayload } from './batch.js';
import { COSE_ALG, CUSTOMER_ISSUER_ALLOWED_ALGS, HYPEREUM_OPERATED_ALLOWED_ALGS, sha256, type CoseAlg } from './keys.js';

export { canonicalizeJson };
export type { CheckResult, CheckStatus, FetchFailure, UnavailableReason, Verdict } from './checks.js';
export type { ConfirmationLevel, CounterpartyConfirmation, CounterpartyKey } from './bilateral.js';

const CUSTOMER_ISSUER_EXTENDED_ALGS: readonly CoseAlg[] = [
  ...CUSTOMER_ISSUER_ALLOWED_ALGS,
  COSE_ALG.MLDSA44,
  COSE_ALG.MLDSA65,
  COSE_ALG.MLDSA87,
];

export interface IssuerTrust {
  kid: string;
  key?: KeyObject | undefined;
  mlDsaPublicKey?: Buffer | undefined;
  alg: CoseAlg;
  tier?: 'T0' | 'T1' | 'T2' | 'T3' | string | null | undefined;
  display: string; // domain (T1), legal entity + LEI (T2/T3)
  revoked?: boolean;
  operatedBy?: 'hypereum' | 'customer' | string | null | undefined;
  /** Trust file version 2: the opaque id of the issuer this key belongs to. */
  issuerId?: string;
  /** Trust file version 2: the domain the issuer proved it controls, or null when it proved none. */
  verifiedDomain?: string | null;
}

const HYPEREUM_ISSUER_DOMAIN_PATTERNS = [
  /(?:^|\.|:\/\/)(?:[a-z0-9-]+\.)*hivemindax\.com(?:\/|$)/i,
  /(?:^|\.|:\/\/)(?:[a-z0-9-]+\.)*hypereum\.ai(?:\/|$)/i,
  /^urn:hivemind:ax:/i,
  /^hivemind\s+ax\b/i,
];

/**
 * Returns whether the issuer is treated as Hypereum-operated. Explicit operator values
 * take precedence over key ID and domain hints. Hypereum-operated keys (log checkpoint
 * and receipt keys, Hivemind AX issuer keys) require EdDSA (-8). Customer statements
 * allow CUSTOMER_ISSUER_ALLOWED_ALGS (EdDSA, ES256, ES384) plus ML-DSA-44, -65 and -87.
 */
export function isHypereumOperatedIssuer(
  issuer: Pick<IssuerTrust, 'kid' | 'display' | 'operatedBy'>,
  cwtIss?: string,
): boolean {
  if (typeof issuer.operatedBy === 'string') {
    const norm = issuer.operatedBy.trim().toLowerCase();
    if (norm === 'hypereum') return true;
    if (norm === 'customer') return false;
  }
  if (
    issuer.kid.startsWith('hm_prod_receipts_ed25519_') ||
    issuer.kid.startsWith('hypereum-') ||
    issuer.kid.startsWith('hivemind-ax')
  ) {
    return true;
  }
  const display = issuer.display ?? '';
  const iss = cwtIss ?? '';
  return HYPEREUM_ISSUER_DOMAIN_PATTERNS.some((re) => re.test(display) || re.test(iss));
}

export interface TrustRoots {
  issuers: Map<string, IssuerTrust>;
  logKeys: Map<string, { key: KeyObject; alg: CoseAlg }>; // by log kid
  noteVerifiers: string[]; // log + witness signed-note verifiers
  witnessPolicy: WitnessPolicy | null;
  counterSigners?: Map<string, { key: KeyObject; alg: CoseAlg }>; // classical countersignature keys by kid
  mlDsaCounterSigners?: Map<string, { publicKey: Buffer; alg: CoseAlg }>; // ML-DSA (RFC 9964) countersigners
  canonicalJson?: string;
  /** 2 when these roots come from a version 2 trust file. */
  format?: 1 | 2;
  /** Version 2: every key the file lists, with its validity window, by kid. */
  keys?: Map<string, TrustKeyRecord>;
  /** Version 2: each log origin with the one key it signs with. */
  logs?: Array<{ origin: string; kid: string; operator: string }>;
  /** Version 2: issuers by opaque id. */
  issuerRecords?: Map<string, { id: string; kids: string[]; verifiedDomain: string | null; complete: boolean }>;
  /** Version 2: the witnesses with their operators. */
  witnesses?: Array<{ name: string; verifier: string; operator: string; independent: boolean }>;
  /** Version 2: the checks a VERIFIED verdict needs. */
  requiredChecks?: CheckName[];
  /** Version 2: whether the trust root's signature over the file verified. */
  trustFileSignature?: TrustFileSignatureStatus;
  /** Optional pinned RFC 3161 TSA root/signer certificate PEMs. */
  trustedTsaCertPems?: string[];
  /** Optional pinned bilateral counterparty public keys (by kid). */
  counterpartyKeys?: Map<string, CounterpartyKey>;
}

export interface VerifyInput {
  statement: Buffer; // transparent statement (may carry receipts)
  detachedPayload?: Buffer;
  checkpoint?: string; // cosigned checkpoint text the receipt proves against
  /**
   * When the receipt was issued against an older checkpoint than the one
   * supplied: the root at receipt time plus an RFC 9162 consistency proof
   * from that root to the supplied checkpoint root.
   */
  consistencyChain?: {
    rootAtReceipt: Buffer;
    proof: { firstSize: number; secondSize: number; hashes: Buffer[] };
  };
  disclosure?: Disclosure;
  batch?: { proof: { treeSize: number; leafIndex: number; hashes: Buffer[] }; capsuleBytes: Buffer };
  timestampCheck?: (statement: ParsedSign1) => CheckResult;
  /** Optional RFC 3161 TimeStampToken DER attached to the receipt/bundle. */
  timestampToken?: Buffer;
  /** Optional pinned RFC 3161 TSA root/signer certificate PEMs (merged with trust.trustedTsaCertPems). */
  trustedTsaCertPems?: string[];
  /** Optional bilateral counterparty confirmation (W2) attached to the receipt/bundle. */
  counterpartyConfirmation?: CounterpartyConfirmation | Buffer;
  /** Optional trusted counterparty keys for verifying bilateral confirmations. */
  counterpartyKeys?: ReadonlyMap<string, CounterpartyKey> | readonly CounterpartyKey[];
  /**
   * Format 2, when `checkpoint` is a shard checkpoint: its place in the public
   * anchor log (the inclusion of its body, the anchor checkpoint with the
   * witness cosignatures, and optional consistency proofs to newer anchor
   * checkpoints).
   */
  anchor?: { inclusion: InclusionProof; checkpoint: string; consistency?: AnchorConsistencyStep[] };
  /** Bytes the run id binds in the statement's place: a format 2 bundle binds every part it carries. */
  runIdMaterial?: Buffer;
  /**
   * Inputs the caller tried to fetch and could not (the page or the monitor
   * fetches; the verifier never does). The check that needed the input is
   * then unavailable(unreachable) with the host and time, so a network failure
   * never reads as Not verified.
   */
  unreachable?: { checkpoint?: FetchFailure; anchor?: FetchFailure };
}

export interface VerifyReport {
  verdict: Verdict;
  /** Checks needed for this verdict, derived from the trust file's `required_checks` or the version 1 defaults. */
  required_checks: string[];
  run_id: string;
  verification_run_id: string;
  verificationRunId: string;
  verifier_build_id: string | null;
  checks: CheckResult[];
  assertedOnly: string[];
  capsule: Capsule | null;
  batch: BatchPayload | null;
  issuer_tier: string | null;
  issuerTier: string | null;
  log: { origin: string; treeSize: number; leafIndex: number } | null;
  witnessTimes: number[];
  /**
   * When the statement reached the log, in seconds: the log-signed receipt iat, bounded above by the
   * witness quorum attestation time when a quorum has cosigned. Null when no receipt with that time verified.
   * Never the issuer's own time.
   */
  registered_at: number | null;
  /**
   * Confirmation level (W0-W3), derived from verification results.
   * W0 = self-attested intent only; W1 = wire-observed request+response digests; W2 = verified bilateral
   * counterparty confirmation; W3 = verified external public anchor (RFC 3161 QTSP or independent witness anchor).
   * W0 also serves as a fallback for a missing or failed signature or capsule check. Failed checks
   * preclude W2 and W3. W3 can apply without W2. The timestamp branch relies on a
   * passing timestamp check and does not determine the provider's legal qualification.
   */
  confirmation_level: ConfirmationLevel;
  failure_summary: string | null;
  tampered_region: string | null;
}

export interface ResolveVerifierBuildIdOptions {
  readonly selfPath?: string;
  readonly candidates?: readonly string[];
  readonly exists?: (filePath: string) => boolean;
  readonly readFile?: (filePath: string) => Buffer;
}

/**
 * Returns the SHA-256 build hash of the verifier artifact. It tries the running CLI bundle,
 * then candidate bundles, then this module. A missing or unreadable artifact yields `null`
 * without fabricating a fallback digest.
 */
export function resolveVerifierBuildId(opts?: ResolveVerifierBuildIdOptions): string | null {
  try {
    const exists = opts?.exists ?? existsSync;
    const read = opts?.readFile ?? readFileSync;
    const selfPath = opts?.selfPath ?? fileURLToPath(import.meta.url);
    if (selfPath.endsWith('hvr-cli.bundle.mjs') && exists(selfPath)) {
      return createHash('sha256').update(read(selfPath)).digest('hex');
    }
    const candidates = opts?.candidates ?? [
      path.resolve(path.dirname(selfPath), '../../../dist/receipts/hvr-cli.bundle.mjs'),
      path.resolve(process.cwd(), 'dist/receipts/hvr-cli.bundle.mjs'),
    ];
    for (const bundlePath of candidates) {
      if (exists(bundlePath)) {
        return createHash('sha256').update(read(bundlePath)).digest('hex');
      }
    }
    if (!exists(selfPath)) {
      return null;
    }
    return createHash('sha256').update(read(selfPath)).digest('hex');
  } catch {
    return null;
  }
}

export const VERIFIER_BUILD_ID: string | null = resolveVerifierBuildId();

function serializeTrustRootsForHash(trustRoots: unknown): string {
  if (!trustRoots) return '';
  if (typeof trustRoots === 'string') {
    try {
      return canonicalizeJson(JSON.parse(trustRoots));
    } catch {
      return trustRoots.trim();
    }
  }
  if (typeof trustRoots === 'object') {
    const tr = trustRoots as Partial<TrustRoots> & Record<string, unknown>;
    if (typeof tr.canonicalJson === 'string' && tr.canonicalJson.length > 0) {
      return tr.canonicalJson;
    }
    if (tr.issuers instanceof Map && tr.logKeys instanceof Map) {
      const issuers = [...tr.issuers.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([kid, iss]) => ({
          kid,
          alg: iss.alg,
          ...(iss.tier ? { tier: iss.tier } : {}),
          display: iss.display,
        }));
      const log_keys = [...tr.logKeys.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([kid, lk]) => ({ kid, alg: lk.alg }));
      return canonicalizeJson({
        issuers,
        log_keys,
        note_verifiers: tr.noteVerifiers ?? [],
        ...(tr.witnessPolicy ? { witness_policy: tr.witnessPolicy } : {}),
      });
    }
    return canonicalizeJson(trustRoots);
  }
  return String(trustRoots);
}

/**
 * Returns the deterministic verification run ID by this formula.
 * `run_id = "vrun_" + hex(sha256(verifier_build_id || sha256(statement) || sha256(checkpoint) || sha256(trust_roots)))`
 * Each verifier build (browser WASM vs CLI `verify.ts`) binds its own `verifier_build_id`.
 */
export function computeDeterministicRunId(
  statementBytes: Uint8Array,
  checkpointText = '',
  trustRoots?: unknown,
  buildId: string | null = VERIFIER_BUILD_ID,
): string {
  const buildIdBytes = Buffer.from(buildId ?? 'unavailable', 'utf8');
  const stmtHash = createHash('sha256').update(statementBytes).digest();
  const cpNorm = checkpointText.trim().replace(/\r\n/g, '\n');
  const cpHash = createHash('sha256').update(Buffer.from(cpNorm, 'utf8')).digest();
  const trustCanonical = serializeTrustRootsForHash(trustRoots);
  const trustHash = createHash('sha256').update(Buffer.from(trustCanonical, 'utf8')).digest();
  const combined = Buffer.concat([buildIdBytes, stmtHash, cpHash, trustHash]);
  return `vrun_${createHash('sha256').update(combined).digest('hex')}`;
}

export function computeVerificationRunId(material: Buffer | string): string {
  const buf = typeof material === 'string' ? Buffer.from(material, 'utf8') : material;
  return `vrun_${createHash('sha256').update(buf).digest('hex')}`;
}

export function isValidVerificationRunId(value: unknown): value is string {
  return typeof value === 'string' && /^vrun_[0-9a-f]{16,64}$/.test(value);
}

/**
 * Guard for any verification report / badge / seal / verdict helper. A report
 * without a valid `verification_run_id` / `verificationRunId` was not recorded,
 * so nothing may show it as checked: this throws CANNOT_CHECK (run_not_recorded).
 */
export function assertVerificationRunId<
  T extends {
    verification_run_id?: string | undefined;
    verificationRunId?: string | undefined;
  },
>(report: T): T & { verification_run_id: string; verificationRunId: string } {
  const runId = report?.verification_run_id || report?.verificationRunId;
  if (!isValidVerificationRunId(runId)) {
    throw new Error('CANNOT_CHECK: run_not_recorded: missing or invalid verification_run_id');
  }
  return {
    ...report,
    verification_run_id: runId,
    verificationRunId: runId,
  };
}

/**
 * Returns the badge for a report. FAILED reads VERIFICATION_FAILED, even without a run ID.
 * A VERIFIED badge requires a valid run ID and a pass. A pass means verdict VERIFIED or,
 * if the verdict is absent, a true valid or ok flag. In the absence of both a verdict and
 * a pass, the badge is VERIFICATION_FAILED. Other unresolved reports read CANNOT_CHECK.
 */
export function renderVerificationBadge(report: {
  verdict?: Verdict | string | undefined;
  valid?: boolean | undefined;
  ok?: boolean | undefined;
  verification_run_id?: string | undefined;
  verificationRunId?: string | undefined;
}): {
  status: 'VERIFIED' | 'VERIFICATION_FAILED' | 'CANNOT_CHECK';
  verification_run_id: string | null;
  badge: string;
} {
  const runId = report?.verification_run_id || report?.verificationRunId;
  const passed =
    report?.verdict === 'VERIFIED' ||
    (report?.verdict === undefined && (report?.valid === true || report?.ok === true));
  if (report?.verdict === 'FAILED' || (report?.verdict === undefined && !passed)) {
    return { status: 'VERIFICATION_FAILED', verification_run_id: null, badge: 'VERIFICATION_FAILED' };
  }
  if (!passed || !isValidVerificationRunId(runId)) {
    return { status: 'CANNOT_CHECK', verification_run_id: null, badge: 'CANNOT_CHECK' };
  }
  return {
    status: 'VERIFIED',
    verification_run_id: runId,
    badge: `VERIFIED (${runId})`,
  };
}

function check(name: string, ok: boolean, passDetail: string, failDetail: string): CheckResult {
  return { check: name, status: ok ? 'pass' : 'fail', detail: ok ? passDetail : failDetail };
}

/** The shard origin a checkpoint names, or null when its origin is not a shard of an anchor log. */
function shardOriginOf(origin: string): ShardLogOrigin | null {
  try {
    const parsed = parseLogOrigin(origin);
    return parsed.kind === 'shard' ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * The trust file's log entry for an origin: the log itself, or for a shard
 * the anchor log it sits under (the anchor's key signs its shards).
 */
export function logForOrigin(trust: TrustRoots, origin: string): { origin: string; kid: string; operator: string } | null {
  const logs = trust.logs ?? [];
  const exact = logs.find((l) => l.origin === origin);
  if (exact) return exact;
  const shard = shardOriginOf(origin);
  if (!shard) return null;
  return logs.find((l) => l.origin === shard.anchor.origin) ?? null;
}

/**
 * The log key a receipt may be checked with. Under a version 2 trust file
 * the key must be the one the file assigns to the checkpoint's log; under a
 * version 1 file any pinned log key is looked up by the receipt's kid.
 */
function logKeyForReceipt(
  trust: TrustRoots,
  receipt: ScittReceipt,
  checkpointOrigin: string,
): { key: KeyObject; alg: CoseAlg } | null {
  if (trust.logs) {
    const log = logForOrigin(trust, checkpointOrigin);
    if (!log || log.kid !== receipt.logKid) return null;
  }
  return trust.logKeys.get(receipt.logKid) ?? null;
}

/** Signed-note verifiers named `name` with an Ed25519 log key (type 0x01). */
function ed25519LogVerifiersNamed(trust: TrustRoots, name: string): Array<{ verifier: string; raw: Buffer }> {
  const out: Array<{ verifier: string; raw: Buffer }> = [];
  for (const v of trust.noteVerifiers) {
    let parsedVerifier: ReturnType<typeof parseNoteVerifierString>;
    try {
      parsedVerifier = parseNoteVerifierString(v);
    } catch {
      continue;
    }
    if (parsedVerifier.name === name && parsedVerifier.keyType === NOTE_KEY_ED25519 && parsedVerifier.publicKeyRaw.length === 32) {
      out.push({ verifier: v, raw: Buffer.from(parsedVerifier.publicKeyRaw) });
    }
  }
  return out;
}

/** The anchor log's key, renamed to the shard's origin: the key a shard checkpoint must be signed with. */
function shardLogVerifiers(trust: TrustRoots, shard: ShardLogOrigin): string[] {
  return ed25519LogVerifiersNamed(trust, shard.anchor.origin).map((v) =>
    noteVerifierString(shard.origin, NOTE_KEY_ED25519, v.raw),
  );
}

/** The witness keys (type 0x04) among the pinned verifiers. */
function witnessVerifiers(trust: TrustRoots): string[] {
  return trust.noteVerifiers.filter((v) => {
    try {
      return parseNoteVerifierString(v).keyType === NOTE_KEY_COSIGNATURE;
    } catch {
      return false;
    }
  });
}

/**
 * The witness quorum, counted on a checkpoint that holds the entry. The quorum is the trust file's value, never a
 * constant here, so raising it takes a new trust file and no new verifier. Fewer cosignatures than the quorum are
 * insufficient to establish a failure. Cosignature lines sit outside what the log signs and can be stripped.
 * A witness that is down may cosign later. The check is unavailable (not yet witnessed) until the quorum
 * signs this checkpoint or a newer checkpoint shown consistent with it.
 */
function witnessQuorumCheck(trust: TrustRoots, validWitnesses: readonly string[]): CheckResult {
  const policy = trust.witnessPolicy;
  if (!policy) {
    return unavailable('witness_quorum', 'trust_root_missing', 'no witness policy pinned by this relying party');
  }
  const named = new Set(policy.witnesses.map((w) => w.name));
  const counted = new Set(validWitnesses.filter((name) => named.has(name))).size;
  const detail = `${counted} cosignatures, ${policy.quorum} required`;
  return quorumSatisfied(policy, validWitnesses)
    ? { check: 'witness_quorum', status: 'pass', detail }
    : unavailable('witness_quorum', 'not_yet_witnessed', `${detail}: the quorum has not cosigned this checkpoint yet`);
}

/**
 * Whether a witness from outside the log operator cosigned the checkpoint that holds the entry. A
 * witness counts as outside only when the trust file marks it independent and its operator is not the operator of
 * the log whose checkpoint it cosigned: a witness the log's own operator runs never counts, whatever the file says of
 * it. When no outside witness is listed, the check cannot run ("no outside witness yet"). It reads skip
 * unless the trust file requires it, in which case the verdict is CANNOT_CHECK absent a separate failure.
 */
function witnessIndependenceCheck(trust: TrustRoots, logOrigin: string, validWitnesses: readonly string[]): CheckResult {
  const log = logForOrigin(trust, logOrigin);
  if (!log) {
    return unavailable('witness_independence', 'trust_root_missing', `the trust file names no operator for the log ${logOrigin}`);
  }
  const outside = (trust.witnesses ?? []).filter((w) => isOutsideWitness(w, log.operator));
  if (outside.length === 0) return unavailable('witness_independence', 'not_yet_witnessed', 'no outside witness yet');
  const cosigned = outside.filter((w) => validWitnesses.includes(w.name));
  if (cosigned.length === 0) {
    return unavailable(
      'witness_independence',
      'not_yet_witnessed',
      `none of the ${outside.length} outside witnesses has cosigned this checkpoint yet`,
    );
  }
  return {
    check: 'witness_independence',
    status: 'pass',
    detail: `cosigned by ${cosigned.map((w) => `${w.name} (${w.operator})`).join(', ')}, outside ${log.operator}, which runs the log`,
  };
}

/** A time in words a person reads (UTC), never the raw seconds. */
function utcText(seconds: number): string {
  return new Date(seconds * 1000).toUTCString();
}

/**
 * Computes the witness quorum attestation time, the earliest time at which a full quorum of distinct policy
 * witnesses attested to the checkpoint. Returns null without a valid policy or enough signatures.
 *
 * With quorum > 1, using `min(...allWitnesses)` would let a single rogue witness
 * backdate its timestamp to bypass key revocation. Deduplicates by witness name (taking the latest
 * timestamp per witness) and takes the `(quorum - 1)`-th timestamp in ascending order. When
 * `witness_independence` is required and independent outside witnesses cosigned, ensures the quorum time
 * is at least the earliest independent outside witness timestamp.
 */
function computeWitnessQuorumTime(
  trust: TrustRoots,
  logOrigin: string,
  validCosignatures: readonly CosignatureResult[],
): number | null {
  const policy = trust.witnessPolicy;
  if (!policy || !Number.isSafeInteger(policy.quorum) || policy.quorum <= 0) return null;
  const known = new Set(policy.witnesses.map((w) => w.name));
  const perWitness = new Map<string, number>();
  for (const c of validCosignatures) {
    if (!c.valid || !known.has(c.name)) continue;
    const prev = perWitness.get(c.name);
    if (prev === undefined || c.timestamp > prev) {
      perWitness.set(c.name, c.timestamp);
    }
  }
  if (perWitness.size < policy.quorum) return null;
  const sorted = [...perWitness.values()].sort((a, b) => a - b);
  let quorumTime = sorted[policy.quorum - 1]!;
  if (trust.format === 2 && requiredChecksOf(trust).includes('witness_independence')) {
    const log = logForOrigin(trust, logOrigin);
    if (log) {
      const outsideTimes: number[] = [];
      for (const w of trust.witnesses ?? []) {
        if (isOutsideWitness(w, log.operator)) {
          const ts = perWitness.get(w.name);
          if (ts !== undefined) outsideTimes.push(ts);
        }
      }
      if (outsideTimes.length > 0) {
        quorumTime = Math.max(quorumTime, Math.min(...outsideTimes));
      }
    }
  }
  return quorumTime;
}

/** Checks a single key's [validFrom, validUntil) / revokedAt window against the registration bounds. */
function checkKeyWindow(
  rolePrefix: '' | 'log ',
  kid: string,
  key: TrustKeyRecord,
  upperBoundTime: number,
  lowerBoundTime: number,
): CheckResult {
  if (key.revokedAt !== null && upperBoundTime >= key.revokedAt) {
    const why = key.reason !== null ? ` (${key.reason})` : '';
    return {
      check: 'key_validity',
      status: 'fail',
      detail: `${rolePrefix}key ${kid} was revoked on ${utcText(key.revokedAt)}${why}, and the statement reached the log on ${utcText(upperBoundTime)}`,
    };
  }
  if (key.validUntil !== null && upperBoundTime >= key.validUntil) {
    return {
      check: 'key_validity',
      status: 'fail',
      detail: `${rolePrefix}key ${kid} was valid until ${utcText(key.validUntil)}, and the statement reached the log on ${utcText(upperBoundTime)}`,
    };
  }
  if (lowerBoundTime < key.validFrom) {
    return {
      check: 'key_validity',
      status: 'fail',
      detail: `${rolePrefix}key ${kid} became valid on ${utcText(key.validFrom)}, and the statement reached the log on ${utcText(lowerBoundTime)}`,
    };
  }
  return {
    check: 'key_validity',
    status: 'pass',
    detail: `${rolePrefix}key ${kid} was valid when the statement reached the log on ${utcText(upperBoundTime)}`,
  };
}

/**
 * Checks whether the statement's issuer key and the log signing key were both valid
 * when the statement reached the log. The upper and lower bounds guard against backdating.
 * - When a witness quorum attested (`witnessQuorumTime !== null`), revocation and expiry (`revoked_at`, `valid_until`)
 *   are enforced against `witnessQuorumTime`. Using `min(registeredIat, witnessQuorumTime)` would let a compromised
 *   log backdate `receipt.iat < revoked_at`. With quorum > 1, a single earlier timestamp cannot replace a quorum.
 * - When no witness quorum exists (`witnessQuorumTime === null`), `registeredIat` is checked directly against
 *   `[valid_from, revoked_at)` and `valid_until`.
 * - Lower bound `valid_from` is enforced against `min(registeredIat, witnessQuorumTime)` so neither the log nor
 *   witnesses can register a statement before the key became valid.
 * - Both the issuer key (`kid`) and the log signing key (`verifiedLogKid`) must be valid.
 */
function keyValidityCheck(
  trust: TrustRoots,
  kid: string,
  claimedIssuer: string | undefined,
  signerKnown: boolean,
  registeredIat: number | null,
  witnessQuorumTime: number | null,
  verifiedLogKid: string | null,
  absent: CheckResult,
): CheckResult {
  const upperBoundTime = witnessQuorumTime !== null ? witnessQuorumTime : registeredIat;
  const lowerBoundTime =
    registeredIat === null
      ? witnessQuorumTime
      : witnessQuorumTime === null
        ? registeredIat
        : Math.min(registeredIat, witnessQuorumTime);

  // Enforce log signing key validity whenever a receipt verified with a log key.
  let logKeyFail: CheckResult | null = null;
  let logKeyUnavailable: CheckResult | null = null;
  if (verifiedLogKid !== null && registeredIat !== null && upperBoundTime !== null && lowerBoundTime !== null) {
    const logKeyRec = trust.keys?.get(verifiedLogKid);
    if (!logKeyRec) {
      logKeyUnavailable = unavailable(
        'key_validity',
        'trust_root_missing',
        `the trust file gives log key ${verifiedLogKid} no validity window`,
      );
    } else {
      const logCheck = checkKeyWindow('log ', verifiedLogKid, logKeyRec, upperBoundTime, lowerBoundTime);
      if (logCheck.status === 'fail') logKeyFail = logCheck;
    }
  }

  if (!signerKnown) {
    const unknownRes = unknownIssuerKey(trust, kid, claimedIssuer, 'key_validity');
    if (unknownRes.status === 'fail') return unknownRes;
    if (logKeyFail) return logKeyFail;
    return unknownRes;
  }
  const key = trust.keys?.get(kid);
  if (!key) {
    if (logKeyFail) return logKeyFail;
    return unavailable('key_validity', 'trust_root_missing', `the trust file gives key ${kid} no validity window`);
  }
  if (registeredIat === null || upperBoundTime === null || lowerBoundTime === null) return absent;
  const issuerCheck = checkKeyWindow('', kid, key, upperBoundTime, lowerBoundTime);
  if (issuerCheck.status === 'fail') return issuerCheck;
  if (logKeyFail) return logKeyFail;
  if (logKeyUnavailable) return logKeyUnavailable;
  return issuerCheck;
}

/** Inserts `result` right after the last check named `after`, or at the end if absent, preserving report order. */
function insertAfter(checks: CheckResult[], after: string, result: CheckResult): void {
  const at = checks.map((c) => c.check).lastIndexOf(after);
  checks.splice(at === -1 ? checks.length : at + 1, 0, result);
}

interface AnchorResult {
  ok: boolean;
  detail: string;
  /**
   * When `ok`: the newest anchor checkpoint shown consistent with the one holding the shard, whose cosignatures
   * count. Null otherwise: no cosignature counts on an anchor checkpoint not shown to hold the shard checkpoint.
   */
  witnessedCheckpoint: string | null;
}

/**
 * The shard checkpoint must be an entry of the public anchor log: its body is
 * the entry, the inclusion proof leads to the anchor checkpoint's root, the
 * anchor checkpoint is signed by the anchor log's key, and each newer anchor
 * checkpoint, when given, is signed and consistent with the one before.
 * The caller handles a missing anchor proof (unavailable) before this runs.
 */
function verifyAnchor(
  trust: TrustRoots,
  shard: ShardLogOrigin,
  shardCheckpointText: string,
  anchor: NonNullable<VerifyInput['anchor']>,
): AnchorResult {
  try {
    const entry = anchorEntryFromShardCheckpoint(shardCheckpointText);
    const { checkpoint: first } = parseCheckpoint(anchor.checkpoint);
    if (first.origin !== shard.anchor.origin) {
      return {
        ok: false,
        detail: `the anchor checkpoint is from ${first.origin}, not from ${shard.anchor.origin}`,
        witnessedCheckpoint: null,
      };
    }
    const anchorLog = ed25519LogVerifiersNamed(trust, shard.anchor.origin).map((v) => v.verifier);
    if (!verifyCheckpointSignatures(anchor.checkpoint, anchorLog).logValid) {
      return { ok: false, detail: 'the anchor checkpoint signature does not verify', witnessedCheckpoint: null };
    }
    if (anchor.inclusion.treeSize !== first.treeSize) {
      return {
        ok: false,
        detail: `the anchor inclusion proof is for tree size ${anchor.inclusion.treeSize}, the anchor checkpoint has ${first.treeSize}`,
        witnessedCheckpoint: null,
      };
    }
    if (!verifyInclusionProof(anchorEntryLeafHash(entry), anchor.inclusion, first.root)) {
      return {
        ok: false,
        detail: 'the shard checkpoint is not an entry under the anchor checkpoint root',
        witnessedCheckpoint: null,
      };
    }
    let newestText = anchor.checkpoint;
    let newest = first;
    const steps = anchor.consistency ?? [];
    for (let n = 0; n < steps.length; n++) {
      const step = steps[n]!;
      const { checkpoint: next } = parseCheckpoint(step.checkpoint);
      const label = `newer anchor checkpoint ${n + 1}`;
      if (next.origin !== first.origin) {
        return { ok: false, detail: `${label} is from ${next.origin}, not from ${first.origin}`, witnessedCheckpoint: null };
      }
      if (!verifyCheckpointSignatures(step.checkpoint, anchorLog).logValid) {
        return { ok: false, detail: `${label}: signature does not verify`, witnessedCheckpoint: null };
      }
      if (
        step.proof.firstSize !== newest.treeSize ||
        step.proof.secondSize !== next.treeSize ||
        !verifyConsistency(step.proof, newest.root, next.root)
      ) {
        return { ok: false, detail: `${label}: consistency proof does not verify`, witnessedCheckpoint: null };
      }
      newestText = step.checkpoint;
      newest = next;
    }
    const newer = steps.length === 0 ? '' : `, consistent with ${steps.length} newer anchor checkpoint${steps.length === 1 ? '' : 's'}`;
    return {
      ok: true,
      detail: `the shard checkpoint is entry ${anchor.inclusion.leafIndex} of ${first.treeSize} in ${first.origin}${newer}`,
      witnessedCheckpoint: newestText,
    };
  } catch (e) {
    return { ok: false, detail: (e as Error).message, witnessedCheckpoint: null };
  }
}

/**
 * Whether the trust root signed the version 2 trust file. A file nobody
 * signed, or signed by a root this verifier does not pin, is not a failure of
 * the receipt but an unavailable check. When required, this precludes VERIFIED
 * and gives CANNOT_CHECK unless a separate check failed.
 */
function trustFileCheck(status: TrustFileSignatureStatus | undefined): CheckResult {
  switch (status) {
    case 'pass':
      return { check: 'trust_file', status: 'pass', detail: 'the trust file is signed by a pinned trust root' };
    case 'fail':
      return { check: 'trust_file', status: 'fail', detail: 'the trust file signature does not verify' };
    case 'unsigned':
      return unavailable(
        'trust_file',
        'input_missing',
        'the trust file is not signed: its keys are trusted only because the caller supplied it',
      );
    case 'root_missing':
      return unavailable(
        'trust_file',
        'trust_root_missing',
        'the trust root that signed this trust file is not pinned here: its keys are trusted only because the caller supplied it',
      );
    default:
      return unavailable('trust_file', 'trust_root_missing', 'the trust file signature was not checked against a trust root');
  }
}

/**
 * The checks a VERIFIED verdict needs under these trust roots: a version 2
 * trust file's `required_checks` plus `trust_file` unless explicitly unsigned,
 * or version 1's fixed set (with `witness_quorum` when the file pins a witness
 * policy). The set is independent of which checks happened to run.
 */
export function requiredChecksOf(trust: TrustRoots): CheckName[] {
  if (trust.format === 2) {
    // A missing list is a broken v2 input. Requiring every check makes any missing one block VERIFIED.
    if (!trust.requiredChecks) return [...CHECK_NAMES];
    const required = [...trust.requiredChecks];
    // Anti-downgrade guard: a signed or unchecked Trust File v2 must never strip 'trust_file' from its own
    // required_checks to bypass BUILT_IN_TRUST_ROOTS or caller-pinned trust roots. Only an explicitly unsigned
    // Trust File v2 can omit it, whether caller-supplied (e.g., archived retired v1 log keys) or allowed as embedded trust.
    if (trust.trustFileSignature !== 'unsigned' && !required.includes('trust_file')) {
      required.push('trust_file');
    }
    return required;
  }
  const required: CheckName[] = [...V1_REQUIRED_CHECKS];
  if (trust.witnessPolicy) required.push('witness_quorum');
  return required;
}

/** The checks a log entry proof can carry: it has no receipt, capsule, disclosure or anchor proof. */
const LOG_ENTRY_CHECKS: readonly CheckName[] = [
  'envelope',
  'trust_file',
  'issuer_identity',
  'signature',
  'key_validity',
  'inclusion',
  'checkpoint_signature',
  'witness_quorum',
  'witness_independence',
];

/**
 * The checks a VERIFIED verdict on a log entry needs: those the trust file
 * requires that a log entry can carry (a version 1 file: its fixed set without
 * the capsule).
 */
export function requiredLogEntryChecksOf(trust: TrustRoots): CheckName[] {
  return requiredChecksOf(trust).filter((c) => LOG_ENTRY_CHECKS.includes(c));
}

/** The signature check when no key in the trust file can decide it. */
const SIGNATURE_WITHOUT_KEY = (kid: string): CheckResult =>
  unavailable('signature', 'trust_root_missing', `no key ${kid} in the trust file to check the signature with`);

/**
 * An issuer key the trust file does not hold. It is evidence against the
 * statement only when the trust file says it lists every key of the issuer the
 * statement names (its CWT iss is that issuer's id) and `complete` is true for
 * it; otherwise the key may simply be newer than the file the caller pinned.
 * The same answer holds for the signer's identity and for its key's validity.
 */
function unknownIssuerKey(
  trust: TrustRoots,
  kid: string,
  claimedIssuer: string | undefined,
  name: 'issuer_identity' | 'key_validity' = 'issuer_identity',
): CheckResult {
  const record =
    trust.format === 2 && trust.issuerRecords && typeof claimedIssuer === 'string'
      ? trust.issuerRecords.get(claimedIssuer)
      : undefined;
  if (record && record.complete) {
    return {
      check: name,
      status: 'fail',
      detail: `issuer ${record.id} has no key ${kid}: the trust file lists every key that issuer has used`,
    };
  }
  if (record) {
    return unavailable(
      name,
      'trust_root_missing',
      `key ${kid} is not in this trust file, which does not list every key of issuer ${record.id}`,
    );
  }
  return unavailable(
    name,
    'trust_root_missing',
    `unknown issuer key ${kid}: this trust file does not hold it, nor list every key of the issuer the statement names`,
  );
}

/**
 * The signer's identity, for a key the trust file holds. It fails when the key is
 * revoked (a version 1 file), and when the trust file binds the key to one issuer
 * id while the statement's CWT iss names another: a statement never verifies under
 * an issuer other than the one it names. Only a version 2 file binds a key to an
 * issuer id, and only a CWT iss in the issuer-id form names one; no CWT iss, or one
 * in another form (the ingest route also accepts the shard origin there), leaves
 * the identity to the key alone. The CWT iss is read as `parseSign1` reads it, the
 * same reading that decides which issuer an unknown key is held against.
 */
function issuerIdentityCheck(
  issuer: IssuerTrust | undefined,
  kid: string,
  claimedIssuer: string | undefined,
  passDetail: string,
  revokedDetail: string,
): CheckResult {
  if (issuer?.revoked) return { check: 'issuer_identity', status: 'fail', detail: revokedDetail };
  const bound = issuer?.issuerId;
  if (
    typeof bound === 'string' &&
    typeof claimedIssuer === 'string' &&
    ISSUER_ID_RE.test(claimedIssuer) &&
    claimedIssuer !== bound
  ) {
    return {
      check: 'issuer_identity',
      status: 'fail',
      detail: `signer key ${kid} belongs to issuer ${bound}; the statement names issuer ${claimedIssuer}`,
    };
  }
  return { check: 'issuer_identity', status: 'pass', detail: passDetail };
}

/** One entry of a log with its inclusion proof and the checkpoint it proves against. */
export interface LogEntryProof {
  /** The entry exactly as the log stored it: a COSE_Sign1 with its payload. */
  entry: Buffer;
  inclusion: InclusionProof;
  checkpoint: string;
}

function verifyStatementSignature(
  parsed: ParsedSign1,
  signer: { key?: KeyObject | undefined; mlDsaPublicKey?: Buffer | undefined; alg: CoseAlg },
  detachedPayload?: Buffer,
): boolean {
  if (signer.mlDsaPublicKey) {
    if (detachedPayload !== undefined && parsed.payload !== null) return false;
    const payload = detachedPayload ?? parsed.payload;
    if (!payload) return false;
    const toVerify = sigStructure('Signature1', parsed.protectedBytes, Buffer.alloc(0), payload);
    return mlDsaVerify(parsed.alg, signer.mlDsaPublicKey, toVerify, parsed.signature);
  }
  if (!signer.key) return false;
  return verifySign1(parsed, signer.key, detachedPayload ? { detachedPayload } : {});
}

/**
 * Returns a verification report for one log entry offline, without its receipt.
 * The entry is a COSE_Sign1 signed by a trust file key (an issuer's, or the log's
 * own for policy records). Checks cover leaf inclusion in the checkpoint, the log
 * signature and witness quorum. This lets callers check archived logs whose
 * receipts were not kept with their entries.
 */
export function verifyLogEntry(proof: LogEntryProof, trust: TrustRoots): VerifyReport {
  const runId = computeDeterministicRunId(proof.entry, proof.checkpoint, trust);
  const required = requiredLogEntryChecksOf(trust);
  let parsed: ParsedSign1;
  try {
    parsed = parseSign1(proof.entry);
  } catch (e) {
    return envelopeFailure(runId, (e as Error).message, required);
  }
  const checks: CheckResult[] = [check('envelope', true, 'COSE_Sign1 parses in strict deterministic CBOR', '')];
  if (trust.format === 2) checks.push(trustFileCheck(trust.trustFileSignature));
  let issuerTier: string | null = null;
  const issuer = trust.issuers.get(parsed.kid);
  const logKey = trust.logKeys.get(parsed.kid);
  if (!issuer && !logKey) {
    checks.push(unknownIssuerKey(trust, parsed.kid, parsed.cwt?.iss), SIGNATURE_WITHOUT_KEY(parsed.kid));
  } else {
    const signer = issuer
      ? { key: issuer.key, mlDsaPublicKey: issuer.mlDsaPublicKey, alg: issuer.alg }
      : { key: logKey!.key, alg: logKey!.alg };
    issuerTier = issuer
      ? typeof issuer.issuerId === 'string'
        ? `issuer ${issuer.issuerId}`
        : issuer.display
      : `log key ${parsed.kid}`;
    checks.push(issuerIdentityCheck(issuer, parsed.kid, parsed.cwt?.iss, issuerTier, `signer key ${parsed.kid} is revoked`));
    const allowed: readonly number[] =
      !issuer || isHypereumOperatedIssuer(issuer, parsed.cwt?.iss)
        ? HYPEREUM_OPERATED_ALLOWED_ALGS
        : CUSTOMER_ISSUER_EXTENDED_ALGS;
    const algOk = allowed.includes(parsed.alg) && signer.alg === parsed.alg;
    checks.push(
      algOk && parsed.payload === null
        ? unavailable('signature', 'input_missing', 'the entry has a detached payload, which a log entry check cannot read')
        : check(
            'signature',
            algOk && verifyStatementSignature(parsed, signer),
            `COSE signature verifies (alg ${parsed.alg})`,
            !algOk ? `algorithm ${parsed.alg} is not allowed for this signer` : 'COSE signature does not verify',
          ),
    );
  }
  if (trust.format === 2) {
    // A log entry is checked without its receipt, so no registration time: the key's window cannot be compared.
    checks.push(
      keyValidityCheck(
        trust,
        parsed.kid,
        parsed.cwt?.iss,
        Boolean(issuer || logKey),
        null,
        null,
        null,
        unavailable('key_validity', 'input_missing', 'a log entry is checked without its receipt: nothing gives the time it reached the log'),
      ),
    );
  }
  let logInfo: VerifyReport['log'] = null;
  let witnessTimes: number[] = [];
  try {
    const { checkpoint } = parseCheckpoint(proof.checkpoint);
    logInfo = { origin: checkpoint.origin, treeSize: checkpoint.treeSize, leafIndex: proof.inclusion.leafIndex };
    const included =
      proof.inclusion.treeSize === checkpoint.treeSize && verifyInclusionProof(leafHash(proof.entry), proof.inclusion, checkpoint.root);
    checks.push(
      check(
        'inclusion',
        included,
        `the entry is leaf ${proof.inclusion.leafIndex} of ${checkpoint.treeSize} (${checkpoint.origin})`,
        'the entry is not included under the checkpoint root',
      ),
    );
    const sig = verifyCheckpointSignatures(proof.checkpoint, trust.noteVerifiers);
    checks.push(check('checkpoint_signature', sig.logValid, 'log signed the checkpoint', 'log checkpoint signature does not verify'));
    const cosigned = sig.cosignatures.filter((c) => c.valid);
    witnessTimes = cosigned.map((c) => c.timestamp);
    checks.push(witnessQuorumCheck(trust, cosigned.map((c) => c.name)));
    if (trust.format === 2) checks.push(witnessIndependenceCheck(trust, checkpoint.origin, cosigned.map((c) => c.name)));
  } catch (e) {
    checks.push({ check: 'inclusion', status: 'fail', detail: (e as Error).message });
  }
  const decided = decide(checks, required, runId);
  const failed = decided.verdict === 'FAILED' ? decided.checks.find((c) => c.status === 'fail') : undefined;
  return {
    verdict: decided.verdict,
    required_checks: required,
    run_id: runId,
    verification_run_id: runId,
    verificationRunId: runId,
    verifier_build_id: VERIFIER_BUILD_ID,
    checks: decided.checks,
    assertedOnly: [],
    capsule: null,
    batch: null,
    issuer_tier: null,
    issuerTier,
    log: logInfo,
    witnessTimes,
    registered_at: null,
    confirmation_level: 'W0',
    failure_summary: failed ? `First failing check: ${failed.check} (${failed.detail}).` : null,
    tampered_region: failed ? failed.check : null,
  };
}

/** The report when the envelope itself does not parse: one failing check, nothing else read. */
function envelopeFailure(runId: string, detail: string, required: string[]): VerifyReport {
  return {
    verdict: 'FAILED',
    required_checks: required,
    run_id: runId,
    verification_run_id: runId,
    verificationRunId: runId,
    verifier_build_id: VERIFIER_BUILD_ID,
    checks: [{ check: 'envelope', status: 'fail', detail }],
    assertedOnly: [],
    capsule: null,
    batch: null,
    issuer_tier: null,
    issuerTier: null,
    log: null,
    witnessTimes: [],
    registered_at: null,
    confirmation_level: 'W0',
    failure_summary: 'First failing check: envelope parse failed (tampered region: protected header).',
    tampered_region: 'protected header',
  };
}

/** The report when the input is a format this verifier does not read: nothing failed, nothing could be checked. */
function unsupportedEnvelope(runId: string, detail: string, required: string[]): VerifyReport {
  const decided = decide([unavailable('envelope', 'unsupported', detail)], required, runId);
  return {
    verdict: decided.verdict,
    required_checks: required,
    run_id: runId,
    verification_run_id: runId,
    verificationRunId: runId,
    verifier_build_id: VERIFIER_BUILD_ID,
    checks: decided.checks,
    assertedOnly: [],
    capsule: null,
    batch: null,
    issuer_tier: null,
    issuerTier: null,
    log: null,
    witnessTimes: [],
    registered_at: null,
    confirmation_level: 'W0',
    failure_summary: null,
    tampered_region: null,
  };
}

/**
 * Returns a verification report for a `.hvr` file of either format. Format 1 is the bare transparent
 * statement and needs its checkpoint from the caller. Format 2 can carry the
 * shard checkpoint, its place under the anchor log and the cosigned anchor
 * checkpoint; its run id binds the whole bundle.
 */
export function verifyBundle(
  bytes: Uint8Array,
  trust: TrustRoots,
  opts: {
    checkpoint?: string;
    disclosure?: Disclosure;
    detachedPayload?: Buffer;
    unreachable?: VerifyInput['unreachable'];
    trustedTsaCertPems?: string[];
    counterpartyConfirmation?: CounterpartyConfirmation | Buffer;
    counterpartyKeys?: ReadonlyMap<string, CounterpartyKey> | readonly CounterpartyKey[];
  } = {},
): VerifyReport {
  const extra = {
    ...(opts.disclosure ? { disclosure: opts.disclosure } : {}),
    ...(opts.detachedPayload ? { detachedPayload: opts.detachedPayload } : {}),
    ...(opts.unreachable ? { unreachable: opts.unreachable } : {}),
    ...(opts.trustedTsaCertPems ? { trustedTsaCertPems: opts.trustedTsaCertPems } : {}),
    ...(opts.counterpartyKeys ? { counterpartyKeys: opts.counterpartyKeys } : {}),
  };
  let decoded: ReturnType<typeof decodeBundleAnyFormat>;
  try {
    decoded = decodeBundleAnyFormat(bytes);
  } catch (e) {
    const runId = computeDeterministicRunId(bytes, '', trust);
    const newer = newerBundleVersion(bytes);
    if (newer !== null) {
      return unsupportedEnvelope(runId, `bundle format ${newer} is newer than this verifier reads`, requiredChecksOf(trust));
    }
    return envelopeFailure(runId, `bundle does not decode: ${(e as Error).message}`, requiredChecksOf(trust));
  }
  const b = decoded.bundle;
  if (decoded.format === 1) {
    return verifyReceiptBundle(
      {
        statement: b.statement,
        ...(opts.checkpoint ? { checkpoint: opts.checkpoint } : {}),
        ...(opts.counterpartyConfirmation ? { counterpartyConfirmation: opts.counterpartyConfirmation } : {}),
        ...extra,
      },
      trust,
    );
  }
  const shardCheckpoint = b.shardCheckpoint !== null ? b.shardCheckpoint : opts.checkpoint;
  const counterpartyConfirmation =
    opts.counterpartyConfirmation !== undefined
      ? opts.counterpartyConfirmation
      : b.counterpartyConfirmation !== undefined && b.counterpartyConfirmation !== null
        ? b.counterpartyConfirmation
        : undefined;
  return verifyReceiptBundle(
    {
      statement: b.statement,
      ...(shardCheckpoint !== undefined ? { checkpoint: shardCheckpoint } : {}),
      ...(b.anchorInclusion !== null && b.anchorCheckpoint !== null
        ? { anchor: { inclusion: b.anchorInclusion, checkpoint: b.anchorCheckpoint, consistency: b.anchorConsistency } }
        : {}),
      ...(b.timestampToken !== null ? { timestampToken: b.timestampToken } : {}),
      ...(counterpartyConfirmation !== undefined ? { counterpartyConfirmation } : {}),
      runIdMaterial: Buffer.from(bytes),
      ...extra,
    },
    trust,
  );
}

/**
 * The profile of a payload that is a well-formed capsule of a version this
 * verifier does not know (its id matches its bytes), or null.
 */
function capsuleOfUnknownProfile(payload: Buffer): string | null {
  try {
    const env = parseCapsuleAnyVersion(payload);
    return env.profileKnown ? null : env.profile;
  } catch {
    return null;
  }
}

/**
 * The checks as reported and the verdict: statuses settled against the
 * required set, then FAILED, CANNOT_CHECK or VERIFIED by `verdictOf`, and
 * never VERIFIED when the run was not recorded.
 */
function decide(
  checks: readonly CheckResult[],
  required: readonly string[],
  runId: string,
): { verdict: Verdict; checks: CheckResult[] } {
  const settled = settleStatuses(checks, required);
  const recorded = isValidVerificationRunId(runId);
  if (!recorded) settled.push(unavailable('run_id', 'run_not_recorded', 'no valid verification run id: this run was not recorded'));
  const verdict = verdictOf(settled, required);
  return { verdict: verdict === 'VERIFIED' && !recorded ? 'CANNOT_CHECK' : verdict, checks: settled };
}

export function verifyReceiptBundle(input: VerifyInput, trust: TrustRoots): VerifyReport {
  const checks: CheckResult[] = [];
  const asserted = new Set<string>();
  let capsule: Capsule | null = null;
  let batch: BatchPayload | null = null;
  let issuer_tier: string | null = null;
  let issuerTier: string | null = null;
  let logInfo: VerifyReport['log'] = null;
  let witnessTimes: number[] = [];
  const runId = input.runIdMaterial
    ? computeDeterministicRunId(input.runIdMaterial, '', trust)
    : computeDeterministicRunId(input.statement, input.checkpoint ?? '', trust);

  let parsed: ParsedSign1;
  try {
    parsed = parseSign1(input.statement);
    checks.push(check('envelope', true, 'COSE_Sign1 parses in strict deterministic CBOR', ''));
    if (trust.format === 2) checks.push(trustFileCheck(trust.trustFileSignature));
  } catch (e) {
    return envelopeFailure(runId, (e as Error).message, requiredChecksOf(trust));
  }

  const issuer = trust.issuers.get(parsed.kid);
  // A detached payload the caller did not supply: nothing can be checked against it, and nothing contradicts it.
  const payloadMissing = parsed.payload === null && !input.detachedPayload;
  if (!issuer) {
    checks.push(unknownIssuerKey(trust, parsed.kid, parsed.cwt?.iss), SIGNATURE_WITHOUT_KEY(parsed.kid));
  } else {
    const rawTier = typeof issuer.tier === 'string' && issuer.tier.trim().length > 0 ? issuer.tier.trim() : null;
    issuer_tier = rawTier;
    if (typeof issuer.issuerId === 'string') {
      // Trust file version 2: no tiers; an issuer is its opaque id, with the domain it proved when it proved one.
      issuerTier =
        typeof issuer.verifiedDomain === 'string'
          ? `${issuer.verifiedDomain} (verified domain, issuer ${issuer.issuerId})`
          : `issuer ${issuer.issuerId} (no verified domain)`;
    } else {
      const tierLabel = rawTier ?? 'Tier unknown';
      issuerTier = `${tierLabel} · ${issuer.display}`;
    }
    checks.push(
      issuerIdentityCheck(
        issuer,
        parsed.kid,
        parsed.cwt?.iss,
        issuerTier,
        `issuer key ${parsed.kid} is revoked in key transparency`,
      ),
    );
    const isHypereumIssuer = isHypereumOperatedIssuer(issuer, parsed.cwt?.iss);
    const allowedAlgs: readonly number[] = isHypereumIssuer
      ? HYPEREUM_OPERATED_ALLOWED_ALGS
      : CUSTOMER_ISSUER_EXTENDED_ALGS;
    const algAllowed = allowedAlgs.includes(parsed.alg) && allowedAlgs.includes(issuer.alg);
    // Only with the payload in hand: without it the signature has nothing to cover, and that is reported below
    // as input missing instead of thrown out of the verifier.
    const sigOk =
      !payloadMissing &&
      algAllowed &&
      issuer.alg === parsed.alg &&
      verifyStatementSignature(parsed, issuer, input.detachedPayload);
    const failDetail = !algAllowed
      ? isHypereumIssuer
        ? `Hypereum-operated issuer key requires EdDSA (${COSE_ALG.EdDSA}); got alg ${parsed.alg}`
        : `customer issuer algorithm ${parsed.alg} is not in registered algorithm list [${CUSTOMER_ISSUER_EXTENDED_ALGS.join(', ')}]`
      : 'COSE signature does not verify';
    checks.push(
      payloadMissing && algAllowed && issuer.alg === parsed.alg
        ? unavailable('signature', 'input_missing', 'the payload is detached and was not supplied: the signature covers it')
        : check('signature', sigOk, `COSE signature verifies (alg ${parsed.alg})`, failDetail),
    );
  }

  // Post-quantum countersignature, when the relying party pins such a key.
  if (trust.mlDsaCounterSigners && trust.mlDsaCounterSigners.size > 0) {
    let ok = false;
    let kidUsed = '';
    for (const [kid, entry] of trust.mlDsaCounterSigners) {
      if (verifyCountersignatureMlDsa(parsed, kid, entry.publicKey, entry.alg)) {
        ok = true;
        kidUsed = kid;
        break;
      }
    }
    checks.push(
      check(
        'pq_countersignature',
        ok,
        `ML-DSA countersignature by ${kidUsed} verifies (RFC 9964)`,
        'no valid ML-DSA countersignature for a pinned key',
      ),
    );
  } else if (trust.counterSigners && trust.counterSigners.size > 0) {
    let ok = false;
    let kidUsed = '';
    for (const [kid, entry] of trust.counterSigners) {
      if (verifyCountersignature(parsed, kid, entry.key, entry.alg)) {
        ok = true;
        kidUsed = kid;
        break;
      }
    }
    checks.push(
      check(
        'pq_countersignature',
        ok,
        `countersignature by ${kidUsed} verifies (hybrid PQ)`,
        'no valid post-quantum countersignature for a pinned key',
      ),
    );
  } else {
    checks.push(unavailable('pq_countersignature', 'trust_root_missing', 'no PQ countersigner pinned by this relying party'));
  }

  const payload = parsed.payload ?? input.detachedPayload ?? null;
  if (!payload) {
    checks.push(unavailable('capsule', 'input_missing', 'detached payload was not supplied'));
  } else {
    try {
      capsule = parseCapsule(payload);
      checks.push(check('capsule', true, `capsule ${capsule.capsule_id} is canonical and valid`, ''));
    } catch {
      const newer = capsuleOfUnknownProfile(payload);
      if (newer !== null) {
        checks.push(
          unavailable('capsule', 'unsupported', `capsule profile ${newer} is not one this verifier knows: its rules cannot be checked here`),
        );
      } else {
        try {
          batch = parseBatchPayload(payload);
          checks.push(check('capsule', true, `batch of ${batch.count} capsules, root ${batch.batch_root}`, ''));
        } catch (e) {
          checks.push({ check: 'capsule', status: 'fail', detail: `payload is neither a valid capsule nor a batch: ${(e as Error).message}` });
        }
      }
    }
  }

  if (batch && input.batch) {
    try {
      const inner = parseCapsule(input.batch.capsuleBytes);
      const incOk = verifyBatchInclusion(input.batch.capsuleBytes, input.batch.proof, batch.batch_root, batch.count);
      checks.push(check('batch_inclusion', incOk, `capsule ${inner.capsule_id} is in the batch`, 'capsule is not committed to by the batch root'));
      capsule = inner;
    } catch (e) {
      checks.push({ check: 'batch_inclusion', status: 'fail', detail: (e as Error).message });
    }
  }

  if (capsule) {
    checks.push(
      check(
        'effect_binding',
        capsule.effect?.status !== 'confirmed' || Boolean(capsule.effect?.response_digest),
        capsule.effect?.status === 'confirmed'
          ? 'confirmed effect carries the observed response digest'
          : `verdict ${capsule.verdict_class} claims no confirmed effect`,
        'invariant 2 violated: confirmed effect without response_digest',
      ),
    );
    if (capsule.effect?.status !== 'confirmed') asserted.add('effect');
    asserted.add('model'); // the model ID is issuer-reported here, without checking a provider signature
    asserted.add('issued_at'); // issuer clock is informative; registration time is authoritative
    if (!capsule.runtime?.attestation_ref) asserted.add('runtime integrity');
  }

  if (capsule && input.disclosure) {
    const d = verifyDisclosure(capsule, input.disclosure);
    checks.push(
      check(
        'disclosure',
        d.ok,
        `disclosed fields match salted commitments: ${d.checked.join(', ') || 'none'}`,
        `disclosure does not open commitments: ${d.failed.join(', ')}`,
      ),
    );
    for (const f of d.checked) if (!d.failed.includes(f)) asserted.delete(f === 'response' ? 'effect' : f);
  } else if (capsule) {
    checks.push(unavailable('disclosure', 'input_missing', 'no disclosure supplied; commitments stay closed (private by construction)'));
    asserted.add('request content');
  }

  // Inclusion in the log, the log's checkpoint signature, and the witness
  // quorum. A format 2 shard checkpoint is witnessed through the public anchor
  // log: its body must be an entry under the anchor checkpoint, and the quorum
  // is counted on the anchor checkpoint. The receipt that verifies also gives
  // the registration time that key_validity compares.
  const receiptBytesList = extractReceipts(input.statement);
  const leafBytes = statementLeafBytes(input.statement);
  void leafHash(leafBytes);
  // The iat and log kid of the receipt that verified, and when there is none, why key_validity cannot run.
  let registeredIat: number | null = null;
  let verifiedLogKid: string | null = null;
  let registrationAbsent = unavailable(
    'key_validity',
    'input_missing',
    'no receipt verifies against the checkpoint: nothing gives the time the statement reached the log',
  );
  // Witness quorum attestation time: earliest time at which a full policy quorum attested to the checkpoint.
  let witnessQuorumTime: number | null = null;
  if (receiptBytesList.length === 0) {
    // Receipts ride in the unprotected header: anyone can strip one without touching a signed byte, so its absence
    // is missing input, not evidence of tampering.
    checks.push(unavailable('inclusion', 'input_missing', 'no COSE receipt attached: nothing shows the statement was registered'));
    registrationAbsent = unavailable(
      'key_validity',
      'input_missing',
      'no COSE receipt attached: nothing gives the time the statement reached the log',
    );
  } else if (!input.checkpoint) {
    const fetch = input.unreachable?.checkpoint;
    checks.push(
      fetch
        ? unavailable('inclusion', 'unreachable', `the checkpoint could not be fetched from ${fetch.host}`, fetch)
        : unavailable('inclusion', 'input_missing', 'receipt present but no checkpoint supplied to prove against'),
    );
    registrationAbsent = fetch
      ? unavailable(
          'key_validity',
          'unreachable',
          `the checkpoint could not be fetched from ${fetch.host}: no receipt verified to give the time the statement reached the log`,
          fetch,
        )
      : unavailable(
          'key_validity',
          'input_missing',
          'no checkpoint supplied: no receipt verified to give the time the statement reached the log',
        );
  } else {
    try {
      const { checkpoint } = parseCheckpoint(input.checkpoint);
      const shard = shardOriginOf(checkpoint.origin);
      let verified = false;
      let leafIndex = -1;
      let viaConsistency = false;
      let rejectedLogReceiptAlg: number | null = null;
      let rejectedReceiptOrigin: string | null = null;
      let refusedReceipt: string | null = null;
      let unknownReceiptKid: string | null = null;
      for (const rb of receiptBytesList) {
        let receipt: ScittReceipt;
        try {
          receipt = parseReceipt(rb);
        } catch (err) {
          // Not counted: the failure detail names why the receipt was refused.
          refusedReceipt = err instanceof Error ? err.message : String(err);
          continue;
        }
        const logKey = logKeyForReceipt(trust, receipt, checkpoint.origin);
        if (!logKey) {
          unknownReceiptKid = receipt.logKid;
          continue;
        }
        if (
          !(HYPEREUM_OPERATED_ALLOWED_ALGS as readonly number[]).includes(receipt.alg) ||
          !(HYPEREUM_OPERATED_ALLOWED_ALGS as readonly number[]).includes(logKey.alg)
        ) {
          rejectedLogReceiptAlg = receipt.alg;
          continue;
        }
        // A format 2 receipt names the log it was integrated into: it proves
        // nothing against another log's checkpoint.
        if (receipt.format === 2 && receipt.iss !== checkpoint.origin) {
          rejectedReceiptOrigin = receipt.iss;
          continue;
        }
        if (receipt.inclusion.treeSize === checkpoint.treeSize && verifyReceipt(rb, leafBytes, checkpoint.root, logKey.key)) {
          verified = true;
          leafIndex = receipt.inclusion.leafIndex;
          registeredIat = receipt.iat;
          verifiedLogKid = receipt.logKid;
          break;
        }
        // Older receipt + consistency chain to the supplied checkpoint.
        const chain = input.consistencyChain;
        if (
          chain &&
          receipt.inclusion.treeSize === chain.proof.firstSize &&
          chain.proof.secondSize === checkpoint.treeSize &&
          verifyReceipt(rb, leafBytes, chain.rootAtReceipt, logKey.key) &&
          verifyConsistency(chain.proof, chain.rootAtReceipt, checkpoint.root)
        ) {
          verified = true;
          viaConsistency = true;
          leafIndex = receipt.inclusion.leafIndex;
          registeredIat = receipt.iat;
          verifiedLogKid = receipt.logKid;
          break;
        }
      }
      if (verified && registeredIat === null) {
        registrationAbsent = unavailable(
          'key_validity',
          'input_missing',
          'the receipt that verifies carries no iat in its log-signed header: nothing gives the time the statement reached the log',
        );
      }
      void verifyInclusionProof;
      logInfo = { origin: checkpoint.origin, treeSize: checkpoint.treeSize, leafIndex };
      checks.push(
        check(
          'inclusion',
          verified,
          `inclusion proof verifies at leaf ${leafIndex} of ${checkpoint.treeSize} (${checkpoint.origin})${viaConsistency ? ' via consistency proof from the receipt-time root' : ''}`,
          rejectedLogReceiptAlg !== null
            ? `log receipt requires EdDSA (${COSE_ALG.EdDSA}); got alg ${rejectedLogReceiptAlg}`
            : rejectedReceiptOrigin !== null
              ? `the receipt names the log ${rejectedReceiptOrigin}, but the checkpoint is from ${checkpoint.origin}`
              : refusedReceipt !== null
                ? `the attached receipt is refused: ${refusedReceipt}`
                : unknownReceiptKid !== null
                  ? `the receipt is signed by log key ${unknownReceiptKid}, which the trust file does not name for ${checkpoint.origin}`
                  : 'no attached receipt verifies against the checkpoint root',
        ),
      );
      if (shard) {
        const sig = verifyCheckpointSignatures(input.checkpoint, shardLogVerifiers(trust, shard));
        checks.push(
          check('checkpoint_signature', sig.logValid, 'log signed the shard checkpoint', 'shard checkpoint signature does not verify'),
        );
        const anchored = input.anchor ? verifyAnchor(trust, shard, input.checkpoint, input.anchor) : null;
        if (!anchored) {
          // No anchor proof came with the shard checkpoint: nothing contradicts it, and nothing places it in the public log.
          const fetch = input.unreachable?.anchor;
          const why = fetch ? 'unreachable' : 'input_missing';
          checks.push(
            unavailable(
              'anchor_inclusion',
              why,
              fetch
                ? `the anchor proof could not be fetched from ${fetch.host}`
                : 'no anchor proof supplied: the shard checkpoint is not shown under the public anchor log',
              fetch,
            ),
            unavailable(
              'witness_quorum',
              why,
              'no checkpoint from the anchor log of this shard to count witness cosignatures on',
              fetch,
            ),
          );
          if (trust.format === 2) {
            checks.push(
              unavailable(
                'witness_independence',
                why,
                'no checkpoint from the anchor log of this shard to look for an outside witness on',
                fetch,
              ),
            );
          }
        } else if (!anchored.ok || anchored.witnessedCheckpoint === null) {
          // No cosignature counts on an anchor checkpoint not shown to hold this shard checkpoint.
          checks.push({ check: 'anchor_inclusion', status: 'fail', detail: anchored.detail });
          const none = 'no anchor checkpoint shown to hold this shard checkpoint to count witness cosignatures on';
          checks.push(unavailable('witness_quorum', 'input_missing', none));
          if (trust.format === 2) checks.push(unavailable('witness_independence', 'input_missing', none));
        } else {
          checks.push({ check: 'anchor_inclusion', status: 'pass', detail: anchored.detail });
          const cosigned = verifyCheckpointSignatures(anchored.witnessedCheckpoint, witnessVerifiers(trust)).cosignatures.filter(
            (c) => c.valid,
          );
          witnessTimes = cosigned.map((c) => c.timestamp);
          // The anchor checkpoint holds the shard checkpoint, which holds the entry when its receipt verified.
          if (verified) witnessQuorumTime = computeWitnessQuorumTime(trust, shard.anchor.origin, cosigned);
          checks.push(witnessQuorumCheck(trust, cosigned.map((c) => c.name)));
          if (trust.format === 2) {
            checks.push(witnessIndependenceCheck(trust, shard.anchor.origin, cosigned.map((c) => c.name)));
          }
        }
      } else {
        const sig = verifyCheckpointSignatures(input.checkpoint, trust.noteVerifiers);
        checks.push(check('checkpoint_signature', sig.logValid, 'log signed the checkpoint', 'log checkpoint signature does not verify'));
        const cosigned = sig.cosignatures.filter((c) => c.valid);
        witnessTimes = cosigned.map((c) => c.timestamp);
        if (verified) witnessQuorumTime = computeWitnessQuorumTime(trust, checkpoint.origin, cosigned);
        checks.push(witnessQuorumCheck(trust, cosigned.map((c) => c.name)));
        if (trust.format === 2) checks.push(witnessIndependenceCheck(trust, checkpoint.origin, cosigned.map((c) => c.name)));
      }
    } catch (e) {
      checks.push({ check: 'inclusion', status: 'fail', detail: (e as Error).message });
    }
  }

  // Reported registration time: receipt iat bounded above by witness quorum attestation time when available.
  // Key validity enforcement compares revocation/expiry against witnessQuorumTime (never min(iat, witness)).
  const registeredAt =
    registeredIat === null ? null : witnessQuorumTime === null ? registeredIat : Math.min(registeredIat, witnessQuorumTime);
  if (trust.format === 2) {
    insertAfter(
      checks,
      'signature',
      keyValidityCheck(
        trust,
        parsed.kid,
        parsed.cwt?.iss,
        issuer !== undefined,
        registeredIat,
        witnessQuorumTime,
        verifiedLogKid,
        registrationAbsent,
      ),
    );
  }

  const required = requiredChecksOf(trust);

  // A supplied timestampCheck takes precedence. Otherwise an attached RFC 3161 token needs TSA pins.
  // With pins and a required timestamp, a missing token gives input_missing.
  if (input.timestampCheck) {
    checks.push(input.timestampCheck(parsed));
  } else {
    const trustedTsaCertPems = [...(trust.trustedTsaCertPems ?? []), ...(input.trustedTsaCertPems ?? [])];
    if (input.timestampToken) {
      if (trustedTsaCertPems.length === 0) {
        checks.push(
          unavailable(
            'timestamp',
            'trust_root_missing',
            'RFC 3161 timestamp token present, but no trusted TSA certificates configured',
          ),
        );
        asserted.add('anchor time (RFC 3161 token not checked)');
      } else {
        try {
          let targetBytes: Buffer;
          if (input.anchor?.checkpoint) {
            targetBytes = Buffer.from(parseCheckpoint(input.anchor.checkpoint).checkpoint.body, 'utf8');
          } else if (input.checkpoint) {
            targetBytes = Buffer.from(parseCheckpoint(input.checkpoint).checkpoint.body, 'utf8');
          } else {
            targetBytes = leafBytes;
          }
          const imprint = sha256(targetBytes);
          const tsRes = verifyTimestampToken(input.timestampToken, imprint, {
            trustedTsaCertPems,
            inputMode: 'imprint',
          });
          checks.push(check('timestamp', tsRes.valid, tsRes.detail, tsRes.detail));
        } catch (e) {
          checks.push({ check: 'timestamp', status: 'fail', detail: (e as Error).message });
        }
      }
    } else if (required.includes('timestamp') && trustedTsaCertPems.length > 0) {
      checks.push(unavailable('timestamp', 'input_missing', 'no RFC 3161 timestamp token attached'));
    }
  }

  // Bilateral counterparty confirmation (W2) verification, when attached.
  const capsuleDigests = capsuleDigestsForBilateral(capsule);
  let bilateralVerified = false;
  if (input.counterpartyConfirmation !== undefined) {
    const mergedCounterpartyKeys = new Map<string, CounterpartyKey>();
    if (trust.counterpartyKeys) {
      for (const [k, v] of trust.counterpartyKeys) mergedCounterpartyKeys.set(k, v);
    }
    if (input.counterpartyKeys) {
      if (Array.isArray(input.counterpartyKeys)) {
        for (const v of input.counterpartyKeys as readonly CounterpartyKey[]) mergedCounterpartyKeys.set(v.kid, v);
      } else {
        for (const [k, v] of input.counterpartyKeys as ReadonlyMap<string, CounterpartyKey>) mergedCounterpartyKeys.set(k, v);
      }
    }
    try {
      const conf =
        input.counterpartyConfirmation instanceof Uint8Array
          ? decodeCounterpartyConfirmation(input.counterpartyConfirmation)
          : input.counterpartyConfirmation;
      if (!capsuleDigests.capsuleDigest || !capsuleDigests.effectDigest) {
        checks.push({
          check: 'bilateral_confirmation',
          status: 'fail',
          detail: 'cannot verify bilateral confirmation without verified capsule_digest and confirmed response_digest',
        });
      } else {
        const biRes = verifyCounterpartyConfirmation(
          conf,
          capsuleDigests.capsuleDigest,
          capsuleDigests.effectDigest,
          mergedCounterpartyKeys,
        );
        bilateralVerified = biRes.valid;
        checks.push(check('bilateral_confirmation', biRes.valid, biRes.detail, biRes.detail));
      }
    } catch (e) {
      checks.push({ check: 'bilateral_confirmation', status: 'fail', detail: (e as Error).message });
    }
  }

  const decided = decide(checks, required, runId);
  const verdict = decided.verdict;
  const confirmationLevel = computeConfirmationLevel({
    signaturePassed: decided.checks.some((c) => c.check === 'signature' && c.status === 'pass'),
    capsulePassed: decided.checks.some((c) => c.check === 'capsule' && c.status === 'pass'),
    effectBindingPassed: decided.checks.some((c) => c.check === 'effect_binding' && c.status === 'pass'),
    hasWireObservation: capsuleDigests.hasWireObservation,
    bilateralVerified,
    timestampVerified: decided.checks.some((c) => c.check === 'timestamp' && c.status === 'pass'),
    externalAnchorVerified:
      decided.checks.some((c) => c.check === 'anchor_inclusion' && c.status === 'pass') &&
      decided.checks.some((c) => c.check === 'witness_quorum' && c.status === 'pass') &&
      decided.checks.some((c) => c.check === 'witness_independence' && c.status === 'pass'),
    anyCheckFailed: decided.checks.some((c) => c.status === 'fail'),
  });
  let failure_summary: string | null = null;
  let tampered_region: string | null = null;
  if (verdict === 'FAILED') {
    const firstFail = decided.checks.find((c) => c.status === 'fail');
    const capsuleFailed = decided.checks.some((c) => c.check === 'capsule' && c.status === 'fail');
    if (firstFail?.check === 'envelope') {
      tampered_region = 'protected header';
      failure_summary = 'First failing check: envelope parse failed (tampered region: protected header).';
    } else if (firstFail?.check === 'signature') {
      const region = capsuleFailed ? 'payload' : 'signature';
      tampered_region = region;
      failure_summary = `First failing check: statement signature check failed (tampered region: ${region}).`;
    } else if (firstFail?.check === 'capsule') {
      tampered_region = 'payload';
      failure_summary = 'First failing check: capsule payload check failed (tampered region: payload).';
    } else if (firstFail?.check === 'inclusion') {
      tampered_region = 'payload';
      failure_summary = 'First failing check: log inclusion proof failed (tampered region: payload).';
    } else if (firstFail) {
      tampered_region = firstFail.check;
      failure_summary = `First failing check: ${firstFail.check} (${firstFail.detail}).`;
    }
  }
  return {
    verdict,
    required_checks: required,
    run_id: runId,
    verification_run_id: runId,
    verificationRunId: runId,
    verifier_build_id: VERIFIER_BUILD_ID,
    checks: decided.checks,
    assertedOnly: [...asserted],
    capsule,
    batch,
    issuer_tier,
    issuerTier,
    log: logInfo,
    witnessTimes,
    registered_at: registeredAt,
    confirmation_level: confirmationLevel,
    failure_summary,
    tampered_region,
  };
}

export function formatReport(r: VerifyReport): string {
  const runId = r.run_id || r.verification_run_id || r.verificationRunId;
  if (!isValidVerificationRunId(runId)) {
    return [
      'VERDICT: CANNOT_CHECK (run_not_recorded: missing or invalid verification_run_id)',
      `Issuer: ${r.issuerTier ?? 'Tier unknown'}`,
    ].join('\n');
  }
  const effectiveVerdict = r.verdict === 'VERIFIED' || r.verdict === 'FAILED' ? r.verdict : 'CANNOT_CHECK';
  const lines = [
    `VERDICT: ${effectiveVerdict}`,
    `run_id: ${runId}`,
    `verification_run_id: ${runId}`,
    `Issuer: ${r.issuerTier ?? 'Tier unknown'}`,
  ];
  if (r.failure_summary) {
    lines.push(`Failure: ${r.failure_summary}`);
  }
  if (effectiveVerdict === 'CANNOT_CHECK') {
    const open = (r.required_checks ?? []).filter((name) => !r.checks.some((c) => c.check === name && c.status === 'pass'));
    lines.push(`Could not check: ${open.length > 0 ? open.join(', ') : 'the report names no open required check'}`);
  }
  for (const c of r.checks) {
    const fetchFailed =
      c.reason === 'unreachable' && typeof c.host === 'string'
        ? `: ${c.host}${typeof c.at === 'number' ? ` at ${new Date(c.at * 1000).toUTCString()}` : ''}`
        : '';
    const why = c.status === 'unavailable' && c.reason ? ` (${c.reason}${fetchFailed})` : '';
    lines.push(`  [${c.status.toUpperCase().padEnd(11)}] ${c.check}: ${c.detail}${why}`);
  }
  lines.push(`Asserted only (not attested by this receipt): ${r.assertedOnly.join(', ') || 'none'}`);
  lines.push(
    'A receipt proves registration, signatures, witnessed checkpoints and disclosed commitments. ' +
      'It does not prove an output was correct or that an unwitnessed fact is true.',
  );
  return lines.join('\n');
}
