/** Trust-root file helpers for the TypeScript verifier and CLI. */
import type { KeyObject } from 'node:crypto';
import { verify as cryptoVerify } from 'node:crypto';
import { canonicalizeJson } from './canonical-json.js';
import { cborEncode } from './cbor.js';
import { ed25519RawPublic, noteKeyId, noteVerifierString, NOTE_KEY_COSIGNATURE, NOTE_KEY_ED25519 } from './checkpoint.js';
import { CHECK_NAMES, isCheckName, V1_REQUIRED_CHECKS, type CheckName } from './checks.js';
import {
  COSE_ALG,
  b64u,
  coseKeyFromPublic,
  decodeCoseKey as decodeCoseKeyBytes,
  publicKeyFromCoseKey as publicKeyFromCose,
  sha256,
  type CoseAlg,
  type ReceiptSigner,
} from './keys.js';
import { akpPublicKeyFromCose } from './mldsa.js';
import { decodeBase64Strict, isSignedNoteKeyName } from './strict.js';
import type { IssuerTrust, TrustRoots } from './verify.js';

export { LocalSigner, decodeCoseKey, publicKeyFromCoseKey } from './keys.js';

export function cborEncodeTrustKey(signer: ReceiptSigner): Buffer {
  return cborEncode(signer.publicCoseKey());
}

export interface TrustFileShape {
  issuers: Array<{ kid: string; cose_key: string; tier: 'T0' | 'T1' | 'T2' | 'T3'; display: string }>;
  log_keys: Array<{ kid: string; cose_key: string }>;
  note_verifiers: string[];
  witness_policy?: { quorum: number; witnesses: Array<{ name: string; verifier: string }> };
  counter_signers?: Array<{ kid: string; cose_key: string }>;
}

export function buildTrustFile(input: {
  issuers: Array<{ signer: ReceiptSigner; tier: 'T0' | 'T1' | 'T2' | 'T3'; display: string }>;
  logSigner: ReceiptSigner;
  logName: string;
  witnesses: Array<{ name: string; signer: ReceiptSigner }>;
  quorum: number;
  counterSigners?: ReceiptSigner[];
}): TrustFileShape {
  const witnessVerifiers = input.witnesses.map((w) =>
    noteVerifierString(w.name, NOTE_KEY_COSIGNATURE, ed25519RawPublic(w.signer.publicKeyObject())),
  );
  return {
    issuers: input.issuers.map((i) => ({
      kid: i.signer.kid,
      cose_key: cborEncodeTrustKey(i.signer).toString('base64url'),
      tier: i.tier,
      display: i.display,
    })),
    log_keys: [{ kid: input.logSigner.kid, cose_key: cborEncodeTrustKey(input.logSigner).toString('base64url') }],
    note_verifiers: [
      noteVerifierString(input.logName, NOTE_KEY_ED25519, ed25519RawPublic(input.logSigner.publicKeyObject())),
      ...witnessVerifiers,
    ],
    witness_policy: {
      quorum: input.quorum,
      witnesses: input.witnesses.map((w, i) => ({ name: w.name, verifier: witnessVerifiers[i]! })),
    },
    ...(input.counterSigners?.length
      ? { counter_signers: input.counterSigners.map((s) => ({ kid: s.kid, cose_key: cborEncodeTrustKey(s).toString('base64url') })) }
      : {}),
  };
}

export function emptyTrust(): TrustRoots {
  return { issuers: new Map(), logKeys: new Map(), noteVerifiers: [], witnessPolicy: null };
}

// Trust file, version 2.
//
// The published list of every key a verifier may accept, with each key's
// validity window, signed by the trust root. Shape (JSON; every field below is
// required unless marked optional, and no other field is allowed anywhere):
//
//   version          2
//   keys             [{ kid, public_key (base64url COSE_Key), alg ("EdDSA" |
//                      "ES256" | "ES384" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87"),
//                      valid_from (seconds), valid_until? (seconds), revoked_at? (seconds), reason? }]
//   logs             [{ origin, kid, operator }]   one key per origin, one origin
//                      per key: a new log key starts a new generation
//   issuers          [{ id ("iss_" + opaque), keys [kid], verified_domain?,
//                      complete }]
//   witness_policy   { quorum, witnesses [{ name, key (C2SP verifier key,
//                      type 0x04), operator, independent }] }
//   required_checks  [check name]
//   signature?       { kid, alg: "EdDSA", value (base64url) } by the trust root
//                      over "hivemind-receipts-trust-file/v2\n" followed by the
//                      canonical JSON of the file without "signature"
//
// The schema has no workspace ID or name field. Issuers have opaque IDs,
// and the parser rejects fields the format does not define.
//
// The file sets the quorum from one to the number of listed witnesses.
// More witnesses, a higher quorum or a required witness_independence check
// take a new signed trust file without a verifier change. The parser requires
// the six core checks (see V1_REQUIRED_CHECKS). The verifier also requires
// trust_file unless the file is explicitly unsigned.

export const TRUST_FILE_VERSION = 2;
export const TRUST_FILE_SIGNING_CONTEXT = 'hivemind-receipts-trust-file/v2\n';

export type TrustKeyAlg = 'EdDSA' | 'ES256' | 'ES384' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
const ALG_BY_NAME: Record<TrustKeyAlg, CoseAlg> = {
  EdDSA: COSE_ALG.EdDSA,
  ES256: COSE_ALG.ES256,
  ES384: COSE_ALG.ES384,
  'ML-DSA-44': COSE_ALG.MLDSA44,
  'ML-DSA-65': COSE_ALG.MLDSA65,
  'ML-DSA-87': COSE_ALG.MLDSA87,
};
const ML_DSA_PUBKEY_LEN: Record<number, number> = {
  [COSE_ALG.MLDSA44]: 1312,
  [COSE_ALG.MLDSA65]: 1952,
  [COSE_ALG.MLDSA87]: 2592,
};

function isTrustKeyAlg(v: unknown): v is TrustKeyAlg {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(ALG_BY_NAME, v);
}

function decodeTrustKeyCose(coseKeyB64u: string): {
  kid: string;
  alg: CoseAlg;
  key?: KeyObject;
  mlDsaPublicKey?: Buffer;
} {
  const map = decodeCoseKeyBytes(Buffer.from(coseKeyB64u, 'base64url'));
  if (map.get(1) === 7) {
    const akp = akpPublicKeyFromCose(map);
    if (!akp) throw new Error('invalid AKP (kty 7) COSE_Key');
    const wantLen = ML_DSA_PUBKEY_LEN[akp.alg];
    if (wantLen === undefined) throw new Error(`unsupported AKP algorithm ${String(akp.alg)}`);
    if (akp.publicKey.length !== wantLen) {
      throw new Error(`invalid ML-DSA public key length ${akp.publicKey.length} (expected ${wantLen})`);
    }
    const kid =
      akp.kid.length > 0
        ? akp.kid
        : b64u(
            sha256(
              cborEncode(
                new Map<number, unknown>([
                  [1, 7],
                  [3, akp.alg],
                  [-1, akp.publicKey],
                ]),
              ),
            ),
          );
    return { kid, alg: akp.alg, mlDsaPublicKey: akp.publicKey };
  }
  const classical = publicKeyFromCose(map);
  return { kid: classical.kid, alg: classical.alg, key: classical.key };
}

export interface TrustKeyV2 {
  kid: string;
  public_key: string;
  alg: TrustKeyAlg;
  valid_from: number;
  valid_until?: number;
  revoked_at?: number;
  reason?: string;
}

export interface TrustLogV2 {
  origin: string;
  kid: string;
  operator: string;
}

export interface TrustIssuerV2 {
  id: string;
  keys: string[];
  verified_domain?: string;
  complete: boolean;
}

export interface TrustWitnessV2 {
  name: string;
  key: string;
  operator: string;
  independent: boolean;
}

export interface TrustFileV2 {
  version: 2;
  keys: TrustKeyV2[];
  logs: TrustLogV2[];
  issuers: TrustIssuerV2[];
  witness_policy: { quorum: number; witnesses: TrustWitnessV2[] };
  required_checks: CheckName[];
  signature?: { kid: string; alg: 'EdDSA'; value: string };
}

/** A trust root public key, pinned in the verifier. */
export interface TrustRootKey {
  kid: string;
  key: KeyObject;
}

/**
 * Trust root public keys built into this verifier, as base64url COSE_Keys.
 * The pinned key has kid `qpAy5rqJnQEUfdiNkKq62Ux8owjuYsoV_2TpZFZrR50`.
 * A signature by a root neither pinned here nor supplied by the caller yields
 * "trust root missing" (root_missing). A file with no signature is unsigned.
 */
export const BUILT_IN_TRUST_ROOTS: readonly string[] = [
  'pQEBAlgrcXBBeTVycUpuUUVVZmRpTmtLcTYyVXg4b3dqdVlzb1ZfMlRwWkZaclI1MAMnIAYhWCBqh_nlRuPLIkletp9o-ZlfREalGhFatZ4zbcfGGZklXA',
];

export function trustRootKeyFromCoseKey(coseKeyB64u: string): TrustRootKey {
  const { key, alg, kid } = publicKeyFromCose(decodeCoseKeyBytes(Buffer.from(coseKeyB64u, 'base64url')));
  if (alg !== COSE_ALG.EdDSA) throw new Error('a trust root key must be Ed25519');
  return { kid, key };
}

export function builtInTrustRoots(): TrustRootKey[] {
  return BUILT_IN_TRUST_ROOTS.map(trustRootKeyFromCoseKey);
}

const KID_RE = /^[A-Za-z0-9_-]{1,128}$/;
/** An issuer id: "iss_" and 8 to 64 lowercase letters and digits. The verifier reads a CWT iss in this form as naming an issuer. */
export const ISSUER_ID_RE = /^iss_[a-z0-9]{8,64}$/;
const DOMAIN_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function fail(path: string, why: string): never {
  throw new Error(`trust file ${path}: ${why}`);
}

function record(v: unknown, path: string, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) fail(path, 'is not an object');
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (!required.includes(k) && !optional.includes(k)) fail(`${path}.${k}`, 'is not a field of the trust file format');
  }
  for (const k of required) if (!(k in o)) fail(`${path}.${k}`, 'is missing');
  return o;
}

function list(v: unknown, path: string, nonEmpty: boolean): unknown[] {
  if (!Array.isArray(v)) fail(path, 'is not an array');
  if (nonEmpty && v.length === 0) fail(path, 'is empty');
  return v;
}

function seconds(v: unknown, path: string): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) fail(path, 'is not whole seconds since the epoch');
  return v;
}

function plainText(v: unknown, path: string, max: number): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > max) fail(path, `is not a text of 1 to ${max} characters`);
  if (/\p{Cc}/u.test(v)) fail(path, 'holds a control character');
  return v;
}

/**
 * A key name a trust file may hold: a signed-note key name (non-empty, no Unicode space, no plus sign), at most 255
 * bytes and with no control character, as tlog-cosignature asks of cosigner names.
 */
export function isNoteKeyName(name: string): boolean {
  return isSignedNoteKeyName(name) && Buffer.byteLength(name, 'utf8') <= 255 && !/\p{Cc}/u.test(name);
}

/** Parses a C2SP verifier key "name+hex id+base64(type||key)" and checks its key ID. */
export function parseVerifierKeyStrict(vkey: string, path: string): { name: string; keyType: number; publicKeyRaw: Buffer } {
  const parts = vkey.split('+');
  // The name holds no '+', the id is hex, and standard base64 may itself hold '+'.
  if (parts.length < 3) fail(path, 'is not a verifier key "name+id+key"');
  const name = parts[0]!;
  const idHex = parts[1]!;
  const keyText = parts.slice(2).join('+');
  if (!isNoteKeyName(name)) fail(path, 'names a key with an empty name, a space, a plus sign or a control character');
  if (!/^[0-9a-f]{8}$/.test(idHex)) fail(path, 'key id is not 8 lowercase hex digits');
  const keyBytes = decodeBase64Strict(keyText, `${path} key`);
  if (keyBytes.length !== 33) fail(path, 'key is not one type byte and a 32-byte Ed25519 key');
  const keyType = keyBytes[0]!;
  const publicKeyRaw = keyBytes.subarray(1);
  if (!noteKeyId(name, keyType, publicKeyRaw).equals(Buffer.from(idHex, 'hex'))) fail(path, 'key id does not match the name and key');
  return { name, keyType, publicKeyRaw: Buffer.from(publicKeyRaw) };
}

/** Returns a parsed version 2 trust file or throws with the path of the first invalid field. */
export function parseTrustFileV2(json: unknown): TrustFileV2 {
  const top = record(json, '$', ['version', 'keys', 'logs', 'issuers', 'witness_policy', 'required_checks'], ['signature']);
  if (top['version'] !== TRUST_FILE_VERSION) fail('$.version', `is not ${TRUST_FILE_VERSION}`);

  const keys: TrustKeyV2[] = [];
  const keyAlg = new Map<string, CoseAlg>();
  list(top['keys'], '$.keys', true).forEach((raw, i) => {
    const p = `$.keys[${i}]`;
    const k = record(raw, p, ['kid', 'public_key', 'alg', 'valid_from'], ['valid_until', 'revoked_at', 'reason']);
    const kid = k['kid'];
    if (typeof kid !== 'string' || !KID_RE.test(kid)) fail(`${p}.kid`, 'is not 1 to 128 base64url characters');
    if (keyAlg.has(kid)) fail(`${p}.kid`, `repeats key ${kid}`);
    const alg = k['alg'];
    if (!isTrustKeyAlg(alg)) {
      fail(`${p}.alg`, 'is not EdDSA, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87');
    }
    const pub = k['public_key'];
    if (typeof pub !== 'string' || !/^[A-Za-z0-9_-]+$/.test(pub)) fail(`${p}.public_key`, 'is not base64url');
    let decoded: { alg: CoseAlg; kid: string };
    try {
      decoded = decodeTrustKeyCose(pub);
    } catch (e) {
      fail(`${p}.public_key`, `is not a COSE_Key: ${(e as Error).message}`);
    }
    // The key's own kid (the one it carries, or else its RFC 9679 thumbprint) must be the record's kid.
    if (decoded.kid !== kid) fail(`${p}.public_key`, `is the key of kid ${decoded.kid}, not ${kid}`);
    if (decoded.alg !== ALG_BY_NAME[alg]) fail(`${p}.alg`, 'does not match the COSE_Key');
    const entry: TrustKeyV2 = { kid, public_key: pub, alg, valid_from: seconds(k['valid_from'], `${p}.valid_from`) };
    if ('valid_until' in k) {
      entry.valid_until = seconds(k['valid_until'], `${p}.valid_until`);
      if (entry.valid_until <= entry.valid_from) fail(`${p}.valid_until`, 'is not after valid_from');
    }
    if ('revoked_at' in k) entry.revoked_at = seconds(k['revoked_at'], `${p}.revoked_at`);
    if ('reason' in k) {
      if (!('valid_until' in k) && !('revoked_at' in k)) fail(`${p}.reason`, 'is given for a key with no end');
      entry.reason = plainText(k['reason'], `${p}.reason`, 200);
    }
    keyAlg.set(kid, ALG_BY_NAME[alg]);
    keys.push(entry);
  });

  const usedKids = new Set<string>();
  const logs: TrustLogV2[] = [];
  const origins = new Set<string>();
  list(top['logs'], '$.logs', true).forEach((raw, i) => {
    const p = `$.logs[${i}]`;
    const l = record(raw, p, ['origin', 'kid', 'operator']);
    const origin = l['origin'];
    if (typeof origin !== 'string' || !isNoteKeyName(origin)) fail(`${p}.origin`, 'is not a valid log origin');
    if (origins.has(origin)) fail(`${p}.origin`, `repeats origin ${origin}: an origin is never reused`);
    const kid = l['kid'];
    if (typeof kid !== 'string' || !keyAlg.has(kid)) fail(`${p}.kid`, 'names no key of this file');
    if (keyAlg.get(kid) !== COSE_ALG.EdDSA) fail(`${p}.kid`, 'names a key that is not EdDSA');
    if (usedKids.has(kid)) fail(`${p}.kid`, `key ${kid} already belongs to another log or issuer`);
    origins.add(origin);
    usedKids.add(kid);
    logs.push({ origin, kid, operator: plainText(l['operator'], `${p}.operator`, 200) });
  });

  const issuers: TrustIssuerV2[] = [];
  const issuerIds = new Set<string>();
  list(top['issuers'], '$.issuers', false).forEach((raw, i) => {
    const p = `$.issuers[${i}]`;
    const r = record(raw, p, ['id', 'keys', 'complete'], ['verified_domain']);
    const id = r['id'];
    if (typeof id !== 'string' || !ISSUER_ID_RE.test(id)) fail(`${p}.id`, 'is not "iss_" and 8 to 64 lowercase letters and digits');
    if (issuerIds.has(id)) fail(`${p}.id`, `repeats issuer ${id}`);
    const kids = list(r['keys'], `${p}.keys`, true).map((kid, j) => {
      if (typeof kid !== 'string' || !keyAlg.has(kid)) fail(`${p}.keys[${j}]`, 'names no key of this file');
      if (usedKids.has(kid)) fail(`${p}.keys[${j}]`, `key ${kid} already belongs to another log or issuer`);
      usedKids.add(kid);
      return kid;
    });
    if (typeof r['complete'] !== 'boolean') fail(`${p}.complete`, 'is not true or false');
    const issuer: TrustIssuerV2 = { id, keys: kids, complete: r['complete'] };
    if ('verified_domain' in r) {
      const d = r['verified_domain'];
      if (typeof d !== 'string' || !DOMAIN_RE.test(d)) fail(`${p}.verified_domain`, 'is not a lowercase DNS name');
      issuer.verified_domain = d;
    }
    issuerIds.add(id);
    issuers.push(issuer);
  });

  const wp = record(top['witness_policy'], '$.witness_policy', ['quorum', 'witnesses']);
  const witnesses: TrustWitnessV2[] = [];
  const witnessNames = new Set<string>();
  list(wp['witnesses'], '$.witness_policy.witnesses', true).forEach((raw, i) => {
    const p = `$.witness_policy.witnesses[${i}]`;
    const w = record(raw, p, ['name', 'key', 'operator', 'independent']);
    const name = w['name'];
    if (typeof name !== 'string' || !isNoteKeyName(name)) fail(`${p}.name`, 'is not a valid witness name');
    if (witnessNames.has(name)) fail(`${p}.name`, `repeats witness ${name}`);
    const key = w['key'];
    if (typeof key !== 'string') fail(`${p}.key`, 'is not a verifier key');
    const vk = parseVerifierKeyStrict(key, `${p}.key`);
    if (vk.name !== name) fail(`${p}.key`, 'names a different witness');
    if (vk.keyType !== NOTE_KEY_COSIGNATURE) fail(`${p}.key`, 'is not a timestamped Ed25519 cosignature key (type 0x04)');
    if (typeof w['independent'] !== 'boolean') fail(`${p}.independent`, 'is not true or false');
    witnessNames.add(name);
    witnesses.push({ name, key, operator: plainText(w['operator'], `${p}.operator`, 200), independent: w['independent'] });
  });
  const quorum = wp['quorum'];
  if (typeof quorum !== 'number' || !Number.isSafeInteger(quorum) || quorum < 1 || quorum > witnesses.length) {
    fail('$.witness_policy.quorum', `is not a whole number from 1 to ${witnesses.length}`);
  }

  const required: CheckName[] = [];
  list(top['required_checks'], '$.required_checks', true).forEach((c, i) => {
    if (!isCheckName(c)) fail(`$.required_checks[${i}]`, `is not one of ${CHECK_NAMES.join(', ')}`);
    if (required.includes(c)) fail(`$.required_checks[${i}]`, `repeats ${c}`);
    required.push(c);
  });
  // A missing optional check can be skipped. Requiring the core checks prevents VERIFIED
  // when evidence for the signature or log is absent.
  for (const core of V1_REQUIRED_CHECKS) {
    if (!required.includes(core)) fail('$.required_checks', `lacks ${core}, which every verdict needs`);
  }

  const file: TrustFileV2 = {
    version: 2,
    keys,
    logs,
    issuers,
    witness_policy: { quorum, witnesses },
    required_checks: required,
  };
  if ('signature' in top) {
    const s = record(top['signature'], '$.signature', ['kid', 'alg', 'value']);
    if (typeof s['kid'] !== 'string' || !KID_RE.test(s['kid'])) fail('$.signature.kid', 'is not 1 to 128 base64url characters');
    if (s['alg'] !== 'EdDSA') fail('$.signature.alg', 'is not EdDSA');
    const value = s['value'];
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value)) fail('$.signature.value', 'is not a base64url Ed25519 signature');
    file.signature = { kid: s['kid'], alg: 'EdDSA', value };
  }
  return file;
}

/** The bytes the trust root signs: the context line, then the canonical JSON of the file without its signature. */
export function trustFileSigningBytes(file: TrustFileV2): Buffer {
  const { signature: _signature, ...unsigned } = file;
  void _signature;
  return Buffer.from(TRUST_FILE_SIGNING_CONTEXT + canonicalizeJson(unsigned), 'utf8');
}

/** Signs a trust file with the trust root (Ed25519) and returns a new file carrying the signature. */
export async function signTrustFile(file: TrustFileV2, root: ReceiptSigner): Promise<TrustFileV2> {
  if (root.alg !== COSE_ALG.EdDSA) throw new Error('the trust root signs with Ed25519 only');
  const { signature: _old, ...unsigned } = file;
  void _old;
  const sig = await root.sign(trustFileSigningBytes(unsigned as TrustFileV2));
  return { ...(unsigned as TrustFileV2), signature: { kid: root.kid, alg: 'EdDSA', value: sig.toString('base64url') } };
}

export type TrustFileSignatureStatus = 'pass' | 'fail' | 'unsigned' | 'root_missing';

/** Returns the trust file signature status against the pinned trust root keys. */
export function verifyTrustFileSignature(file: TrustFileV2, roots: readonly TrustRootKey[]): TrustFileSignatureStatus {
  if (!file.signature) return 'unsigned';
  const root = roots.find((r) => r.kid === file.signature!.kid);
  if (!root) return 'root_missing';
  try {
    const ok = cryptoVerify(null, trustFileSigningBytes(file), root.key, Buffer.from(file.signature.value, 'base64url'));
    return ok ? 'pass' : 'fail';
  } catch {
    return 'fail';
  }
}

export interface TrustKeyRecord {
  kid: string;
  key?: KeyObject | undefined;
  mlDsaPublicKey?: Buffer | undefined;
  alg: CoseAlg;
  validFrom: number;
  validUntil: number | null;
  revokedAt: number | null;
  reason: string | null;
}

/**
 * Returns the verifier's trust roots for a parsed version 2 trust file. The result
 * carries the signature status for reporting. `roots` defaults to the built-in roots.
 * The CLI passes the built-in roots plus any the caller pins.
 */
export function trustRootsFromV2(file: TrustFileV2, roots: readonly TrustRootKey[] = builtInTrustRoots()): TrustRoots {
  const keyRecords = new Map<string, TrustKeyRecord>();
  for (const k of file.keys) {
    const decoded = decodeTrustKeyCose(k.public_key);
    keyRecords.set(k.kid, {
      kid: k.kid,
      ...(decoded.key !== undefined ? { key: decoded.key } : {}),
      ...(decoded.mlDsaPublicKey !== undefined ? { mlDsaPublicKey: decoded.mlDsaPublicKey } : {}),
      alg: decoded.alg,
      validFrom: k.valid_from,
      validUntil: k.valid_until !== undefined ? k.valid_until : null,
      revokedAt: k.revoked_at !== undefined ? k.revoked_at : null,
      reason: k.reason !== undefined ? k.reason : null,
    });
  }
  const assignedKids = new Set<string>();
  const issuers = new Map<string, IssuerTrust>();
  const issuerRecords = new Map<string, { id: string; kids: string[]; verifiedDomain: string | null; complete: boolean }>();
  for (const iss of file.issuers) {
    const verifiedDomain = iss.verified_domain !== undefined ? iss.verified_domain : null;
    issuerRecords.set(iss.id, { id: iss.id, kids: [...iss.keys], verifiedDomain, complete: iss.complete });
    for (const kid of iss.keys) {
      assignedKids.add(kid);
      const rec = keyRecords.get(kid)!;
      issuers.set(kid, {
        kid,
        ...(rec.key !== undefined ? { key: rec.key } : {}),
        ...(rec.mlDsaPublicKey !== undefined ? { mlDsaPublicKey: rec.mlDsaPublicKey } : {}),
        alg: rec.alg,
        display: verifiedDomain !== null ? verifiedDomain : `issuer ${iss.id}`,
        issuerId: iss.id,
        verifiedDomain,
        // No revoked flag. key_validity checks valid_from against registration time.
        // For valid_until and revoked_at it uses quorum time when available, otherwise
        // the receipt iat. An earlier receipt can still fail if quorum came too late.
      });
    }
  }
  const logKeys = new Map<string, { key: KeyObject; alg: CoseAlg }>();
  const noteVerifiers: string[] = [];
  for (const l of file.logs) {
    assignedKids.add(l.kid);
    const rec = keyRecords.get(l.kid)!;
    if (!rec.key) fail('$.logs', `log key ${l.kid} is not a classical Ed25519 key`);
    logKeys.set(l.kid, { key: rec.key, alg: rec.alg });
    noteVerifiers.push(noteVerifierString(l.origin, NOTE_KEY_ED25519, ed25519RawPublic(rec.key)));
  }
  const mlDsaCounterSigners = new Map<string, { publicKey: Buffer; alg: CoseAlg }>();
  for (const [kid, rec] of keyRecords) {
    if (!assignedKids.has(kid) && rec.mlDsaPublicKey) {
      mlDsaCounterSigners.set(kid, { publicKey: rec.mlDsaPublicKey, alg: rec.alg });
    }
  }
  for (const w of file.witness_policy.witnesses) noteVerifiers.push(w.key);
  return {
    format: 2,
    issuers,
    logKeys,
    noteVerifiers,
    witnessPolicy: {
      quorum: file.witness_policy.quorum,
      witnesses: file.witness_policy.witnesses.map((w) => ({ name: w.name, verifier: w.key })),
    },
    ...(mlDsaCounterSigners.size > 0 ? { mlDsaCounterSigners } : {}),
    canonicalJson: canonicalizeJson(file),
    keys: keyRecords,
    logs: file.logs.map((l) => ({ origin: l.origin, kid: l.kid, operator: l.operator })),
    issuerRecords,
    witnesses: file.witness_policy.witnesses.map((w) => ({
      name: w.name,
      verifier: w.key,
      operator: w.operator,
      independent: w.independent,
    })),
    requiredChecks: [...file.required_checks],
    trustFileSignature: verifyTrustFileSignature(file, roots),
  };
}

/** Builds an unsigned version 2 trust file from public keys for issuance tooling, tests and vectors. */
export function buildTrustFileV2(input: {
  keys: Array<{
    kid: string;
    publicKey?: KeyObject;
    coseKeyBytes?: Buffer;
    validFrom: number;
    validUntil?: number;
    revokedAt?: number;
    reason?: string;
  }>;
  logs: TrustLogV2[];
  issuers: Array<{ id: string; kids: string[]; verifiedDomain?: string; complete: boolean }>;
  witnessPolicy: {
    quorum: number;
    witnesses: Array<{ name: string; publicKey: KeyObject; operator: string; independent: boolean }>;
  };
  requiredChecks: CheckName[];
}): TrustFileV2 {
  const algName = (alg: CoseAlg): TrustKeyAlg =>
    alg === COSE_ALG.EdDSA
      ? 'EdDSA'
      : alg === COSE_ALG.ES384
        ? 'ES384'
        : alg === COSE_ALG.ES256
          ? 'ES256'
          : alg === COSE_ALG.MLDSA44
            ? 'ML-DSA-44'
            : alg === COSE_ALG.MLDSA65
              ? 'ML-DSA-65'
              : alg === COSE_ALG.MLDSA87
                ? 'ML-DSA-87'
                : fail('$.keys', `algorithm ${alg} is not allowed`);
  const file: TrustFileV2 = {
    version: 2,
    keys: input.keys.map((k) => {
      if (k.coseKeyBytes) {
        const pubB64u = k.coseKeyBytes.toString('base64url');
        const decoded = decodeTrustKeyCose(pubB64u);
        return {
          kid: k.kid,
          public_key: pubB64u,
          alg: algName(decoded.alg),
          valid_from: k.validFrom,
          ...(k.validUntil !== undefined ? { valid_until: k.validUntil } : {}),
          ...(k.revokedAt !== undefined ? { revoked_at: k.revokedAt } : {}),
          ...(k.reason !== undefined ? { reason: k.reason } : {}),
        };
      }
      if (!k.publicKey) fail('$.keys', `key ${k.kid} requires publicKey or coseKeyBytes`);
      const coseKey = coseKeyFromPublic(k.publicKey, k.kid);
      const { alg } = publicKeyFromCose(coseKey as Map<unknown, unknown>);
      return {
        kid: k.kid,
        public_key: cborEncode(coseKey).toString('base64url'),
        alg: algName(alg),
        valid_from: k.validFrom,
        ...(k.validUntil !== undefined ? { valid_until: k.validUntil } : {}),
        ...(k.revokedAt !== undefined ? { revoked_at: k.revokedAt } : {}),
        ...(k.reason !== undefined ? { reason: k.reason } : {}),
      };
    }),
    logs: input.logs.map((l) => ({ ...l })),
    issuers: input.issuers.map((i) => ({
      id: i.id,
      keys: [...i.kids],
      ...(i.verifiedDomain !== undefined ? { verified_domain: i.verifiedDomain } : {}),
      complete: i.complete,
    })),
    witness_policy: {
      quorum: input.witnessPolicy.quorum,
      witnesses: input.witnessPolicy.witnesses.map((w) => ({
        name: w.name,
        key: noteVerifierString(w.name, NOTE_KEY_COSIGNATURE, ed25519RawPublic(w.publicKey)),
        operator: w.operator,
        independent: w.independent,
      })),
    },
    required_checks: [...input.requiredChecks],
  };
  // Every file this builds must pass the strict parser it will meet.
  return parseTrustFileV2(JSON.parse(JSON.stringify(file)));
}

/** True when a parsed JSON document declares itself a version 2 trust file (version 1 has no `version` field). */
export function isTrustFileV2(json: unknown): boolean {
  return typeof json === 'object' && json !== null && (json as { version?: unknown }).version === TRUST_FILE_VERSION;
}
