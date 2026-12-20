/**
 * Signing keys for Hivemind Receipts. One `ReceiptSigner` interface covers
 * local keys (including development and tests) and AWS KMS keys (`KmsSigner`,
 * Ed25519 only). COSE algorithm IDs are ES256 = -7, EdDSA = -8, ES384 = -35
 * and ML-DSA-44/65/87 = -48/-49/-50 (RFC 9964).
 * Public keys travel as COSE_Key maps so every verifier sees the same bytes.
 */
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { XMLParser } from 'fast-xml-parser';
import { cborDecode, cborEncode } from './cbor.js';

export const COSE_ALG = {
  ES256: -7,
  EdDSA: -8,
  ES384: -35,
  MLDSA44: -48,
  MLDSA65: -49,
  MLDSA87: -50,
} as const;
export type CoseAlg = (typeof COSE_ALG)[keyof typeof COSE_ALG];

/**
 * Registered COSE signature algorithms accepted by default for customer-issued
 * statements are EdDSA, ES256 and ES384.
 */
export const CUSTOMER_ISSUER_ALLOWED_ALGS: readonly CoseAlg[] = [
  COSE_ALG.EdDSA,
  COSE_ALG.ES256,
  COSE_ALG.ES384,
] as const;

/**
 * Keys operated by Hypereum (log checkpoint and receipt keys, Hivemind AX issuer keys)
 * are restricted to EdDSA (-8).
 */
export const HYPEREUM_OPERATED_ALLOWED_ALGS: readonly CoseAlg[] = [
  COSE_ALG.EdDSA,
] as const;

export type ReceiptsMode = 'dev' | 'prod';

/**
 * Returns the active key-custody mode (`RECEIPTS_MODE=dev|prod`). When
 * `NODE_ENV === 'production'`, unset or empty `RECEIPTS_MODE` resolves to
 * `'prod'` and explicit `RECEIPTS_MODE=dev` raises an error.
 *
 * `'dev'` is the default only when `NODE_ENV !== 'production'`. It permits
 * file and environment keys. A caller can print the `"DEV KEYS"` banner at boot.
 * In `'prod'`, custody checks require KMS/HSM or FROST and refuse local PEM
 * import and export. Mode selection alone does not enforce process startup policy.
 */
export function getReceiptsMode(env: NodeJS.ProcessEnv = process.env): ReceiptsMode {
  const raw = env['RECEIPTS_MODE']?.trim();
  const isProduction = env['NODE_ENV']?.trim() === 'production';
  if (raw === undefined || raw === '') {
    return isProduction ? 'prod' : 'dev';
  }
  if (raw === 'prod') return 'prod';
  if (raw === 'dev') {
    if (isProduction) {
      throw new Error(
        'Refusing RECEIPTS_MODE=dev when NODE_ENV=production: production deployments must run in RECEIPTS_MODE=prod',
      );
    }
    return 'dev';
  }
  throw new Error(`Invalid RECEIPTS_MODE "${raw}": must be 'dev' or 'prod'`);
}

export function assertDevKeyCustodyAllowed(source: string, env: NodeJS.ProcessEnv = process.env): void {
  if (getReceiptsMode(env) === 'prod') {
    throw new Error(
      `[RECEIPTS_MODE=prod] Key custody violation: refusing to use ${source} in prod mode (KMS/HSM or FROST required)`,
    );
  }
}

export function logDevKeysBanner(detail = 'file/env keys enabled for development'): string {
  const line = `DEV KEYS: RECEIPTS_MODE=dev (${detail})`;
  console.log(line);
  return line;
}

export function sha256(data: Uint8Array | string): Buffer {
  return createHash('sha256').update(data).digest();
}
export function b64u(buf: Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}
export function b64uDecode(s: string): Buffer {
  return Buffer.from(s, 'base64url');
}

export interface ReceiptSigner {
  readonly alg: CoseAlg;
  readonly kid: string;
  sign(data: Buffer): Promise<Buffer>;
  publicCoseKey(): Map<number, unknown>;
  publicKeyObject(): KeyObject;
}

export function coseKeyFromPublic(publicKey: KeyObject, kid?: string): Map<number, unknown> {
  const jwk = publicKey.export({ format: 'jwk' }) as {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
  };
  const m = new Map<number, unknown>();
  if (jwk.kty === 'EC') {
    const isP384 = jwk.crv === 'P-384';
    m.set(1, 2); // kty EC2
    m.set(3, isP384 ? COSE_ALG.ES384 : COSE_ALG.ES256);
    m.set(-1, isP384 ? 2 : 1); // crv P-384 (2) or P-256 (1)
    m.set(-2, b64uDecode(jwk.x!));
    m.set(-3, b64uDecode(jwk.y!));
  } else if (jwk.kty === 'OKP') {
    m.set(1, 1); // kty OKP
    m.set(3, COSE_ALG.EdDSA);
    m.set(-1, 6); // crv Ed25519
    m.set(-2, b64uDecode(jwk.x!));
  } else throw new Error(`unsupported key type ${String(jwk.kty)}`);
  const resolvedKid = kid && kid.length > 0 ? kid : coseKeyThumbprint(publicKey);
  m.set(2, Buffer.from(resolvedKid, 'utf8'));
  return m;
}

/**
 * Returns the RFC 9679 COSE Key Thumbprint over deterministic CBOR (RFC 8949 Section 4.2.1)
 * of the required public key parameters ({1: kty, -1: crv, -2: x[, -3: y]}).
 */
export function coseKeyThumbprint(publicKey: KeyObject): string {
  const jwk = publicKey.export({ format: 'jwk' }) as {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
  };
  const thumbprintMap = new Map<number, unknown>();
  if (jwk.kty === 'EC') {
    thumbprintMap.set(1, 2);
    thumbprintMap.set(-1, jwk.crv === 'P-384' ? 2 : 1);
    thumbprintMap.set(-2, b64uDecode(jwk.x!));
    thumbprintMap.set(-3, b64uDecode(jwk.y!));
  } else if (jwk.kty === 'OKP') {
    thumbprintMap.set(1, 1);
    thumbprintMap.set(-1, 6);
    thumbprintMap.set(-2, b64uDecode(jwk.x!));
  } else {
    throw new Error(`unsupported key type ${String(jwk.kty)}`);
  }
  return b64u(sha256(cborEncode(thumbprintMap)));
}

/** Computes the RFC 9679 COSE Key Thumbprint directly from a decoded COSE_Key map. */
export function coseKeyThumbprintFromCoseKey(coseKey: Map<unknown, unknown>): string {
  const kty = Number(coseKey.get(1));
  const crv = Number(coseKey.get(-1));
  const x = Buffer.from(coseKey.get(-2) as Uint8Array);
  const thumbprintMap = new Map<number, unknown>([
    [1, kty],
    [-1, crv],
    [-2, x],
  ]);
  if (kty === 2) {
    thumbprintMap.set(-3, Buffer.from(coseKey.get(-3) as Uint8Array));
  }
  return b64u(sha256(cborEncode(thumbprintMap)));
}

export function publicKeyFromCoseKey(coseKey: Map<unknown, unknown>): { key: KeyObject; alg: CoseAlg; kid: string } {
  const kty = coseKey.get(1);
  const kidRaw = coseKey.get(2);
  const rawKidStr = kidRaw instanceof Uint8Array ? Buffer.from(kidRaw).toString('utf8') : String(kidRaw ?? '');
  const kid = rawKidStr.length > 0 ? rawKidStr : coseKeyThumbprintFromCoseKey(coseKey);
  if (kty === 2) {
    const crv = Number(coseKey.get(-1));
    const isP384 = crv === 2;
    return {
      alg: isP384 ? COSE_ALG.ES384 : COSE_ALG.ES256,
      kid,
      key: createPublicKey({
        format: 'jwk',
        key: {
          kty: 'EC',
          crv: isP384 ? 'P-384' : 'P-256',
          x: b64u(coseKey.get(-2) as Uint8Array),
          y: b64u(coseKey.get(-3) as Uint8Array),
        },
      }),
    };
  }
  if (kty === 1) {
    return {
      alg: COSE_ALG.EdDSA,
      kid,
      key: createPublicKey({
        format: 'jwk',
        key: { kty: 'OKP', crv: 'Ed25519', x: b64u(coseKey.get(-2) as Uint8Array) },
      }),
    };
  }
  throw new Error(`unsupported COSE key type ${String(kty)}`);
}

export function verifyWithAlg(alg: CoseAlg, key: KeyObject, data: Buffer, sig: Buffer): boolean {
  if (alg === COSE_ALG.ES256)
    return cryptoVerify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
  if (alg === COSE_ALG.ES384)
    return cryptoVerify('sha384', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
  if (alg === COSE_ALG.EdDSA) return cryptoVerify(null, data, key, sig);
  throw new Error(`algorithm ${alg} needs a KMS-backed verifier in this runtime`);
}

export class LocalSigner implements ReceiptSigner {
  readonly alg: CoseAlg;
  readonly kid: string;
  constructor(
    private readonly privateKey: KeyObject,
    kid?: string,
  ) {
    const pub = createPublicKey(privateKey);
    const jwk = pub.export({ format: 'jwk' }) as { kty?: string; crv?: string };
    this.alg =
      jwk.kty === 'OKP'
        ? COSE_ALG.EdDSA
        : jwk.crv === 'P-384'
          ? COSE_ALG.ES384
          : COSE_ALG.ES256;
    this.kid = kid && kid.length > 0 ? kid : coseKeyThumbprint(pub);
  }
  static generate(kind: 'ES256' | 'ES384' | 'Ed25519', kid?: string): LocalSigner {
    const { privateKey } =
      kind === 'Ed25519'
        ? generateKeyPairSync('ed25519')
        : generateKeyPairSync('ec', { namedCurve: kind === 'ES384' ? 'P-384' : 'P-256' });
    return new LocalSigner(privateKey, kid);
  }
  static fromPem(pem: string, kid?: string, env: NodeJS.ProcessEnv = process.env): LocalSigner {
    assertDevKeyCustodyAllowed(`LocalSigner.fromPem (PEM private key for ${kid ?? 'thumbprint'})`, env);
    return new LocalSigner(createPrivateKey(pem), kid);
  }
  exportPrivatePem(env: NodeJS.ProcessEnv = process.env): string {
    assertDevKeyCustodyAllowed(`LocalSigner.exportPrivatePem (raw PEM private key export for ${this.kid})`, env);
    return this.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
  }
  async sign(data: Buffer): Promise<Buffer> {
    if (this.alg === COSE_ALG.EdDSA) return cryptoSign(null, data, this.privateKey);
    if (this.alg === COSE_ALG.ES384)
      return cryptoSign('sha384', data, { key: this.privateKey, dsaEncoding: 'ieee-p1363' });
    return cryptoSign('sha256', data, { key: this.privateKey, dsaEncoding: 'ieee-p1363' });
  }
  publicKeyObject(): KeyObject {
    return createPublicKey(this.privateKey);
  }
  publicCoseKey(): Map<number, unknown> {
    return coseKeyFromPublic(this.publicKeyObject(), this.kid);
  }
  thumbprint(): string {
    return coseKeyThumbprint(this.publicKeyObject());
  }
}

/**
 * Ed25519 key spec required by the AWS KMS signer.
 */
export const KMS_ED25519_KEY_SPEC = 'ECC_NIST_EDWARDS25519' as const;
export const KMS_ED25519_SIGNING_ALGORITHM = 'ED25519_SHA_512' as const;
export const KMS_ED25519_MESSAGE_TYPE = 'RAW' as const;
export const KMS_SIGN_VERIFY_KEY_USAGE = 'SIGN_VERIFY' as const;
/** Message length accepted by this signer, 1 to 4,096 bytes (API_Sign, `Message` length constraints). */
export const KMS_SIGN_MESSAGE_MAX_BYTES = 4096;
/**
 * Single-region KMS key ARN across standard AWS partitions (`aws`, `aws-us-gov`, `aws-cn`).
 * Hypereum-operated keys (log, witness, trust root, platform issuer) require
 * single-region keys (`key/<uuid>`) to restrict custody to one region. The pattern
 * checks the ARN shape. It cannot establish jurisdiction.
 */
export const KMS_KEY_ARN_RE = /^arn:aws(?:-us-gov|-cn)?:kms:[a-z0-9-]{1,32}:[0-9]{12}:key\/[0-9a-f-]{36}$/;
/**
 * Customer BYOK KMS key ARN across standard AWS partitions (`aws`, `aws-us-gov`, `aws-cn`),
 * accepting both single-region keys (`key/<uuid>`) and multi-region keys (`key/mrk-<32hex>`).
 */
export const KMS_BYOK_KEY_ARN_RE =
  /^arn:aws(?:-us-gov|-cn)?:kms:[a-z0-9-]{1,32}:[0-9]{12}:key\/(?:[0-9a-f-]{36}|mrk-[0-9a-f]{32})$/;
/** AWS IAM role ARN pattern for the `aws`, `aws-us-gov` and `aws-cn` partitions. */
export const AWS_IAM_ROLE_ARN_RE =
  /^arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:role\/(?:[A-Za-z0-9_+=,.@-]+\/)*[A-Za-z0-9_+=,.@-]{1,64}$/;
/** Standard AWS region identifier (e.g. `eu-central-1`, `us-gov-west-1`, `cn-north-1`). */
export const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
/** Default `aws_signing_helper` timeout in milliseconds, used to reject a stalled `inflight` request. */
export const ROLES_ANYWHERE_HELPER_TIMEOUT_MS = 15_000;
/** Default timeout in milliseconds for AWS STS AssumeRole HTTP requests. */
export const STS_ASSUME_ROLE_TIMEOUT_MS = 10_000;

export type AwsPartition = 'aws' | 'aws-us-gov' | 'aws-cn';

export interface ParsedKmsKeyArn {
  readonly partition: AwsPartition;
  readonly region: string;
  readonly accountId: string;
  readonly keyId: string;
  readonly multiRegion: boolean;
}

/** Returns the parsed AWS KMS key ARN (single-region `uuid` or multi-region `mrk-<hex>`) or null for a malformed ARN. */
export function parseKmsKeyArn(arn: string): ParsedKmsKeyArn | null {
  if (!KMS_BYOK_KEY_ARN_RE.test(arn)) return null;
  const parts = arn.split(':');
  if (parts.length !== 6) return null;
  const partition = parts[1] as AwsPartition;
  const region = parts[3]!;
  const accountId = parts[4]!;
  const resource = parts[5]!;
  const keyId = resource.slice('key/'.length);
  return {
    partition,
    region,
    accountId,
    keyId,
    multiRegion: keyId.startsWith('mrk-'),
  };
}

/** What the signer asks KMS through: the SDK client's `send`, or a test's mock. */
export interface KmsClientLike {
  send(command: unknown): Promise<unknown>;
}

/** KMS could not answer or sign. `code` holds the filtered error name or failed check instead of the full response. */
export class KmsSigningUnavailableError extends Error {
  constructor(
    readonly phase: 'public_key' | 'sign',
    readonly code: string,
  ) {
    super(`signing unavailable: KMS ${phase === 'public_key' ? 'GetPublicKey' : 'Sign'} did not give a usable answer (${code})`);
    this.name = 'KmsSigningUnavailableError';
  }
}

/** The key asked for, or the key KMS answered with, is not an Ed25519 signing key: nothing is signed with it. */
export class KmsKeyRefusedError extends Error {
  constructor(readonly why: string) {
    super(`KMS key refused: ${why}`);
    this.name = 'KmsKeyRefusedError';
  }
}

/** What GetPublicKey answered, once every check passed. */
export interface KmsPublicKeyFacts {
  /** The key ARN in KMS's answer (GetPublicKey `KeyId`). */
  readonly keyArn: string;
  readonly keySpec: typeof KMS_ED25519_KEY_SPEC;
  readonly publicKey: KeyObject;
  /** RFC 9679 COSE Key Thumbprint of `publicKey`: the kid of a signer given none. */
  readonly thumbprint: string;
}

const KID_TEXT_RE = /^[A-Za-z0-9_-]{1,128}$/;
const KMS_ERROR_CODE_RE = /^[A-Za-z0-9_.:-]{1,100}$/;
const KMS_NAME_RE = /^[A-Z0-9_]{1,40}$/;

/** KMS's error name, when it has a readable one; otherwise `unnamed_error` (a reason, never a success). */
function kmsErrorCode(err: unknown): string {
  const name = typeof err === 'object' && err !== null && 'name' in err ? (err as { name: unknown }).name : undefined;
  return typeof name === 'string' && KMS_ERROR_CODE_RE.test(name) ? name : 'unnamed_error';
}

function shown(v: unknown): string {
  if (v === undefined) return 'absent';
  return typeof v === 'string' && KMS_NAME_RE.test(v) ? v : 'not a KMS name';
}

function answerFields(out: unknown): Record<string, unknown> {
  return typeof out === 'object' && out !== null ? (out as Record<string, unknown>) : {};
}

/**
 * Returns key details from a GetPublicKey answer for an Ed25519 signing key offering ED25519_SHA_512, named by its ARN.
 * Hypereum-operated keys require single-region ARNs (`KMS_KEY_ARN_RE`); customer BYOK keys may pass
 * `{ allowMultiRegion: true }` to accept `mrk-*` ARNs as well.
 */
export function checkKmsEd25519PublicKeyAnswer(
  out: unknown,
  opts?: { readonly allowMultiRegion?: boolean },
): KmsPublicKeyFacts {
  const o = answerFields(out);
  if (o['KeySpec'] !== KMS_ED25519_KEY_SPEC) {
    throw new KmsKeyRefusedError(`key spec ${shown(o['KeySpec'])}, not ${KMS_ED25519_KEY_SPEC}`);
  }
  if (o['KeyUsage'] !== KMS_SIGN_VERIFY_KEY_USAGE) {
    throw new KmsKeyRefusedError(`key usage ${shown(o['KeyUsage'])}, not ${KMS_SIGN_VERIFY_KEY_USAGE}`);
  }
  const algorithms = o['SigningAlgorithms'];
  if (!Array.isArray(algorithms) || !algorithms.includes(KMS_ED25519_SIGNING_ALGORITHM)) {
    throw new KmsKeyRefusedError(`the key does not offer ${KMS_ED25519_SIGNING_ALGORITHM}`);
  }
  const keyArn = o['KeyId'];
  const arnPattern = opts?.allowMultiRegion ? KMS_BYOK_KEY_ARN_RE : KMS_KEY_ARN_RE;
  if (typeof keyArn !== 'string' || !arnPattern.test(keyArn)) {
    throw new KmsKeyRefusedError('the answer names no key ARN');
  }
  const der = o['PublicKey'];
  if (!(der instanceof Uint8Array) || der.length === 0) throw new KmsKeyRefusedError('the answer holds no public key');
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: Buffer.from(der), format: 'der', type: 'spki' });
  } catch {
    throw new KmsKeyRefusedError('the public key is not a DER SubjectPublicKeyInfo');
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new KmsKeyRefusedError(`the public key is ${String(publicKey.asymmetricKeyType)}, not ed25519`);
  }
  return { keyArn, keySpec: KMS_ED25519_KEY_SPEC, publicKey, thumbprint: coseKeyThumbprint(publicKey) };
}

export interface AwsBasicCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string | undefined;
}

export interface DerivedAwsCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken: string;
  readonly expiration: Date;
}

function readEnvAny(env: NodeJS.ProcessEnv, names: readonly string[]): string | undefined {
  for (const name of names) {
    const val = env[name]?.trim();
    if (val) return val;
  }
  return undefined;
}

function readPemFromEnv(env: NodeJS.ProcessEnv, b64Names: readonly string[], pemNames: readonly string[]): string | undefined {
  const b64 = readEnvAny(env, b64Names);
  if (b64) return Buffer.from(b64, 'base64').toString('utf8');
  return readEnvAny(env, pemNames);
}

/**
 * Returns an AWS IAM Roles Anywhere provider that invokes `aws_signing_helper`, or null without a role ARN.
 * It writes temporary PEM material in `/dev/shm` by default if writable and searchable, falling back to `os.tmpdir()`
 * (`0700` directory, `0600` files). In `finally` it tries to overwrite both written files with zeros
 * before removing the directory. Cleanup errors are ignored.
 *
 * The default 15s subprocess timeout rejects a stalled request, sends SIGTERM and schedules SIGKILL.
 * The `inflight` slot clears when the attempt settles, allowing a retry.
 */
export async function resolveRolesAnywhereCredentialsProvider(
  region: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
  opts?: { readonly timeoutMs?: number; readonly shmDir?: string },
): Promise<(() => Promise<DerivedAwsCredentials>) | null> {
  const roleArn = readEnvAny(env, ['AWS_ROLES_ANYWHERE_ROLE_ARN', 'ROLES_ANYWHERE_ROLE_ARN']);
  if (!roleArn) return null;
  const trustAnchorArn = readEnvAny(env, ['AWS_ROLES_ANYWHERE_TRUST_ANCHOR_ARN', 'ROLES_ANYWHERE_TRUST_ANCHOR_ARN']);
  const profileArn = readEnvAny(env, ['AWS_ROLES_ANYWHERE_PROFILE_ARN', 'ROLES_ANYWHERE_PROFILE_ARN']);
  const certificatePem = readPemFromEnv(
    env,
    ['AWS_ROLES_ANYWHERE_CERT_B64', 'ROLES_ANYWHERE_CERT_B64'],
    ['AWS_ROLES_ANYWHERE_CERT_PEM', 'ROLES_ANYWHERE_CERT_PEM'],
  );
  const privateKeyPem = readPemFromEnv(
    env,
    ['AWS_ROLES_ANYWHERE_KEY_B64', 'ROLES_ANYWHERE_KEY_B64'],
    ['AWS_ROLES_ANYWHERE_PRIVATE_KEY', 'ROLES_ANYWHERE_PRIVATE_KEY'],
  );
  const helperPath =
    readEnvAny(env, ['ROLES_ANYWHERE_SIGNING_HELPER_PATH', 'AWS_ROLES_ANYWHERE_SIGNING_HELPER_PATH']) ??
    '/usr/local/bin/aws_signing_helper';
  const targetRegion = region ?? readEnvAny(env, ['AWS_REGION', 'AWS_DEFAULT_REGION']) ?? 'eu-central-1';
  const timeoutMs = opts?.timeoutMs ?? ROLES_ANYWHERE_HELPER_TIMEOUT_MS;
  const shmCandidate = opts?.shmDir ?? '/dev/shm';

  const [{ spawn }, { access, chmod, constants, mkdtemp, writeFile, rm }, { tmpdir }, { join }] = await Promise.all([
    import('node:child_process'),
    import('node:fs/promises'),
    import('node:os'),
    import('node:path'),
  ]);

  let cached: DerivedAwsCredentials | null = null;
  let inflight: Promise<DerivedAwsCredentials> | null = null;

  const chooseSecureTempRoot = async (): Promise<string> => {
    try {
      await access(shmCandidate, constants.W_OK | constants.X_OK);
      return shmCandidate;
    } catch {
      return tmpdir();
    }
  };

  const deriveOnce = async (): Promise<DerivedAwsCredentials> => {
    if (!trustAnchorArn || !profileArn || !certificatePem || !privateKeyPem) {
      throw new Error('Roles Anywhere configuration is incomplete (trust anchor, profile, cert, or key missing)');
    }
    const baseDir = await chooseSecureTempRoot();
    const dir = await mkdtemp(join(baseDir, 'receipts-ra-'));
    const certPath = join(dir, 'cert.pem');
    const keyPath = join(dir, 'key.pem');
    const certBytes = Buffer.from(certificatePem, 'utf8');
    const keyBytes = Buffer.from(privateKeyPem, 'utf8');
    let keyWritten = false;
    let certWritten = false;
    try {
      await chmod(dir, 0o700);
      await writeFile(certPath, certBytes, { mode: 0o600 });
      certWritten = true;
      await writeFile(keyPath, keyBytes, { mode: 0o600 });
      keyWritten = true;
      const args = [
        'credential-process',
        '--certificate',
        certPath,
        '--private-key',
        keyPath,
        '--trust-anchor-arn',
        trustAnchorArn,
        '--profile-arn',
        profileArn,
        '--role-arn',
        roleArn,
        '--region',
        targetRegion,
      ];
      const res = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn(helperPath, args, {
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: timeoutMs,
        });
        let settled = false;
        let stdout = '';
        let stderr = '';
        let killEscalationTimer: NodeJS.Timeout | undefined;
        const hardTimer = setTimeout(() => {
          if (settled) return;
          settled = true;
          try {
            child.kill('SIGTERM');
          } catch {
            // ignore kill error if process already exited
          }
          killEscalationTimer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {
            }
          }, 500);
          killEscalationTimer.unref?.();
          const err = new Error(`Roles Anywhere signing helper timed out after ${timeoutMs}ms`);
          err.name = 'TimeoutError';
          reject(err);
        }, timeoutMs);
        hardTimer.unref?.();

        const clearTimers = () => {
          clearTimeout(hardTimer);
          if (killEscalationTimer) clearTimeout(killEscalationTimer);
        };

        child.stdout.on('data', (d: Buffer) => {
          stdout += d.toString();
        });
        child.stderr.on('data', (d: Buffer) => {
          stderr += d.toString();
        });
        child.on('error', (err) => {
          clearTimers();
          if (settled) return;
          settled = true;
          reject(err);
        });
        child.on('close', (code) => {
          clearTimers();
          if (settled) return;
          settled = true;
          resolve({ code, stdout, stderr });
        });
      });
      if (res.code !== 0) {
        throw new Error(`Roles Anywhere signing helper exited ${res.code} (stderr ${res.stderr.length}b)`);
      }
      const parsed = JSON.parse(res.stdout) as {
        AccessKeyId?: unknown;
        SecretAccessKey?: unknown;
        SessionToken?: unknown;
        Expiration?: unknown;
      };
      if (
        typeof parsed.AccessKeyId !== 'string' ||
        typeof parsed.SecretAccessKey !== 'string' ||
        typeof parsed.SessionToken !== 'string' ||
        typeof parsed.Expiration !== 'string' ||
        !parsed.AccessKeyId ||
        !parsed.SecretAccessKey ||
        !parsed.SessionToken ||
        !parsed.Expiration
      ) {
        throw new Error('Roles Anywhere signing helper output is missing required credential fields');
      }
      const expiration = new Date(parsed.Expiration);
      if (Number.isNaN(expiration.getTime()) || expiration.getTime() <= Date.now()) {
        throw new Error('Roles Anywhere signing helper returned an invalid or expired credential');
      }
      const creds: DerivedAwsCredentials = {
        accessKeyId: parsed.AccessKeyId,
        secretAccessKey: parsed.SecretAccessKey,
        sessionToken: parsed.SessionToken,
        expiration,
      };
      cached = creds;
      return creds;
    } finally {
      if (keyWritten) {
        await writeFile(keyPath, Buffer.alloc(keyBytes.length, 0), { mode: 0o600 }).catch(() => undefined);
      }
      if (certWritten) {
        await writeFile(certPath, Buffer.alloc(certBytes.length, 0), { mode: 0o600 }).catch(() => undefined);
      }
      keyBytes.fill(0);
      certBytes.fill(0);
      await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
  };

  return async (): Promise<DerivedAwsCredentials> => {
    if (cached && cached.expiration.getTime() - Date.now() > 300_000) {
      return cached;
    }
    if (!inflight) {
      inflight = deriveOnce().finally(() => {
        inflight = null;
      });
    }
    return inflight;
  };
}

// The AWS SigV4 STS AssumeRole client for customer BYOK KMS keys parses responses with fast-xml-parser.

export interface AssumeByokKmsRoleInput {
  readonly roleArn: string;
  readonly region: string;
  /** Mandatory ExternalId (= workspaceId) for the role policy to check against confused-deputy requests. */
  readonly externalId: string;
  readonly sessionName?: string | undefined;
  readonly durationSeconds?: number | undefined;
  readonly baseCredentials?: AwsBasicCredentials | (() => Promise<AwsBasicCredentials>) | undefined;
  /** Injectable fetch callback for deterministic unit testing. */
  readonly fetchImpl?: typeof fetch | undefined;
  /** Injectable clock for deterministic SigV4 signing tests. */
  readonly now?: Date | undefined;
  readonly timeoutMs?: number | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
}

const STS_XML_PARSER = new XMLParser({
  ignoreAttributes: true,
  parseTagValue: false,
  trimValues: true,
});

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = iso.slice(0, 10).replace(/-/g, '');
  const timePart = iso.slice(11, 19).replace(/:/g, '');
  return { amzDate: `${dateStamp}T${timePart}Z`, dateStamp };
}

function resolveStsHost(partition: AwsPartition, region: string): string {
  return partition === 'aws-cn' ? `sts.${region}.amazonaws.com.cn` : `sts.${region}.amazonaws.com`;
}

function sanitizeRoleSessionName(raw: string | undefined, externalId: string): string {
  const candidate = (raw ?? `hivemind-byok-${externalId}`).replace(/[^A-Za-z0-9_=,.@-]/g, '-');
  const trimmed = candidate.slice(0, 64);
  return trimmed.length >= 2 ? trimmed : 'hivemind-byok';
}

async function resolveBaseAwsCredentials(
  region: string,
  explicit: AssumeByokKmsRoleInput['baseCredentials'],
  env: NodeJS.ProcessEnv,
): Promise<AwsBasicCredentials> {
  if (typeof explicit === 'function') {
    return explicit();
  }
  if (explicit) {
    return explicit;
  }
  const raProvider = await resolveRolesAnywhereCredentialsProvider(region, env);
  if (raProvider) {
    return raProvider();
  }
  const accessKeyId = env['AWS_ACCESS_KEY_ID']?.trim();
  const secretAccessKey = env['AWS_SECRET_ACCESS_KEY']?.trim();
  const sessionToken = env['AWS_SESSION_TOKEN']?.trim();
  if (accessKeyId && secretAccessKey) {
    return {
      accessKeyId,
      secretAccessKey,
      ...(sessionToken ? { sessionToken } : {}),
    };
  }
  throw new KmsSigningUnavailableError('public_key', 'missing_base_aws_credentials');
}

/**
 * Returns temporary credentials for a customer's cross-account IAM role via AWS STS `AssumeRole`.
 * The request uses AWS Signature Version 4 (`node:crypto` HMAC-SHA256), `redirect: 'error'` and
 * a 10-second default timeout. The caller supplies `ExternalId` (= `workspaceId`) so the role
 * policy can check the tenant to guard against a confused deputy.
 */
export async function assumeByokKmsRole(input: AssumeByokKmsRoleInput): Promise<DerivedAwsCredentials> {
  if (typeof input.roleArn !== 'string' || !AWS_IAM_ROLE_ARN_RE.test(input.roleArn)) {
    throw new KmsKeyRefusedError('BYOK IAM role ARN is invalid');
  }
  if (typeof input.region !== 'string' || !AWS_REGION_RE.test(input.region)) {
    throw new KmsKeyRefusedError('BYOK KMS region is invalid');
  }
  if (
    typeof input.externalId !== 'string' ||
    input.externalId.trim().length < 2 ||
    input.externalId.length > 1224 ||
    input.externalId.trim() !== input.externalId ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001F\u007F]/.test(input.externalId)
  ) {
    throw new KmsKeyRefusedError('BYOK STS AssumeRole requires a valid non-empty externalId (workspaceId)');
  }

  const durationSeconds = input.durationSeconds ?? 900;
  if (!Number.isSafeInteger(durationSeconds) || durationSeconds < 900 || durationSeconds > 3600) {
    throw new KmsKeyRefusedError('BYOK STS AssumeRole durationSeconds must be between 900 and 3600');
  }

  const partition = input.roleArn.split(':')[1] as AwsPartition;
  const host = resolveStsHost(partition, input.region);
  const endpoint = `https://${host}/`;
  const env = input.env ?? process.env;
  const baseCreds = await resolveBaseAwsCredentials(input.region, input.baseCredentials, env);
  const sessionName = sanitizeRoleSessionName(input.sessionName, input.externalId);

  const params = new URLSearchParams();
  params.set('Action', 'AssumeRole');
  params.set('DurationSeconds', String(durationSeconds));
  params.set('ExternalId', input.externalId);
  params.set('RoleArn', input.roleArn);
  params.set('RoleSessionName', sessionName);
  params.set('Version', '2011-06-15');
  const body = params.toString();

  const contentType = 'application/x-www-form-urlencoded; charset=utf-8';
  const now = input.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(now);
  const payloadHash = sha256(body).toString('hex');

  const headerEntries: Array<[string, string]> = [
    ['content-type', contentType],
    ['host', host],
    ['x-amz-date', amzDate],
  ];
  if (baseCreds.sessionToken) {
    headerEntries.push(['x-amz-security-token', baseCreds.sessionToken]);
  }
  headerEntries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const canonicalHeaders = headerEntries.map(([k, v]) => `${k}:${v}`).join('\n') + '\n';
  const signedHeaders = headerEntries.map(([k]) => k).join(';');
  const canonicalRequest = ['POST', '/', '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const credentialScope = `${dateStamp}/${input.region}/sts/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256(canonicalRequest).toString('hex')].join('\n');

  const kDate = hmacSha256(`AWS4${baseCreds.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, input.region);
  const kService = hmacSha256(kRegion, 'sts');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');
  const authorization =
    `AWS4-HMAC-SHA256 Credential=${baseCreds.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  // STS uses the regional AWS host chosen by resolveStsHost, including the .com.cn partition.
  const ssrfOpts: Record<string, unknown> = {};

  const fetchFn = input.fetchImpl ?? fetch;
  const timeoutMs = input.timeoutMs ?? STS_ASSUME_ROLE_TIMEOUT_MS;
  const headers: Record<string, string> = {
    'content-type': contentType,
    host,
    'x-amz-date': amzDate,
    authorization,
    accept: 'application/xml',
    ...(baseCreds.sessionToken ? { 'x-amz-security-token': baseCreds.sessionToken } : {}),
  };

  let res: Response;
  try {
    const init = {
      method: 'POST',
      headers,
      body,
      redirect: 'error' as const,
      signal: AbortSignal.timeout(timeoutMs),
      ...ssrfOpts,
    } as RequestInit;
    res = await fetchFn(endpoint, init);
  } catch (err) {
    throw new KmsSigningUnavailableError('public_key', kmsErrorCode(err));
  }

  let xmlText: string;
  try {
    xmlText = await res.text();
  } catch (err) {
    throw new KmsSigningUnavailableError('public_key', kmsErrorCode(err));
  }

  let parsedXml: Record<string, unknown>;
  try {
    parsedXml = STS_XML_PARSER.parse(xmlText) as Record<string, unknown>;
  } catch {
    throw new KmsSigningUnavailableError('public_key', 'sts_invalid_xml');
  }

  if (!res.ok) {
    const errResp = answerFields(parsedXml['ErrorResponse']);
    const errNode = answerFields(errResp['Error']);
    const rawCode = errNode['Code'];
    const code =
      typeof rawCode === 'string' && KMS_ERROR_CODE_RE.test(rawCode) ? rawCode : `StsHttp${res.status}`;
    throw new KmsSigningUnavailableError('public_key', code);
  }

  const assumeResp = answerFields(parsedXml['AssumeRoleResponse']);
  const assumeResult = answerFields(assumeResp['AssumeRoleResult']);
  const credsNode = answerFields(assumeResult['Credentials']);
  const accessKeyId = credsNode['AccessKeyId'];
  const secretAccessKey = credsNode['SecretAccessKey'];
  const sessionToken = credsNode['SessionToken'];
  const expirationRaw = credsNode['Expiration'];

  if (
    typeof accessKeyId !== 'string' ||
    typeof secretAccessKey !== 'string' ||
    typeof sessionToken !== 'string' ||
    typeof expirationRaw !== 'string' ||
    !accessKeyId ||
    !secretAccessKey ||
    !sessionToken ||
    !expirationRaw
  ) {
    throw new KmsSigningUnavailableError('public_key', 'sts_missing_credentials');
  }

  const expiration = new Date(expirationRaw);
  if (Number.isNaN(expiration.getTime()) || expiration.getTime() <= now.getTime()) {
    throw new KmsSigningUnavailableError('public_key', 'sts_expired_credentials');
  }

  return { accessKeyId, secretAccessKey, sessionToken, expiration };
}

export interface KmsSignerByokOptions {
  /** Customer cross-account IAM Role ARN to assume via STS before calling KMS. */
  readonly roleArn?: string | undefined;
  /** Mandatory ExternalId (= workspaceId) when `roleArn` is configured, for the role policy to check. */
  readonly externalId?: string | undefined;
  /** Whether customer BYOK keys can use multi-region KMS key ARNs (`key/mrk-<32hex>`). */
  readonly allowMultiRegion?: boolean | undefined;
  /** Optional injectable fetch callback for STS AssumeRole tests. */
  readonly stsFetchImpl?: typeof fetch | undefined;
  /** Optional base AWS credentials for STS AssumeRole tests. */
  readonly baseCredentials?: AwsBasicCredentials | (() => Promise<AwsBasicCredentials>) | undefined;
}

/**
 * AWS KMS signer for Ed25519 keys, including log, issuer, witness and trust root keys.
 * GetPublicKey must report key spec `ECC_NIST_EDWARDS25519`, signing usage and support
 * for `ED25519_SHA_512` before signing. The signer sends the message itself (`RAW`).
 *
 * Without a caller-supplied kid, the kid is unavailable until GetPublicKey returns.
 * It then defaults to the RFC 9679 thumbprint of the returned key, the identifier used
 * in version 2 trust files. There is no built-in key ID or default kid. A caller can
 * supply its own kid, but signing still waits for the public key check.
 *
 * A KMS error, missing or malformed signature, or signature that does not verify under
 * the returned public key causes `sign` to throw `KmsSigningUnavailableError` ("signing unavailable").
 * No signature is returned and no other key is tried. A batch caller can leave the batch pending.
 * The SDK loads on demand for KMS operations, outside verification. Tests inject a client.
 */
export class KmsSigner implements ReceiptSigner {
  readonly alg: CoseAlg = COSE_ALG.EdDSA;
  private client: KmsClientLike | null;
  private readonly region: string | undefined;
  private readonly explicitKid: string | undefined;
  private readonly byokOptions: KmsSignerByokOptions | undefined;
  private facts: KmsPublicKeyFacts | null = null;

  /**
   * @param keyId the configured key: its ARN (so the boot check can compare KMS's answer with it), id or alias.
   * @param alg EdDSA. Any other algorithm is refused here, before KMS is asked anything.
   * @param kid a kid of the caller's own, kept as given. Omitted, the kid is the key's thumbprint once GetPublicKey answers.
   * @param region the KMS region; else the region in the key ARN; else `AWS_REGION`.
   * @param clientOverride a client used instead of the SDK's (tests pass a mock: no AWS call, no network).
   * @param byokOptions optional customer BYOK configuration (cross-account STS roleArn + externalId + multi-region ARN support).
   */
  constructor(
    readonly keyId: string,
    alg: CoseAlg = COSE_ALG.EdDSA,
    kid?: string,
    region?: string,
    clientOverride?: KmsClientLike,
    byokOptions?: KmsSignerByokOptions,
  ) {
    if (alg !== COSE_ALG.EdDSA) {
      throw new KmsKeyRefusedError(`COSE algorithm ${alg} asked for: Hypereum-operated receipt keys are Ed25519 (EdDSA) only`);
    }
    if (typeof keyId !== 'string' || keyId.length === 0 || keyId.length > 2048) {
      throw new KmsKeyRefusedError('no KMS key id configured');
    }
    if (kid !== undefined && !KID_TEXT_RE.test(kid)) {
      throw new KmsKeyRefusedError('the kid given is not 1 to 128 base64url characters');
    }
    if (byokOptions?.roleArn !== undefined) {
      if (!AWS_IAM_ROLE_ARN_RE.test(byokOptions.roleArn)) {
        throw new KmsKeyRefusedError('BYOK IAM role ARN is invalid');
      }
      if (!byokOptions.externalId || byokOptions.externalId.trim().length === 0) {
        throw new KmsKeyRefusedError('BYOK KMS role assumption requires externalId (workspaceId)');
      }
    }
    const parts = keyId.split(':');
    const regionInArn = parts.length >= 6 && parts[3] ? parts[3] : undefined;
    this.region = region ?? regionInArn ?? process.env['AWS_REGION'];
    this.explicitKid = kid;
    this.client = clientOverride ?? null;
    this.byokOptions = byokOptions;
  }

  /** The caller's own kid if supplied. Otherwise the key's thumbprint, available only after GetPublicKey. */
  get kid(): string {
    if (this.explicitKid !== undefined) return this.explicitKid;
    if (this.facts === null) {
      throw new Error('this KMS signer has no kid until KMS answers GetPublicKey: await loadPublicKey() first');
    }
    return this.facts.thumbprint;
  }

  /** True once GetPublicKey has answered with an Ed25519 signing key. */
  get publicKeyLoaded(): boolean {
    return this.facts !== null;
  }

  private buildByokStsCredentialsProvider(): () => Promise<DerivedAwsCredentials> {
    const roleArn = this.byokOptions!.roleArn!;
    const externalId = this.byokOptions!.externalId!;
    const region = this.region ?? 'eu-central-1';
    const baseCredentials = this.byokOptions?.baseCredentials;
    const stsFetchImpl = this.byokOptions?.stsFetchImpl;
    let cached: DerivedAwsCredentials | null = null;
    let inflight: Promise<DerivedAwsCredentials> | null = null;
    return async (): Promise<DerivedAwsCredentials> => {
      if (cached && cached.expiration.getTime() - Date.now() > 120_000) {
        return cached;
      }
      if (!inflight) {
        inflight = assumeByokKmsRole({
          roleArn,
          region,
          externalId,
          ...(baseCredentials !== undefined ? { baseCredentials } : {}),
          ...(stsFetchImpl !== undefined ? { fetchImpl: stsFetchImpl } : {}),
        })
          .then((creds) => {
            cached = creds;
            return creds;
          })
          .finally(() => {
            inflight = null;
          });
      }
      return inflight;
    };
  }

  private async kms(): Promise<{
    client: KmsClientLike;
    SignCommand: new (input: object) => unknown;
    GetPublicKeyCommand: new (input: object) => unknown;
  }> {
    const mod = (await import('@aws-sdk/client-kms')) as unknown as {
      KMSClient: new (config: { region?: string; credentials?: () => Promise<unknown> }) => unknown;
      SignCommand: new (input: object) => unknown;
      GetPublicKeyCommand: new (input: object) => unknown;
    };
    if (this.client === null) {
      const credentials = this.byokOptions?.roleArn
        ? this.buildByokStsCredentialsProvider()
        : await resolveRolesAnywhereCredentialsProvider(this.region);
      this.client = new mod.KMSClient({
        ...(this.region !== undefined ? { region: this.region } : {}),
        ...(credentials !== null ? { credentials } : {}),
      }) as KmsClientLike;
    }
    return { client: this.client, SignCommand: mod.SignCommand, GetPublicKeyCommand: mod.GetPublicKeyCommand };
  }

  /**
   * Returns the public key after checking the KMS answer (`checkKmsEd25519PublicKeyAnswer`). A failed request throws
   * `KmsSigningUnavailableError` (phase `public_key`); an answer for any other kind of key throws `KmsKeyRefusedError`.
   */
  async loadPublicKey(): Promise<KeyObject> {
    if (this.facts !== null) return this.facts.publicKey;
    const { client, GetPublicKeyCommand } = await this.kms();
    let out: unknown;
    try {
      out = await client.send(new GetPublicKeyCommand({ KeyId: this.keyId }));
    } catch (err) {
      if (err instanceof KmsSigningUnavailableError || err instanceof KmsKeyRefusedError) throw err;
      throw new KmsSigningUnavailableError('public_key', kmsErrorCode(err));
    }
    this.facts = checkKmsEd25519PublicKeyAnswer(out, {
      allowMultiRegion: Boolean(this.byokOptions?.allowMultiRegion),
    });
    return this.facts.publicKey;
  }

  /** What GetPublicKey answered (key ARN, spec, public key, thumbprint). Throws before it has answered. */
  publicKeyFacts(): KmsPublicKeyFacts {
    if (this.facts === null) throw new Error('KMS has not answered GetPublicKey for this signer yet');
    return this.facts;
  }

  /**
   * Sends `data` to KMS (ED25519_SHA_512, MessageType RAW). Returns the 64-byte signature
   * only when it verifies under the public key GetPublicKey gave. An unusable response throws
   * `KmsSigningUnavailableError` (phase `sign`) without returning a signature.
   */
  async sign(data: Buffer): Promise<Buffer> {
    const facts = this.facts;
    if (facts === null) {
      throw new Error('a KMS signer signs only after KMS answered GetPublicKey: await loadPublicKey() first');
    }
    if (data.length === 0 || data.length > KMS_SIGN_MESSAGE_MAX_BYTES) {
      throw new Error(`KMS signs 1 to ${KMS_SIGN_MESSAGE_MAX_BYTES} bytes; this message is ${data.length} bytes`);
    }
    const { client, SignCommand } = await this.kms();
    let out: unknown;
    try {
      out = await client.send(
        new SignCommand({
          KeyId: this.keyId,
          Message: data,
          MessageType: KMS_ED25519_MESSAGE_TYPE,
          SigningAlgorithm: KMS_ED25519_SIGNING_ALGORITHM,
        }),
      );
    } catch (err) {
      if (err instanceof KmsSigningUnavailableError) throw err;
      throw new KmsSigningUnavailableError('sign', kmsErrorCode(err));
    }
    const o = answerFields(out);
    const raw = o['Signature'];
    if (!(raw instanceof Uint8Array) || raw.length !== 64) throw new KmsSigningUnavailableError('sign', 'malformed_signature');
    if (o['KeyId'] !== undefined && o['KeyId'] !== facts.keyArn) {
      throw new KmsSigningUnavailableError('sign', 'answered_for_another_key');
    }
    if (o['SigningAlgorithm'] !== undefined && o['SigningAlgorithm'] !== KMS_ED25519_SIGNING_ALGORITHM) {
      throw new KmsSigningUnavailableError('sign', 'another_signing_algorithm');
    }
    const signature = Buffer.from(raw);
    if (!cryptoVerify(null, data, facts.publicKey, signature)) {
      throw new KmsSigningUnavailableError('sign', 'signature_does_not_verify');
    }
    return signature;
  }

  publicKeyObject(): KeyObject {
    return this.publicKeyFacts().publicKey;
  }

  publicCoseKey(): Map<number, unknown> {
    return coseKeyFromPublic(this.publicKeyObject(), this.kid);
  }
}

export function derEcdsaToP1363(der: Buffer, partLen: number): Buffer {
  // Require exact sequence length, INTEGER tags, no trailing data and minimal
  // non-negative integer encodings to reject malformed signatures such as
  // Wycheproof's InvalidEncoding cases.
  let i = 0;
  if (der[i++] !== 0x30) throw new Error('bad DER signature');
  let seqLen = der[i++]!;
  if (seqLen & 0x80) {
    const n = seqLen & 0x7f;
    if (n === 0 || n > 2) throw new Error('bad DER length');
    seqLen = 0;
    for (let k = 0; k < n; k++) seqLen = seqLen * 256 + der[i++]!;
  }
  if (i + seqLen !== der.length) throw new Error('DER signature: trailing or missing data');
  const parts: Buffer[] = [];
  for (let p = 0; p < 2; p++) {
    if (der[i++] !== 0x02) throw new Error('bad DER integer');
    let len = der[i++]!;
    if (len & 0x80) throw new Error('bad DER integer length');
    if (len === 0 || len > partLen + 1) throw new Error('DER integer out of range');
    let v: Buffer = der.subarray(i, i + len);
    i += len;
    if (v[0]! & 0x80) throw new Error('DER integer is negative');
    if (len > 1 && v[0] === 0 && !(v[1]! & 0x80)) throw new Error('DER integer not minimal');
    while (v.length > 1 && v[0] === 0) v = v.subarray(1);
    if (v.length > partLen) throw new Error('DER integer too large');
    parts.push(Buffer.concat([Buffer.alloc(partLen - v.length), v]));
  }
  if (i !== der.length) throw new Error('DER signature: trailing data');
  return Buffer.concat(parts);
}

export function p1363ToDerEcdsa(raw: Buffer): Buffer {
  const half = raw.length / 2;
  const ints = [raw.subarray(0, half), raw.subarray(half)].map((v) => {
    let b = Buffer.from(v);
    while (b.length > 1 && b[0] === 0) b = b.subarray(1);
    if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return Buffer.concat([Buffer.from([0x02, b.length]), b]);
  });
  const body = Buffer.concat(ints);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** Returns the decoded COSE_Key map from a statement header or trust-root file. */
export function decodeCoseKey(bytes: Uint8Array): Map<unknown, unknown> {
  const v = cborDecode(bytes);
  if (!(v instanceof Map)) throw new Error('COSE_Key must be a CBOR map');
  return v as Map<unknown, unknown>;
}

// Crockford base32 ULID (action_id): 48-bit time + 80-bit randomness.
const ULID_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function ulid(now = Date.now(), random: (n: number) => Buffer): string {
  let t = BigInt(now);
  let time = '';
  for (let i = 0; i < 10; i++) {
    time = ULID_ALPHABET[Number(t % 32n)]! + time;
    t /= 32n;
  }
  const rnd = random(10);
  let r = 0n;
  for (const b of rnd) r = (r << 8n) | BigInt(b);
  let rand = '';
  for (let i = 0; i < 16; i++) {
    rand = ULID_ALPHABET[Number(r % 32n)]! + rand;
    r /= 32n;
  }
  return time + rand;
}
export const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;
