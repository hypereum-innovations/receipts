/**
 * Bilateral counterparty confirmations (W0-W3) for Hivemind Receipts.
 *
 * The level depends on the checks, regardless of self-asserted capsule fields.
 *  - W0: Self-attested intent only when there is no verified wire-observed response digest,
 *        bilateral counterparty signature or external public anchor. Also the fallback when
 *        the statement signature or capsule check did not pass.
 *  - W1: Wire-observed gateway/proxy confirmation. The verified capsule carries a request
 *        commitment/digest and a confirmed observed response_digest, and effect_binding passed.
 *  - W2: W1 with a verified bilateral counterparty receipt. An Ed25519 / ES256 / ES384
 *        COSE_Sign1 or RFC 9421 counterparty signature binds canonical `capsule_digest` +
 *        `effect_digest` to a trusted counterparty public key.
 *  - W3: A verified RFC 3161 timestamp token or verified external public transparency anchor
 *        (anchor inclusion + witness quorum + independent outside witness). A token may come
 *        from a QTSP. Verification does not determine the provider's legal status.
 *
 * W3 is independent of W1 and W2. A failed counterparty signature, failed timestamp or
 * other failed check blocks W2 and W3. The wire evidence can still support W1.
 */
import type { KeyObject } from 'node:crypto';
import { canonicalizeJson } from './canonical-json.js';
import { isDigest, type Capsule, type ConfirmationLevelTag } from './capsule.js';
import { coseSign1, parseSign1, verifySign1 } from './cose.js';
import {
  COSE_ALG,
  decodeCoseKey,
  publicKeyFromCoseKey,
  verifyWithAlg,
  type CoseAlg,
  type ReceiptSigner,
} from './keys.js';

export type ConfirmationLevel = ConfirmationLevelTag; // 'W0' | 'W1' | 'W2' | 'W3'

export const BILATERAL_CONFIRMATION_TYPE = 'hivemind-bilateral-confirmation/v1';
export const BILATERAL_CONFIRMATION_MEDIA_TYPE = 'application/vnd.hivemind.bilateral-confirmation+json';

export type Rfc9421Alg = 'ed25519' | 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384';

export interface CounterpartyKey {
  kid: string;
  key: KeyObject;
  alg: CoseAlg;
  name?: string | undefined;
}

export interface Rfc9421Confirmation {
  signature_input: string;
  /** Raw signature bytes (IEEE P1363 for ECDSA, 64 bytes for Ed25519) as Buffer or base64 string. */
  signature: Buffer | string;
  alg: Rfc9421Alg;
  capsule_digest: string;
  effect_digest: string;
}

export interface CounterpartyConfirmation {
  format: 'cose_sign1' | 'rfc9421';
  kid: string;
  /** For `format: 'cose_sign1'`: tagged COSE_Sign1 bytes (Buffer or base64 string). */
  cose_sign1?: Buffer | string | undefined;
  /** For `format: 'rfc9421'`: RFC 9421 HTTP Message Signature payload binding both digests. */
  rfc9421?: Rfc9421Confirmation | undefined;
}

export interface BilateralVerificationResult {
  valid: boolean;
  level: ConfirmationLevel;
  counterparty_kid: string | null;
  capsule_digest: string | null;
  effect_digest: string | null;
  detail: string;
}

const ALLOWED_COUNTERPARTY_ALGS: ReadonlySet<number> = new Set([
  COSE_ALG.EdDSA,
  COSE_ALG.ES256,
  COSE_ALG.ES384,
]);

function coseAlgForRfc9421(alg: Rfc9421Alg): CoseAlg {
  switch (alg) {
    case 'ed25519':
      return COSE_ALG.EdDSA;
    case 'ecdsa-p256-sha256':
      return COSE_ALG.ES256;
    case 'ecdsa-p384-sha384':
      return COSE_ALG.ES384;
  }
}

function rfc9421AlgForCose(alg: CoseAlg): Rfc9421Alg {
  switch (alg) {
    case COSE_ALG.EdDSA:
      return 'ed25519';
    case COSE_ALG.ES256:
      return 'ecdsa-p256-sha256';
    case COSE_ALG.ES384:
      return 'ecdsa-p384-sha384';
    default:
      throw new Error(`bilateral: unsupported counterparty algorithm ${String(alg)}`);
  }
}

/** Returns a CounterpartyKey decoded from a base64url COSE_Key (Ed25519, ES256, or ES384). */
export function counterpartyKeyFromCoseKey(coseKeyB64u: string, overrideKid?: string, name?: string): CounterpartyKey {
  const { key, alg, kid } = publicKeyFromCoseKey(decodeCoseKey(Buffer.from(coseKeyB64u, 'base64url')));
  if (!ALLOWED_COUNTERPARTY_ALGS.has(alg)) {
    throw new Error(`bilateral: unsupported counterparty key algorithm ${String(alg)}`);
  }
  return {
    kid: overrideKid && overrideKid.length > 0 ? overrideKid : kid,
    key,
    alg,
    ...(name !== undefined ? { name } : {}),
  };
}

/** Canonical JSON bytes signed by a bilateral COSE_Sign1 counterparty confirmation. */
export function bilateralConfirmationPayloadBytes(capsuleDigest: string, effectDigest: string): Buffer {
  if (!isDigest(capsuleDigest)) throw new Error('bilateral: capsule_digest must be a sha256:<hex> digest');
  if (!isDigest(effectDigest)) throw new Error('bilateral: effect_digest must be a sha256:<hex> digest');
  return Buffer.from(
    canonicalizeJson({
      capsule_digest: capsuleDigest,
      effect_digest: effectDigest,
      type: BILATERAL_CONFIRMATION_TYPE,
    }),
    'utf8',
  );
}

/** Canonical RFC 9421 signature base binding capsule_digest and effect_digest. */
export function buildRfc9421SignatureInput(
  capsuleDigest: string,
  effectDigest: string,
  kid: string,
  alg: Rfc9421Alg,
  createdSeconds: number,
): string {
  if (!isDigest(capsuleDigest)) throw new Error('bilateral: capsule_digest must be a sha256:<hex> digest');
  if (!isDigest(effectDigest)) throw new Error('bilateral: effect_digest must be a sha256:<hex> digest');
  if (!Number.isSafeInteger(createdSeconds) || createdSeconds < 0) {
    throw new Error('bilateral: createdSeconds must be a non-negative safe integer');
  }
  return [
    `"x-hivemind-capsule-digest": ${capsuleDigest}`,
    `"x-hivemind-effect-digest": ${effectDigest}`,
    `"@signature-params": ("x-hivemind-capsule-digest" "x-hivemind-effect-digest");created=${createdSeconds};keyid="${kid}";alg="${alg}"`,
  ].join('\n');
}

/** Returns a W2 bilateral counterparty confirmation signed with COSE_Sign1 (Ed25519, ES256, or ES384). */
export async function signBilateralConfirmationCose(
  counterpartySigner: ReceiptSigner,
  capsuleDigest: string,
  effectDigest: string,
): Promise<CounterpartyConfirmation> {
  if (!ALLOWED_COUNTERPARTY_ALGS.has(counterpartySigner.alg)) {
    throw new Error(`bilateral: unsupported counterparty signer alg ${String(counterpartySigner.alg)}`);
  }
  const payload = bilateralConfirmationPayloadBytes(capsuleDigest, effectDigest);
  const signed = await coseSign1(counterpartySigner, payload, {
    contentType: BILATERAL_CONFIRMATION_MEDIA_TYPE,
  });
  return {
    format: 'cose_sign1',
    kid: counterpartySigner.kid,
    cose_sign1: signed,
  };
}

/** Returns a signed W2 bilateral counterparty confirmation using RFC 9421 canonical signature input. */
export async function signBilateralConfirmationRfc9421(
  counterpartySigner: ReceiptSigner,
  capsuleDigest: string,
  effectDigest: string,
  createdSeconds = Math.floor(Date.now() / 1000),
): Promise<CounterpartyConfirmation> {
  const alg = rfc9421AlgForCose(counterpartySigner.alg);
  const signatureInput = buildRfc9421SignatureInput(
    capsuleDigest,
    effectDigest,
    counterpartySigner.kid,
    alg,
    createdSeconds,
  );
  const sig = await counterpartySigner.sign(Buffer.from(signatureInput, 'utf8'));
  return {
    format: 'rfc9421',
    kid: counterpartySigner.kid,
    rfc9421: {
      signature_input: signatureInput,
      signature: sig,
      alg,
      capsule_digest: capsuleDigest,
      effect_digest: effectDigest,
    },
  };
}

/** Serializes a CounterpartyConfirmation to canonical UTF-8 JSON bytes for a format 2 `.hvr` bundle. */
export function encodeCounterpartyConfirmation(c: CounterpartyConfirmation): Buffer {
  const obj =
    c.format === 'cose_sign1'
      ? {
          format: 'cose_sign1',
          kid: c.kid,
          cose_sign1: Buffer.isBuffer(c.cose_sign1) ? c.cose_sign1.toString('base64') : c.cose_sign1,
        }
      : {
          format: 'rfc9421',
          kid: c.kid,
          rfc9421: c.rfc9421
            ? {
                signature_input: c.rfc9421.signature_input,
                signature: Buffer.isBuffer(c.rfc9421.signature)
                  ? c.rfc9421.signature.toString('base64')
                  : c.rfc9421.signature,
                alg: c.rfc9421.alg,
                capsule_digest: c.rfc9421.capsule_digest,
                effect_digest: c.rfc9421.effect_digest,
              }
            : undefined,
        };
  return Buffer.from(canonicalizeJson(obj), 'utf8');
}

/** Decodes a CounterpartyConfirmation from UTF-8 JSON bytes or a plain JSON object. */
export function decodeCounterpartyConfirmation(input: Buffer | Uint8Array | unknown): CounterpartyConfirmation {
  const raw = input instanceof Uint8Array ? JSON.parse(Buffer.from(input).toString('utf8')) : input;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('bilateral: confirmation must be a JSON object');
  }
  const o = raw as Record<string, unknown>;
  const format = o['format'];
  const kid = o['kid'];
  if (typeof kid !== 'string' || kid.length === 0) {
    throw new Error('bilateral: confirmation missing kid');
  }
  if (format === 'cose_sign1') {
    const c = o['cose_sign1'];
    if (typeof c !== 'string' && !(c instanceof Uint8Array)) {
      throw new Error('bilateral: cose_sign1 confirmation missing cose_sign1 bytes');
    }
    return {
      format: 'cose_sign1',
      kid,
      cose_sign1: c instanceof Uint8Array ? Buffer.from(c) : c,
    };
  }
  if (format === 'rfc9421') {
    const r = o['rfc9421'];
    if (!r || typeof r !== 'object' || Array.isArray(r)) {
      throw new Error('bilateral: rfc9421 confirmation missing rfc9421 object');
    }
    const ro = r as Record<string, unknown>;
    const alg = ro['alg'];
    if (alg !== 'ed25519' && alg !== 'ecdsa-p256-sha256' && alg !== 'ecdsa-p384-sha384') {
      throw new Error(`bilateral: unsupported rfc9421 alg ${String(alg)}`);
    }
    if (
      typeof ro['signature_input'] !== 'string' ||
      (typeof ro['signature'] !== 'string' && !(ro['signature'] instanceof Uint8Array)) ||
      typeof ro['capsule_digest'] !== 'string' ||
      typeof ro['effect_digest'] !== 'string'
    ) {
      throw new Error('bilateral: malformed rfc9421 confirmation fields');
    }
    return {
      format: 'rfc9421',
      kid,
      rfc9421: {
        signature_input: ro['signature_input'],
        signature: ro['signature'] instanceof Uint8Array ? Buffer.from(ro['signature']) : ro['signature'],
        alg,
        capsule_digest: ro['capsule_digest'],
        effect_digest: ro['effect_digest'],
      },
    };
  }
  throw new Error(`bilateral: unsupported confirmation format ${String(format)}`);
}

/** Extracts canonical (capsule_digest, effect_digest) and W1 wire-observation status from a parsed capsule. */
export function capsuleDigestsForBilateral(capsule: Capsule | null): {
  capsuleDigest: string | null;
  effectDigest: string | null;
  hasWireObservation: boolean;
} {
  if (!capsule) return { capsuleDigest: null, effectDigest: null, hasWireObservation: false };
  const capsuleDigest = isDigest(capsule.capsule_id) ? capsule.capsule_id : null;
  const effectDigest =
    capsule.effect?.status === 'confirmed' && isDigest(capsule.effect.response_digest)
      ? capsule.effect.response_digest
      : null;
  const hasRequestDigest = isDigest(capsule.request_digest);
  const hasWireObservation = Boolean(capsuleDigest && effectDigest && hasRequestDigest);
  return { capsuleDigest, effectDigest, hasWireObservation };
}

function toBuffer(v: Buffer | string): Buffer {
  return Buffer.isBuffer(v) ? v : Buffer.from(v, 'base64');
}

/**
 * Verifies a bilateral counterparty confirmation against expected `(capsuleDigest, effectDigest)` and trusted keys.
 * An unknown counterparty key, algorithm mismatch, digest mismatch or invalid signature gives a W0 result.
 */
export function verifyCounterpartyConfirmation(
  confirmation: CounterpartyConfirmation,
  expectedCapsuleDigest: string,
  expectedEffectDigest: string,
  trustedCounterpartyKeys: ReadonlyMap<string, CounterpartyKey> | readonly CounterpartyKey[],
): BilateralVerificationResult {
  const failResult = (detail: string): BilateralVerificationResult => ({
    valid: false,
    level: 'W0',
    counterparty_kid: confirmation.kid || null,
    capsule_digest: expectedCapsuleDigest,
    effect_digest: expectedEffectDigest,
    detail,
  });

  if (!isDigest(expectedCapsuleDigest) || !isDigest(expectedEffectDigest)) {
    return failResult('expected capsule_digest and effect_digest must be valid sha256 digests');
  }
  const keyMap: ReadonlyMap<string, CounterpartyKey> = Array.isArray(trustedCounterpartyKeys)
    ? new Map((trustedCounterpartyKeys as readonly CounterpartyKey[]).map((k) => [k.kid, k]))
    : (trustedCounterpartyKeys as ReadonlyMap<string, CounterpartyKey>);
  const trustedKey = keyMap.get(confirmation.kid);
  if (!trustedKey) {
    return failResult(`counterparty key ${confirmation.kid} is not pinned in trusted counterparty keys`);
  }
  if (!ALLOWED_COUNTERPARTY_ALGS.has(trustedKey.alg)) {
    return failResult(`counterparty key algorithm ${String(trustedKey.alg)} is not allowed`);
  }

  try {
    if (confirmation.format === 'cose_sign1') {
      if (!confirmation.cose_sign1) return failResult('cose_sign1 confirmation missing signature bytes');
      const rawBytes = toBuffer(confirmation.cose_sign1);
      const parsed = parseSign1(rawBytes);
      if (parsed.kid !== confirmation.kid) {
        return failResult(`COSE_Sign1 kid ${parsed.kid} does not match confirmation kid ${confirmation.kid}`);
      }
      if (parsed.alg !== trustedKey.alg || !ALLOWED_COUNTERPARTY_ALGS.has(parsed.alg)) {
        return failResult(`COSE_Sign1 algorithm ${String(parsed.alg)} does not match trusted key alg ${String(trustedKey.alg)}`);
      }
      if (!parsed.payload) return failResult('bilateral COSE_Sign1 payload is detached or missing');
      const expectedPayload = bilateralConfirmationPayloadBytes(expectedCapsuleDigest, expectedEffectDigest);
      // Verify canonical payload binds both exact capsule_digest and effect_digest.
      const decodedPayload = JSON.parse(parsed.payload.toString('utf8')) as Record<string, unknown>;
      if (
        decodedPayload['type'] !== BILATERAL_CONFIRMATION_TYPE ||
        decodedPayload['capsule_digest'] !== expectedCapsuleDigest ||
        decodedPayload['effect_digest'] !== expectedEffectDigest
      ) {
        return failResult('bilateral COSE_Sign1 payload digests do not match capsule_digest and effect_digest');
      }
      if (!parsed.payload.equals(expectedPayload)) {
        return failResult('bilateral COSE_Sign1 payload is not in canonical JSON form');
      }
      const sigOk = verifySign1(parsed, trustedKey.key);
      if (!sigOk) return failResult('bilateral COSE_Sign1 signature does not verify');
      return {
        valid: true,
        level: 'W2',
        counterparty_kid: trustedKey.kid,
        capsule_digest: expectedCapsuleDigest,
        effect_digest: expectedEffectDigest,
        detail: `bilateral COSE_Sign1 confirmation verified by counterparty ${trustedKey.kid} (alg ${parsed.alg})`,
      };
    }

    if (confirmation.format === 'rfc9421') {
      const r = confirmation.rfc9421;
      if (!r) return failResult('rfc9421 confirmation missing payload');
      const expectedAlg = coseAlgForRfc9421(r.alg);
      if (expectedAlg !== trustedKey.alg) {
        return failResult(`RFC 9421 algorithm ${r.alg} does not match trusted key alg ${String(trustedKey.alg)}`);
      }
      if (r.capsule_digest !== expectedCapsuleDigest || r.effect_digest !== expectedEffectDigest) {
        return failResult('RFC 9421 confirmation digests do not match capsule_digest and effect_digest');
      }
      // Verify that the signed RFC 9421 signature base actually covers both exact digests and the keyid.
      const lines = r.signature_input.split('\n');
      const hasCapsuleLine = lines.includes(`"x-hivemind-capsule-digest": ${expectedCapsuleDigest}`);
      const hasEffectLine = lines.includes(`"x-hivemind-effect-digest": ${expectedEffectDigest}`);
      const paramsLine = lines.find((l) => l.startsWith('"@signature-params": '));
      if (
        !hasCapsuleLine ||
        !hasEffectLine ||
        !paramsLine ||
        !paramsLine.includes('"x-hivemind-capsule-digest"') ||
        !paramsLine.includes('"x-hivemind-effect-digest"') ||
        !paramsLine.includes(`keyid="${confirmation.kid}"`)
      ) {
        return failResult('RFC 9421 signature_input does not cover canonical capsule_digest, effect_digest, and keyid');
      }
      const sigBytes = toBuffer(r.signature);
      const ok = verifyWithAlg(expectedAlg, trustedKey.key, Buffer.from(r.signature_input, 'utf8'), sigBytes);
      if (!ok) return failResult('RFC 9421 counterparty signature does not verify');
      return {
        valid: true,
        level: 'W2',
        counterparty_kid: trustedKey.kid,
        capsule_digest: expectedCapsuleDigest,
        effect_digest: expectedEffectDigest,
        detail: `bilateral RFC 9421 confirmation verified by counterparty ${trustedKey.kid} (${r.alg})`,
      };
    }

    return failResult(`unsupported confirmation format ${String((confirmation as { format?: unknown }).format)}`);
  } catch (e) {
    return failResult(`bilateral verification error: ${(e as Error).message}`);
  }
}

/**
 * Returns the confirmation level (W0-W3) from check results alone, ignoring self-asserted
 * capsule.confirmation_level. A failed check caps the result at W1.
 */
export function computeConfirmationLevel(params: {
  signaturePassed: boolean;
  capsulePassed: boolean;
  effectBindingPassed: boolean;
  hasWireObservation: boolean;
  bilateralVerified: boolean;
  timestampVerified: boolean;
  externalAnchorVerified: boolean;
  anyCheckFailed: boolean;
}): ConfirmationLevel {
  if (!params.signaturePassed || !params.capsulePassed) return 'W0';
  // W3 requires a verified RFC 3161 timestamp or an independent public anchor and no failing
  // checks anywhere in the report. A tampered counterparty signature or failed inclusion blocks W3.
  if (!params.anyCheckFailed && (params.timestampVerified || params.externalAnchorVerified)) {
    return 'W3';
  }
  if (!params.anyCheckFailed && params.effectBindingPassed && params.hasWireObservation && params.bilateralVerified) {
    return 'W2';
  }
  if (params.effectBindingPassed && params.hasWireObservation) {
    return 'W1';
  }
  return 'W0';
}
