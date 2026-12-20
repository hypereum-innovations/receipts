/**
 * Trust files and root keys for `hvr verify`, `hvr equivocation`, and `hvr keys`.
 * Trust File v2 documents pass through `parseTrustFileV2`. The pinned keys come from
 * `BUILT_IN_TRUST_ROOTS` plus any caller-supplied `--trust-root <root.cose>` keys.
 *
 * An invalid root signature (`trustFileSignature === 'fail'`) is a verification failure
 * (`FAILED`, exit 1), even with `--allow-unpinned`. For `hvr equivocation`, this makes
 * the input invalid (`INVALID_INPUT`, exit 2).
 *
 * By default, an unsigned or unpinned Trust File v2 or unpinned attacker-supplied
 * `parsed.trust` precludes `VERIFIED` (`exit 0`). Without a separate verification failure,
 * `hvr verify` reports `CANNOT_CHECK` (`exit 3`), even if the file omits `'trust_file'`
 * from `required_checks`. `--allow-unpinned` relaxes the loader's check. The verifier
 * can still require the check for signed v2 files.
 */
import { promises as fs } from 'node:fs';
import { parseNoteVerifierString } from '../core/checkpoint.js';
import type { CheckName } from '../core/checks.js';
import {
  builtInTrustRoots,
  decodeCoseKey,
  emptyTrust,
  isTrustFileV2,
  parseTrustFileV2,
  publicKeyFromCoseKey,
  trustRootKeyFromCoseKey,
  trustRootsFromV2,
  type TrustFileV2,
  type TrustRootKey,
} from '../core/trust.js';
import { canonicalizeJson, type IssuerTrust, type TrustRoots } from '../core/verify.js';

export interface TrustFileV1 {
  issuers: Array<{
    kid: string;
    cose_key: string;
    tier?: 'T0' | 'T1' | 'T2' | 'T3' | string | null | undefined;
    display: string;
    operated_by?: 'hypereum' | 'customer' | string | null | undefined;
    revoked?: boolean;
  }>;
  log_keys: Array<{ kid: string; cose_key: string }>;
  note_verifiers: string[];
  witness_policy?: { quorum: number; witnesses: Array<{ name: string; verifier: string }> };
  counter_signers?: Array<{ kid: string; cose_key: string }>;
}

/** Parses legacy v1 keys supplied explicitly with `--trust <v1.json>` and returns the trust roots. */
export function trustFromFileV1(file: TrustFileV1): TrustRoots {
  const issuers = new Map<string, IssuerTrust>();
  for (const i of file.issuers) {
    const { key, alg } = publicKeyFromCoseKey(decodeCoseKey(Buffer.from(i.cose_key, 'base64url')));
    const tier = typeof i.tier === 'string' && i.tier.trim().length > 0 ? i.tier.trim() : undefined;
    const operatedBy =
      typeof i.operated_by === 'string' && i.operated_by.trim().length > 0 ? i.operated_by.trim() : undefined;
    issuers.set(i.kid, {
      kid: i.kid,
      key,
      alg,
      ...(tier ? { tier } : {}),
      ...(operatedBy ? { operatedBy } : {}),
      ...(i.revoked === true ? { revoked: true } : {}),
      display: i.display,
    });
  }
  const logKeys = new Map<string, { key: ReturnType<typeof publicKeyFromCoseKey>['key']; alg: ReturnType<typeof publicKeyFromCoseKey>['alg'] }>();
  for (const l of file.log_keys) {
    const { key, alg } = publicKeyFromCoseKey(decodeCoseKey(Buffer.from(l.cose_key, 'base64url')));
    logKeys.set(l.kid, { key, alg });
  }
  file.note_verifiers.forEach((v, i) => {
    try {
      parseNoteVerifierString(v);
    } catch (e) {
      throw new Error(`trust file note_verifiers[${i}]: ${(e as Error).message}`);
    }
  });
  const trust: TrustRoots = {
    issuers,
    logKeys,
    noteVerifiers: file.note_verifiers,
    witnessPolicy: file.witness_policy ?? null,
    canonicalJson: canonicalizeJson(file),
  };
  if (file.counter_signers?.length) {
    trust.counterSigners = new Map();
    for (const c of file.counter_signers) {
      const { key, alg } = publicKeyFromCoseKey(decodeCoseKey(Buffer.from(c.cose_key, 'base64url')));
      trust.counterSigners.set(c.kid, { key, alg });
    }
  }
  return trust;
}

/**
 * Reads a COSE_Key trust root file (either raw CBOR bytes or base64url text).
 */
export async function loadTrustRootKeyFile(filePath: string): Promise<TrustRootKey> {
  const raw = await fs.readFile(filePath);
  const trimmed = raw.toString('utf8').trim();
  if (/^[A-Za-z0-9_-]{32,}$/.test(trimmed)) {
    try {
      return trustRootKeyFromCoseKey(trimmed);
    } catch {
      // A file that fails text decoding may contain raw CBOR bytes.
    }
  }
  return trustRootKeyFromCoseKey(raw.toString('base64url'));
}

export interface ResolvedCliTrust {
  readonly trust: TrustRoots;
  /** Reason verification lacks pinned trust, including unsigned files and refused embedded v1 objects, or null. */
  readonly unpinnedReason: string | null;
  /** True when a Trust File v2 carried a cryptographically invalid root signature. */
  readonly signatureInvalid: boolean;
  /** Source label for human-readable output. */
  readonly source: 'explicit_file' | 'embedded_pinned' | 'embedded_unpinned' | 'none';
}

export interface ResolveCliTrustOptions {
  readonly trustFilePath?: string;
  readonly trustRootPaths?: readonly string[];
  readonly tsaCertPaths?: readonly string[];
  readonly embeddedTrust?: unknown;
  readonly allowUnpinned?: boolean;
}

function enforceTrustFileRequired(trust: TrustRoots): TrustRoots {
  const existing = trust.requiredChecks ?? [];
  const nextRequired: CheckName[] = existing.includes('trust_file')
    ? [...existing]
    : ['trust_file', ...existing];
  return { ...trust, requiredChecks: nextRequired };
}

function relaxUnpinnedTrustRequirement(trust: TrustRoots): TrustRoots {
  if (!trust.requiredChecks) return trust;
  return {
    ...trust,
    requiredChecks: trust.requiredChecks.filter((c) => c !== 'trust_file'),
  };
}

/**
 * Returns the selected roots and their source, with separate flags for missing trust and a failed signature.
 */
export async function resolveCliTrust(options: ResolveCliTrustOptions): Promise<ResolvedCliTrust> {
  const extraRoots: TrustRootKey[] = [];
  for (const rp of options.trustRootPaths ?? []) {
    extraRoots.push(await loadTrustRootKeyFile(rp));
  }
  const pinnedRoots: TrustRootKey[] = [...builtInTrustRoots(), ...extraRoots];

  const tsaCertPems: string[] = [];
  for (const cp of options.tsaCertPaths ?? []) {
    const pem = (await fs.readFile(cp, 'utf8')).trim();
    if (!pem.includes('BEGIN CERTIFICATE')) {
      throw new Error(`TSA certificate file ${cp} does not contain a PEM certificate`);
    }
    tsaCertPems.push(pem);
  }
  const attachTsa = (t: TrustRoots): TrustRoots =>
    tsaCertPems.length > 0
      ? { ...t, trustedTsaCertPems: [...(t.trustedTsaCertPems ?? []), ...tsaCertPems] }
      : t;

  const allowUnpinned = options.allowUnpinned === true;

  // 1. Explicit `--trust <keys.json>` takes precedence over any embedded trust object.
  if (options.trustFilePath) {
    const rawJson: unknown = JSON.parse(await fs.readFile(options.trustFilePath, 'utf8'));
    if (isTrustFileV2(rawJson)) {
      const parsedV2: TrustFileV2 = parseTrustFileV2(rawJson);
      const base = trustRootsFromV2(parsedV2, pinnedRoots);
      const sigStatus = base.trustFileSignature;
      if (sigStatus === 'fail') {
        return {
          trust: attachTsa(enforceTrustFileRequired(base)),
          unpinnedReason: null,
          signatureInvalid: true,
          source: 'explicit_file',
        };
      }
      if (sigStatus !== 'pass') {
        if (allowUnpinned) {
          return {
            trust: attachTsa(relaxUnpinnedTrustRequirement(base)),
            unpinnedReason: null,
            signatureInvalid: false,
            source: 'explicit_file',
          };
        }
        return {
          trust: attachTsa(enforceTrustFileRequired(base)),
          unpinnedReason:
            sigStatus === 'unsigned'
              ? 'Trust file is unsigned; refusing unpinned trust (supply a root-signed trust file, --trust-root, or --allow-unpinned).'
              : 'Trust file is signed by an unpinned root key not in BUILT_IN_TRUST_ROOTS (supply --trust-root or --allow-unpinned).',
          signatureInvalid: false,
          source: 'explicit_file',
        };
      }
      return {
        trust: attachTsa(base),
        unpinnedReason: null,
        signatureInvalid: false,
        source: 'explicit_file',
      };
    }

    // Legacy explicit v1 trust file (`--trust <v1.json>`).
    const v1 = trustFromFileV1(rawJson as TrustFileV1);
    return {
      trust: attachTsa(v1),
      unpinnedReason: null,
      signatureInvalid: false,
      source: 'explicit_file',
    };
  }

  // 2. Embedded `parsed.trust` in a JSON receipt or evidence pack is attacker-controlled.
  // By default it needs a signature pinned by BUILT_IN_TRUST_ROOTS or --trust-root.
  if (options.embeddedTrust !== undefined && options.embeddedTrust !== null) {
    if (isTrustFileV2(options.embeddedTrust)) {
      let parsedV2: TrustFileV2;
      try {
        parsedV2 = parseTrustFileV2(options.embeddedTrust);
      } catch (err) {
        return {
          trust: attachTsa(emptyTrust()),
          unpinnedReason: `Embedded trust file failed strict Trust File v2 parsing: ${err instanceof Error ? err.message : String(err)}`,
          signatureInvalid: false,
          source: 'embedded_unpinned',
        };
      }
      const base = trustRootsFromV2(parsedV2, pinnedRoots);
      const sigStatus = base.trustFileSignature;
      if (sigStatus === 'fail') {
        return {
          trust: attachTsa(enforceTrustFileRequired(base)),
          unpinnedReason: null,
          signatureInvalid: true,
          source: 'embedded_unpinned',
        };
      }
      if (sigStatus === 'pass') {
        return {
          trust: attachTsa(base),
          unpinnedReason: null,
          signatureInvalid: false,
          source: 'embedded_pinned',
        };
      }
      if (allowUnpinned) {
        return {
          trust: attachTsa(relaxUnpinnedTrustRequirement(base)),
          unpinnedReason: null,
          signatureInvalid: false,
          source: 'embedded_unpinned',
        };
      }
      return {
        trust: attachTsa(enforceTrustFileRequired(base)),
        unpinnedReason:
          'Refusing unpinned embedded trust file: signature is not anchored to BUILT_IN_TRUST_ROOTS (pass --trust <keys.json> or --trust-root <root.cose>).',
        signatureInvalid: false,
        source: 'embedded_unpinned',
      };
    }

    // An unsigned embedded v1 trust object requires explicit opt-in.
    if (allowUnpinned && typeof options.embeddedTrust === 'object') {
      const v1 = trustFromFileV1(options.embeddedTrust as TrustFileV1);
      return {
        trust: attachTsa(v1),
        unpinnedReason: null,
        signatureInvalid: false,
        source: 'embedded_unpinned',
      };
    }
    return {
      trust: attachTsa(emptyTrust()),
      unpinnedReason:
        'Refusing unsigned embedded v1 trust object: embedded trust must be a Trust File v2 signed by BUILT_IN_TRUST_ROOTS or a --trust-root key (pass --trust <keys.json>).',
      signatureInvalid: false,
      source: 'embedded_unpinned',
    };
  }

  // 3. Without `--trust` or embedded trust, emptyTrust() signals missing keys for CANNOT_CHECK (exit 3).
  return {
    trust: attachTsa(emptyTrust()),
    unpinnedReason:
      'No --trust <keys.json> file provided and no pinned trust file embedded; cannot verify keys offline.',
    signatureInvalid: false,
    source: 'none',
  };
}
