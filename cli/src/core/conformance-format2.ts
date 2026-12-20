/**
 * Conformance vectors for receipt format 2, the `.hvr` bundle, the anchor
 * entry, log origins and the version 2 trust file
 * (`spec/conformance/format2/`).
 *
 * Every key is derived at run time from a public label, so the files hold
 * public keys and signatures without private keys. Repeated runs write the
 * same bytes. Every vector key is Ed25519, whose signatures are deterministic
 * (RFC 8032). Capsules take fixed salts, IDs and times.
 *
 * Expectations are by construction: a case says what a correct verifier must
 * answer because of how the case was built, never because a verifier said so.
 * The files are written by `cli/src/cli/format2-vectors.ts`.
 * The note in vectors.json describes a single witness. For the general rule in
 * verify.ts, registered_at is bounded by the quorum time. Expiry and revocation
 * use that quorum time itself when available.
 */
import { createHash, createPrivateKey } from 'node:crypto';
import { encodeBundle, type ReceiptBundle } from './bundle.js';
import {
  buildCapsule,
  fieldSalt,
  saltedCommitment,
  selectDisclosure,
  type Digest,
  type Disclosure,
  type DisclosureV2,
} from './capsule.js';
import { CborTag, cborEncode } from './cbor.js';
import type { CheckName, FetchFailure, UnavailableReason } from './checks.js';
import { cosignCheckpoint, ed25519RawPublic, NOTE_KEY_ED25519, noteVerifierString, signCheckpoint } from './checkpoint.js';
import {
  attachReceipts,
  COSE_LABEL,
  CONTENT_TYPE_CAPSULE,
  CONTENT_TYPE_SCITT_RECEIPT,
  coseSign1,
  CWT_CLAIM,
  receiptForEntry,
  sigStructure,
  signReceiptRoot,
  statementLeafBytes,
} from './cose.js';
import { coseKeyFromPublic, LocalSigner, COSE_ALG } from './keys.js';
import { consistencyProof, inclusionProof, leafHash, mth, VDS_RFC9162_SHA256, type InclusionProof } from './merkle.js';
import { anchorEntryFromShardCheckpoint, anchorOrigin, shardOrigin } from './shard.js';
import { buildTrustFileV2, signTrustFile, type TrustFileV2 } from './trust.js';

export const FORMAT2_SUITE = 'hivemind-receipts-format2';

const LABEL_PREFIX = 'hivemind-receipts-vectors/format2/';
/** The fixed DER header of an Ed25519 PKCS#8 private key (RFC 8410); the 32-byte seed follows it. */
const PKCS8_ED25519_HEADER = Buffer.from('302e020100300506032b657004220420', 'hex');

const sha256 = (s: string): Buffer => createHash('sha256').update(s, 'utf8').digest();
const b64u = (b: Buffer): string => b.toString('base64url');

/** An Ed25519 signer whose seed is SHA-256 of a public label: for vectors only, never for anything signed in use. */
export function vectorSigner(label: string, kid: string): LocalSigner {
  const der = Buffer.concat([PKCS8_ED25519_HEADER, sha256(LABEL_PREFIX + label)]);
  return new LocalSigner(createPrivateKey({ format: 'der', type: 'pkcs8', key: der }), kid);
}

const DAY = 86_400;
/** The integration time of the vectors' batch: 2026-11-07 12:00:00 UTC. */
export const VECTOR_TIME = Date.UTC(2026, 10, 7, 12, 0, 0) / 1000;
const HOST = 'receipts.vectors.example';
const WITNESS_NAME = 'witness-1.vectors.example';
const OPERATOR = 'Vectors Log Operator';
/** A witness run by someone other than the log's operator. */
const OUTSIDE_WITNESS_NAME = 'witness-2.outside.example';
const OUTSIDE_OPERATOR = 'Outside Witness Operator';
const HOUR = 3_600;

type Status = 'pass' | 'fail' | 'skip' | 'unavailable';

/** The trust files the cases are verified under, besides the vectors' signed one. */
export const TRUST_VARIANTS = [
  'unsigned',
  'tampered',
  'issuer_incomplete',
  'revoked_after_logging',
  'revoked_at_logging',
  'revoked_before_logging',
  'revoked_after_issuer_time',
  'expired_at_logging',
  'valid_after_logging',
  'independence_required',
  'operator_witness_marked_independent',
  'outside_witness_quorum_2',
] as const;

export type TrustVariant = (typeof TRUST_VARIANTS)[number];

export interface Format2Case {
  name: string;
  family: 'valid' | 'receipt' | 'shard' | 'anchor' | 'witness' | 'trust' | 'bundle' | 'disclosure' | 'issuer' | 'key';
  expect: 'VERIFIED' | 'FAILED' | 'CANNOT_CHECK';
  /** Statuses the verifier must report for these checks. */
  checks: Partial<Record<CheckName, Status>>;
  /** For each check the case expects unavailable: the reason it must carry. */
  unavailable?: Partial<Record<CheckName, UnavailableReason>>;
  /**
   * For a failing case: words the named check's detail must contain, so the
   * case fails for the rule it breaks and not for some other reason.
   */
  reasons?: Partial<Record<CheckName, string>>;
  /**
   * The registration time key_validity must compare, in seconds: the receipt's
   * log-signed iat, bounded above by the earliest witness cosignature.
   */
  registered_at?: number;
  /** The `.hvr` format 2 bundle, base64url. */
  bundle: string;
  /** Which trust file the case is verified under: the signed one unless named. */
  trust?: TrustVariant;
  /** False when the case is verified without the vectors' trust root pinned. */
  trust_root_pinned?: false;
  /**
   * Inputs the caller tried to fetch and could not, as the verifier receives
   * them: the check that needed one is unavailable(unreachable) with this host and time.
   */
  unreachable?: { checkpoint?: FetchFailure; anchor?: FetchFailure };
  /** A disclosure to check against the capsule (capsule profile 2). */
  disclosure?: Disclosure;
  note: string;
}

export interface Format2Vectors {
  suite: string;
  note: string;
  /** The trust root's public COSE_Key (base64url) pinned to check the trust file's signature. */
  trust_root: string;
  trust: TrustFileV2;
  trust_variants: Record<TrustVariant, TrustFileV2>;
  cases: Format2Case[];
}

export interface CodecCase {
  name: string;
  bytes: string;
  valid: boolean;
  format?: 1 | 2;
  /** For an invalid input: words the decoder's error must contain. */
  error?: string;
}

export interface Format2Codec {
  suite: string;
  note: string;
  receipts: CodecCase[];
  origins: Array<{ origin: string; kind: 'anchor' | 'shard' | null; error?: string }>;
  anchor_entries: CodecCase[];
  bundles: CodecCase[];
  trust_files: Array<{
    name: string;
    json: unknown;
    valid: boolean;
    error?: string;
    /** For a valid file: its signature status with the vectors' trust root pinned. */
    signature?: 'pass' | 'fail' | 'unsigned';
  }>;
  /**
   * Capsule profile 2 commitments: HMAC-SHA-256 under the field's own salt
   * over the value's exact canonical CBOR bytes, never normalised. `opens`
   * says whether `value` with `salt` opens `commitment`.
   */
  commitments: Array<{ name: string; field: string; salt: string; value: unknown; commitment: Digest; opens: boolean }>;
}

/** A receipt with any protected header, signed by `signer` over `root` exactly as format 2 signs. */
async function customReceipt(
  signer: LocalSigner,
  protectedHeader: Map<number, unknown>,
  root: Buffer,
  proof: InclusionProof,
  opts: { unprotected?: Map<number, unknown>; payload?: Buffer; untagged?: boolean } = {},
): Promise<Buffer> {
  const protectedBytes = cborEncode(protectedHeader);
  const signature = await signer.sign(sigStructure('Signature1', protectedBytes, Buffer.alloc(0), root));
  const proofContent = cborEncode([proof.treeSize, proof.leafIndex, proof.hashes] as never);
  const unprotected =
    opts.unprotected ?? new Map<number, unknown>([[COSE_LABEL.vdp, new Map<number, unknown>([[COSE_LABEL.inclusionProof, [proofContent]]])]]);
  const sign1 = [protectedBytes, unprotected, opts.payload ?? null, signature];
  return cborEncode(opts.untagged ? (sign1 as never) : new CborTag(18, sign1 as never));
}

function protectedV2(kid: string, claims: Array<[number, unknown]>, extra: Array<[number, unknown]> = []): Map<number, unknown> {
  return new Map<number, unknown>([
    [COSE_LABEL.alg, COSE_ALG.EdDSA],
    [COSE_LABEL.kid, Buffer.from(kid, 'utf8')],
    [COSE_LABEL.cwtClaims, new Map<number, unknown>(claims)],
    [COSE_LABEL.vds, VDS_RFC9162_SHA256],
    ...extra,
  ]);
}

/**
 * The same bytes in a non-canonical spelling: the last symbol before the
 * padding keeps its data bits and sets a padding bit, which lenient decoders
 * ignore and C2SP requires decoders to refuse.
 */
function nonCanonicalBase64(canonical: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const at = canonical.indexOf('=') - 1;
  const index = alphabet.indexOf(canonical[at]!);
  return canonical.slice(0, at) + alphabet[index | 1] + canonical.slice(at + 1);
}

/** Returns a checkpoint with only the named log signature lines, as when nobody cosigned. */
function withoutCosignatures(checkpoint: string, keep: string): string {
  const sep = checkpoint.lastIndexOf('\n\n');
  const body = checkpoint.slice(0, sep + 2);
  const lines = checkpoint.slice(sep + 2).split('\n').filter((l) => l.startsWith(`— ${keep} `));
  return body + lines.map((l) => `${l}\n`).join('');
}

export async function generateFormat2Vectors(): Promise<{ vectors: Format2Vectors; codec: Format2Codec }> {
  const trustRoot = vectorSigner('trust-root', 'vectors-trust-root');
  const log = vectorSigner('log-eu-1', 'vectors-log-eu-1');
  const otherLog = vectorSigner('log-other', 'vectors-log-other');
  const issuer = vectorSigner('issuer-a', 'vectors-issuer-a');
  // A key issuer A starts using after the trust file was written: the file does not list it.
  const issuerNextKey = vectorSigner('issuer-a-next', 'vectors-issuer-a-next');
  const witness = vectorSigner('witness-1', 'vectors-witness-1');
  const outsideWitness = vectorSigner('witness-2-outside', 'vectors-witness-2-outside');
  // A statement names its issuer by the opaque id the trust file gives it (CWT iss), so a verifier can tell an
  // unknown key of a known issuer from a key of an issuer it has never heard of.
  const issuerId = `iss_${sha256(`${LABEL_PREFIX}issuer-a`).toString('hex').slice(0, 16)}`;

  const anchor = anchorOrigin('eu', 1, HOST);
  const anchorUs = anchorOrigin('us', 1, HOST);
  const shardId = (label: string) => sha256(LABEL_PREFIX + label).toString('hex').slice(0, 24);
  const shardA = shardOrigin(anchor, shardId('shard-a'));
  const shardB = shardOrigin(anchor, shardId('shard-b'));
  const shardC = shardOrigin(anchor, shardId('shard-c'));
  const shardUs = shardOrigin(anchorUs, shardId('shard-a'));

  // One issuer signs three statements integrated in one batch of shard A.
  const statements: Buffer[] = [];
  const disclosures: DisclosureV2[] = [];
  const verdicts = ['executed', 'blocked', 'denied'] as const;
  const statementOf = async (i: number, signer: LocalSigner, verdict: (typeof verdicts)[number]) => {
    const built = buildCapsule({
      actionId: `01JC${'0'.repeat(21)}${i}`,
      salt: sha256(`${LABEL_PREFIX}salt-${i}`),
      issuedAt: new Date((VECTOR_TIME - 10) * 1000).toISOString(),
      agent: { spiffe_id: 'spiffe://vectors.example/agent/1' },
      principalSubject: { user: `user-${i}` },
      operation: { kind: 'mcp', method: 'hivemind.email.send', risk_tier: 'external_communication', target: 'mail.vectors.example' },
      requestArgs: { to: `person-${i}@vectors.example`, subject: `Message ${i}` },
      verdict,
      ...(verdict === 'executed' ? { observedResponse: { status: 'sent', id: `msg-${i}` } } : {}),
      disposition: { authority: `decision:${i}` },
      ledgerMode: 'anchored',
    });
    const statement = await coseSign1(signer, built.capsuleBytes, {
      contentType: CONTENT_TYPE_CAPSULE,
      cwt: { iss: issuerId, sub: built.capsule.action_id, iat: VECTOR_TIME - 10 },
    });
    return { statement, disclosure: built.disclosure };
  };
  for (let i = 0; i < 3; i++) {
    const made = await statementOf(i, issuer, verdicts[i]!);
    disclosures.push(made.disclosure);
    statements.push(made.statement);
  }
  const entries = statements.map((s) => statementLeafBytes(s));
  const shardLeaves = entries.map((e) => leafHash(e));
  const shardRoot = mth(shardLeaves);
  const shardCheckpoint = await signCheckpoint(shardA, 3, shardRoot, log, shardA);
  const header = { origin: shardA, iat: VECTOR_TIME };
  const signedRoot = await signReceiptRoot(log, shardRoot, 3, header);
  const receipts = entries.map((e, i) => receiptForEntry(signedRoot, e, inclusionProof(i, shardLeaves)));
  const transparent = statements.map((s, i) => attachReceipts(s, [receipts[i]!]));
  // Another receipt for entry 0, whose log-signed time is two hours after the batch time: later than the first
  // witness cosignature on an anchor checkpoint that holds it, which bounds the registration time from above.
  const lateRoot = await signReceiptRoot(log, shardRoot, 3, { origin: shardA, iat: VECTOR_TIME + 2 * HOUR });
  const lateTransparent = attachReceipts(statements[0]!, [receiptForEntry(lateRoot, entries[0]!, inclusionProof(0, shardLeaves))]);

  // In shard C, issuer A signs one statement with the key the trust file does not list.
  const unlisted = (await statementOf(3, issuerNextKey, 'executed')).statement;
  const unlistedEntry = statementLeafBytes(unlisted);
  const shardCLeaves = [leafHash(unlistedEntry)];
  const shardCCheckpoint = await signCheckpoint(shardC, 1, mth(shardCLeaves), log, shardC);
  const shardCRoot = await signReceiptRoot(log, mth(shardCLeaves), 1, { origin: shardC, iat: VECTOR_TIME });
  const unlistedTransparent = attachReceipts(unlisted, [receiptForEntry(shardCRoot, unlistedEntry, inclusionProof(0, shardCLeaves))]);

  // The anchor log holds the checkpoints of shards B, A and C in that order.
  const otherShardCheckpoint = async (origin: string, label: string) =>
    signCheckpoint(origin, 1, mth([leafHash(Buffer.from(label, 'utf8'))]), log, origin);
  const anchorEntries = [
    anchorEntryFromShardCheckpoint(await otherShardCheckpoint(shardB, 'shard-b-entry')),
    anchorEntryFromShardCheckpoint(shardCheckpoint),
    anchorEntryFromShardCheckpoint(shardCCheckpoint),
  ];
  const anchorLeaves = anchorEntries.map((e) => leafHash(e));
  const anchorLeaves2 = anchorLeaves.slice(0, 2);
  const anchorCheckpoint2 = await signCheckpoint(anchor, 2, mth(anchorLeaves2), log, anchor);
  const anchorCheckpoint3 = await signCheckpoint(anchor, 3, mth(anchorLeaves), log, anchor);
  const cosigned2 = await cosignCheckpoint(anchorCheckpoint2, witness, WITNESS_NAME, VECTOR_TIME + 60);
  const cosigned3 = await cosignCheckpoint(anchorCheckpoint3, witness, WITNESS_NAME, VECTOR_TIME + 120);
  // The same anchor checkpoint, cosigned as well by the witness outside the log's operator.
  const cosigned2Outside = await cosignCheckpoint(cosigned2, outsideWitness, OUTSIDE_WITNESS_NAME, VECTOR_TIME + 90);

  const bundleOf = (b: Partial<ReceiptBundle> & { statement: Buffer }): string =>
    b64u(
      encodeBundle({
        shardCheckpoint: null,
        anchorInclusion: null,
        anchorCheckpoint: null,
        anchorConsistency: [],
        timestampToken: null,
        ...b,
      }),
    );
  const full = (i: number, over: Partial<ReceiptBundle> = {}): string =>
    bundleOf({
      statement: transparent[i]!,
      shardCheckpoint,
      anchorInclusion: inclusionProof(1, anchorLeaves2),
      anchorCheckpoint: cosigned2,
      ...over,
    });

  // The trust root signs the base file. Its sole witness belongs to the log
  // operator, so witness_independence is not required in this variant.
  const operatorWitness = { name: WITNESS_NAME, publicKey: witness.publicKeyObject(), operator: OPERATOR, independent: false };
  const coreRequired: CheckName[] = [
    'envelope',
    'trust_file',
    'issuer_identity',
    'signature',
    'key_validity',
    'capsule',
    'inclusion',
    'checkpoint_signature',
    'anchor_inclusion',
    'witness_quorum',
  ];
  // The file every vector uses, written out in full; each variant below states the fields it changes.
  interface TrustShape {
    complete: boolean;
    issuerKey: { validFrom: number; validUntil: number; revokedAt?: number; reason?: string };
    witnesses: Array<typeof operatorWitness>;
    quorum: number;
    requireIndependence: boolean;
  }
  const baseShape: TrustShape = {
    complete: true,
    issuerKey: { validFrom: VECTOR_TIME - 30 * DAY, validUntil: VECTOR_TIME + 150 * DAY },
    witnesses: [operatorWitness],
    quorum: 1,
    requireIndependence: false,
  };
  const trustFileFor = (shape: TrustShape) =>
    buildTrustFileV2({
      keys: [
        { kid: log.kid, publicKey: log.publicKeyObject(), validFrom: VECTOR_TIME - 30 * DAY },
        { kid: issuer.kid, publicKey: issuer.publicKeyObject(), ...shape.issuerKey },
      ],
      logs: [{ origin: anchor, kid: log.kid, operator: OPERATOR }],
      issuers: [{ id: issuerId, kids: [issuer.kid], verifiedDomain: 'issuer.vectors.example', complete: shape.complete }],
      witnessPolicy: { quorum: shape.quorum, witnesses: shape.witnesses },
      requiredChecks: shape.requireIndependence ? [...coreRequired, 'witness_independence'] : coreRequired,
    });
  const unsignedTrust = trustFileFor(baseShape);
  const trust = await signTrustFile(unsignedTrust, trustRoot);
  const signed = (change: Partial<TrustShape>) => signTrustFile(trustFileFor({ ...baseShape, ...change }), trustRoot);
  const tampered: TrustFileV2 = {
    ...trust,
    issuers: trust.issuers.map((i) => ({ ...i, verified_domain: 'other.vectors.example' })),
  };
  const revoked = (revokedAt: number) => signed({ issuerKey: { ...baseShape.issuerKey, revokedAt, reason: 'compromised' } });
  const trustVariants: Record<TrustVariant, TrustFileV2> = {
    unsigned: unsignedTrust,
    tampered,
    // The same file, signed, but not saying it lists every key of issuer A.
    issuer_incomplete: await signed({ complete: false }),
    // Issuer A's key, revoked an hour after the batch reached the log (VECTOR_TIME), at that very second, an hour
    // before it, and five seconds before it: after the time the statement itself carries (VECTOR_TIME - 10).
    revoked_after_logging: await revoked(VECTOR_TIME + HOUR),
    revoked_at_logging: await revoked(VECTOR_TIME),
    revoked_before_logging: await revoked(VECTOR_TIME - HOUR),
    revoked_after_issuer_time: await revoked(VECTOR_TIME - 5),
    // Issuer A's key window ends at the batch time, or starts one second after it.
    expired_at_logging: await signed({ issuerKey: { ...baseShape.issuerKey, validUntil: VECTOR_TIME, reason: 'rotated' } }),
    valid_after_logging: await signed({ issuerKey: { ...baseShape.issuerKey, validFrom: VECTOR_TIME + 1 } }),
    // Files that require witness_independence: with the operator's witness only; with that witness marked
    // independent although its operator runs the log; and with an outside witness and a quorum of two.
    independence_required: await signed({ requireIndependence: true }),
    operator_witness_marked_independent: await signed({
      requireIndependence: true,
      witnesses: [{ ...operatorWitness, independent: true }],
    }),
    outside_witness_quorum_2: await signed({
      requireIndependence: true,
      quorum: 2,
      witnesses: [
        operatorWitness,
        { name: OUTSIDE_WITNESS_NAME, publicKey: outsideWitness.publicKeyObject(), operator: OUTSIDE_OPERATOR, independent: true },
      ],
    }),
  };
  const trustRootKey = b64u(cborEncode(coseKeyFromPublic(trustRoot.publicKeyObject(), trustRoot.kid)));

  const validChecks: Format2Case['checks'] = {
    envelope: 'pass',
    trust_file: 'pass',
    issuer_identity: 'pass',
    signature: 'pass',
    key_validity: 'pass',
    pq_countersignature: 'skip',
    capsule: 'pass',
    effect_binding: 'pass',
    disclosure: 'skip',
    inclusion: 'pass',
    checkpoint_signature: 'pass',
    anchor_inclusion: 'pass',
    witness_quorum: 'pass',
    witness_independence: 'skip',
  };

  // Each receipt breaks one format 2 rule while keeping a valid signature.
  const proof0 = inclusionProof(0, shardLeaves);
  const withSub = await customReceipt(
    log,
    protectedV2(log.kid, [
      [CWT_CLAIM.iss, shardA],
      [CWT_CLAIM.sub, 'sha256:entry-0'],
      [CWT_CLAIM.iat, VECTOR_TIME],
    ]),
    shardRoot,
    proof0,
  );
  const lacksIss = await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0);
  const lacksIat = await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA]]), shardRoot, proof0);
  const namesShardB = await customReceipt(
    log,
    protectedV2(log.kid, [
      [CWT_CLAIM.iss, shardB],
      [CWT_CLAIM.iat, VECTOR_TIME],
    ]),
    shardRoot,
    proof0,
  );
  const byOtherKey = receiptForEntry(await signReceiptRoot(otherLog, shardRoot, 3, header), entries[0]!, proof0);
  const withReceipt = (r: Buffer) => attachReceipts(statements[0]!, [r]);

  const tamperedShardCheckpoint = shardCheckpoint.replace(`\n3\n`, `\n4\n`);
  const anchorWithoutA = [anchorEntries[0]!, anchorEntries[2]!].map((e) => leafHash(e));
  const anchorWithoutACheckpoint = await cosignCheckpoint(
    await signCheckpoint(anchor, 2, mth(anchorWithoutA), log, anchor),
    witness,
    WITNESS_NAME,
    VECTOR_TIME + 60,
  );
  const usLeaves = [leafHash(anchorEntryFromShardCheckpoint(await signCheckpoint(shardUs, 3, shardRoot, log, shardUs)))];
  const usCheckpoint = await cosignCheckpoint(await signCheckpoint(anchorUs, 1, mth(usLeaves), log, anchorUs), witness, WITNESS_NAME, VECTOR_TIME + 60);
  const step = { checkpoint: cosigned3, proof: consistencyProof(2, anchorLeaves) };
  const badStep = {
    checkpoint: cosigned3,
    proof: { ...step.proof, hashes: step.proof.hashes.map((h, i) => (i === 0 ? sha256('not-the-node') : h)) },
  };

  const cases: Format2Case[] = [
    ...[0, 1, 2].map(
      (i): Format2Case => ({
        name: `valid-entry-${i}`,
        family: 'valid',
        expect: 'VERIFIED',
        checks: validChecks,
        bundle: full(i),
        note: 'One of three entries integrated in one batch: the three receipts share one log signature.',
      }),
    ),
    {
      name: 'valid-via-newer-anchor-checkpoint',
      family: 'valid',
      expect: 'VERIFIED',
      checks: validChecks,
      bundle: full(0, { anchorCheckpoint: withoutCosignatures(anchorCheckpoint2, anchor), anchorConsistency: [step] }),
      note: 'The anchor checkpoint holding the shard has no cosignature; a consistency proof leads to a newer, cosigned one.',
    },
    {
      name: 'unsigned-trust-file',
      family: 'trust',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, trust_file: 'unavailable' },
      unavailable: { trust_file: 'input_missing' },
      bundle: full(0),
      trust: 'unsigned',
      note: 'No trust root signed this trust file, which requires the trust_file check: every other check passes, and nothing shows where its keys came from.',
    },
    {
      name: 'trust-root-not-pinned',
      family: 'trust',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, trust_file: 'unavailable' },
      unavailable: { trust_file: 'trust_root_missing' },
      bundle: full(0),
      trust_root_pinned: false,
      note: 'The trust file is signed, but the verifier does not pin the root that signed it.',
    },
    {
      name: 'issuer-key-unlisted-complete',
      family: 'issuer',
      expect: 'FAILED',
      checks: {
        issuer_identity: 'fail',
        signature: 'unavailable',
        key_validity: 'fail',
        capsule: 'pass',
        inclusion: 'pass',
        anchor_inclusion: 'pass',
        witness_quorum: 'pass',
      },
      unavailable: { signature: 'trust_root_missing' },
      reasons: { issuer_identity: 'lists every key', key_validity: 'lists every key' },
      bundle: bundleOf({
        statement: unlistedTransparent,
        shardCheckpoint: shardCCheckpoint,
        anchorInclusion: inclusionProof(2, anchorLeaves),
        anchorCheckpoint: cosigned3,
      }),
      note: 'The statement names issuer A but is signed with a key the trust file does not list, and the file says it lists every key of issuer A.',
    },
    {
      name: 'issuer-key-unlisted-incomplete',
      family: 'issuer',
      expect: 'CANNOT_CHECK',
      checks: {
        issuer_identity: 'unavailable',
        signature: 'unavailable',
        key_validity: 'unavailable',
        capsule: 'pass',
        inclusion: 'pass',
        anchor_inclusion: 'pass',
        witness_quorum: 'pass',
      },
      unavailable: { issuer_identity: 'trust_root_missing', signature: 'trust_root_missing', key_validity: 'trust_root_missing' },
      bundle: bundleOf({
        statement: unlistedTransparent,
        shardCheckpoint: shardCCheckpoint,
        anchorInclusion: inclusionProof(2, anchorLeaves),
        anchorCheckpoint: cosigned3,
      }),
      trust: 'issuer_incomplete',
      note: 'The same statement under a trust file that does not say it lists every key of issuer A: the key may simply be newer than the file.',
    },
    {
      name: 'logged-before-revocation',
      family: 'key',
      expect: 'VERIFIED',
      checks: validChecks,
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'revoked_after_logging',
      note: 'Issuer A revoked its key an hour after the batch reached the log: what the key signed before then still verifies.',
    },
    {
      name: 'logged-at-revocation',
      family: 'key',
      expect: 'FAILED',
      checks: { ...validChecks, key_validity: 'fail' },
      reasons: { key_validity: 'was revoked on' },
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'revoked_at_logging',
      note: 'The key was revoked at the very second the batch reached the log: valid means before the revocation, not at it.',
    },
    {
      name: 'logged-after-revocation',
      family: 'key',
      expect: 'FAILED',
      checks: { ...validChecks, key_validity: 'fail' },
      reasons: { key_validity: 'was revoked on' },
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'revoked_before_logging',
      note: 'The key was revoked an hour before the batch reached the log: whoever still holds it cannot get a statement accepted.',
    },
    {
      name: 'issuer-time-before-revocation',
      family: 'key',
      expect: 'FAILED',
      checks: { ...validChecks, key_validity: 'fail' },
      reasons: { key_validity: 'was revoked on' },
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'revoked_after_issuer_time',
      note:
        'Control: the key was revoked 5 seconds before the batch reached the log, and the statement says it was signed 10 seconds before ' +
        'that. The time the issuer wrote falls before the revocation; the time the log signed does not, and only that time decides.',
    },
    {
      name: 'registration-bounded-by-witness-time',
      family: 'key',
      expect: 'VERIFIED',
      checks: validChecks,
      registered_at: VECTOR_TIME + 60,
      bundle: full(0, { statement: lateTransparent }),
      trust: 'revoked_after_logging',
      note:
        'The receipt says the entry reached the log two hours after the batch time, after the key was revoked; a witness cosigned an ' +
        'anchor checkpoint holding it one minute after the batch time. The earliest cosignature bounds the registration time from above, ' +
        'so the entry was in the log before the revocation.',
    },
    {
      name: 'logged-after-key-expired',
      family: 'key',
      expect: 'FAILED',
      checks: { ...validChecks, key_validity: 'fail' },
      reasons: { key_validity: 'was valid until' },
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'expired_at_logging',
      note: 'The key\'s window ended at the second the batch reached the log: a key is valid before valid_until, not at it.',
    },
    {
      name: 'logged-before-key-valid',
      family: 'key',
      expect: 'FAILED',
      checks: { ...validChecks, key_validity: 'fail' },
      reasons: { key_validity: 'became valid on' },
      registered_at: VECTOR_TIME,
      bundle: full(0),
      trust: 'valid_after_logging',
      note: 'The key\'s window starts one second after the batch reached the log: a key cannot sign for the log before it is valid.',
    },
    {
      name: 'receipt-carries-sub',
      family: 'receipt',
      expect: 'FAILED',
      checks: { inclusion: 'fail', key_validity: 'unavailable' },
      unavailable: { key_validity: 'input_missing' },
      reasons: { inclusion: 'carries sub' },
      bundle: full(0, { statement: withReceipt(withSub) }),
      note: 'Control: the receipt is correctly signed but its protected header carries sub, which format 2 forbids.',
    },
    {
      name: 'receipt-lacks-iss',
      family: 'receipt',
      expect: 'FAILED',
      checks: { inclusion: 'fail', key_validity: 'unavailable' },
      unavailable: { key_validity: 'input_missing' },
      reasons: { inclusion: 'lacks iss' },
      bundle: full(0, { statement: withReceipt(lacksIss) }),
      note: 'Control: the receipt is correctly signed but names no log (no CWT iss).',
    },
    {
      name: 'receipt-lacks-iat',
      family: 'receipt',
      expect: 'FAILED',
      checks: { inclusion: 'fail', key_validity: 'unavailable' },
      unavailable: { key_validity: 'input_missing' },
      reasons: { inclusion: 'lacks iat' },
      bundle: full(0, { statement: withReceipt(lacksIat) }),
      note: 'Control: the receipt is correctly signed but carries no integration time (no CWT iat).',
    },
    {
      name: 'receipt-names-another-shard',
      family: 'receipt',
      expect: 'FAILED',
      checks: { inclusion: 'fail', key_validity: 'unavailable' },
      unavailable: { key_validity: 'input_missing' },
      reasons: { inclusion: 'names the log' },
      bundle: full(0, { statement: withReceipt(namesShardB) }),
      note: 'The receipt names shard B while the checkpoint is shard A: it proves nothing about shard A.',
    },
    {
      name: 'receipt-signed-by-unknown-key',
      family: 'receipt',
      expect: 'FAILED',
      checks: { inclusion: 'fail', key_validity: 'unavailable' },
      unavailable: { key_validity: 'input_missing' },
      reasons: { inclusion: 'which the trust file does not name' },
      bundle: full(0, { statement: withReceipt(byOtherKey) }),
      note: 'The batch signature comes from a log key the trust file does not list.',
    },
    {
      name: 'shard-checkpoint-tampered',
      family: 'shard',
      expect: 'FAILED',
      checks: { inclusion: 'fail', checkpoint_signature: 'fail', key_validity: 'unavailable', anchor_inclusion: 'fail', witness_quorum: 'unavailable' },
      unavailable: { key_validity: 'input_missing', witness_quorum: 'input_missing' },
      reasons: { checkpoint_signature: 'does not verify', anchor_inclusion: 'not an entry under the anchor checkpoint root' },
      bundle: full(0, { shardCheckpoint: tamperedShardCheckpoint }),
      note: 'The shard checkpoint tree size was changed after signing.',
    },
    {
      name: 'shard-checkpoint-missing',
      family: 'bundle',
      expect: 'CANNOT_CHECK',
      checks: { capsule: 'pass', inclusion: 'unavailable', key_validity: 'unavailable' },
      unavailable: { inclusion: 'input_missing', key_validity: 'input_missing' },
      reasons: { inclusion: 'no checkpoint supplied', key_validity: 'no checkpoint supplied' },
      bundle: bundleOf({ statement: transparent[0]! }),
      note: 'The bundle carries the statement only: there is no checkpoint to prove the receipt against, and nothing contradicts it.',
    },
    {
      name: 'shard-checkpoint-unreachable',
      family: 'bundle',
      expect: 'CANNOT_CHECK',
      checks: { capsule: 'pass', inclusion: 'unavailable', key_validity: 'unavailable' },
      unavailable: { inclusion: 'unreachable', key_validity: 'unreachable' },
      bundle: bundleOf({ statement: transparent[0]! }),
      unreachable: { checkpoint: { host: HOST, at: VECTOR_TIME + 300 } },
      note: 'The caller tried to fetch the checkpoint and could not reach the log: a network failure, never a failed verification.',
    },
    {
      name: 'anchor-missing',
      family: 'anchor',
      expect: 'CANNOT_CHECK',
      checks: { inclusion: 'pass', checkpoint_signature: 'pass', key_validity: 'pass', anchor_inclusion: 'unavailable', witness_quorum: 'unavailable' },
      unavailable: { anchor_inclusion: 'input_missing', witness_quorum: 'input_missing' },
      registered_at: VECTOR_TIME,
      reasons: { anchor_inclusion: 'no anchor proof supplied' },
      bundle: bundleOf({ statement: transparent[0]!, shardCheckpoint }),
      note: 'The shard checkpoint is not shown under the anchor log, so no witness cosignature can be counted; nothing contradicts it either.',
    },
    {
      name: 'anchor-unreachable',
      family: 'anchor',
      expect: 'CANNOT_CHECK',
      checks: { inclusion: 'pass', checkpoint_signature: 'pass', key_validity: 'pass', anchor_inclusion: 'unavailable', witness_quorum: 'unavailable' },
      unavailable: { anchor_inclusion: 'unreachable', witness_quorum: 'unreachable' },
      bundle: bundleOf({ statement: transparent[0]!, shardCheckpoint }),
      unreachable: { anchor: { host: HOST, at: VECTOR_TIME + 300 } },
      note: 'The caller tried to fetch the anchor proof and could not reach the log.',
    },
    {
      name: 'bundle-format-3',
      family: 'bundle',
      expect: 'CANNOT_CHECK',
      checks: { envelope: 'unavailable' },
      unavailable: { envelope: 'unsupported' },
      bundle: b64u(cborEncode(new Map<string, unknown>([['v', 3], ['statement', transparent[0]!]]))),
      note: 'A bundle of a newer format than this verifier reads: unsupported, never broken.',
    },
    {
      name: 'shard-checkpoint-not-in-anchor',
      family: 'anchor',
      expect: 'FAILED',
      checks: { key_validity: 'pass', anchor_inclusion: 'fail', witness_quorum: 'unavailable' },
      unavailable: { witness_quorum: 'input_missing' },
      reasons: { anchor_inclusion: 'not an entry under the anchor checkpoint root' },
      bundle: full(0, { anchorInclusion: inclusionProof(1, anchorWithoutA), anchorCheckpoint: anchorWithoutACheckpoint }),
      note: 'The anchor checkpoint is genuine and cosigned, but its tree does not hold shard A\'s checkpoint.',
    },
    {
      name: 'anchor-from-another-region',
      family: 'anchor',
      expect: 'FAILED',
      checks: { anchor_inclusion: 'fail', witness_quorum: 'unavailable' },
      unavailable: { witness_quorum: 'input_missing' },
      reasons: { anchor_inclusion: 'not from receipts.vectors.example/log/eu/1' },
      bundle: full(0, { anchorInclusion: inclusionProof(0, usLeaves), anchorCheckpoint: usCheckpoint }),
      note: 'The anchor checkpoint belongs to the us anchor log, while the shard sits under the eu one.',
    },
    {
      name: 'anchor-consistency-broken',
      family: 'anchor',
      expect: 'FAILED',
      checks: { anchor_inclusion: 'fail', witness_quorum: 'unavailable' },
      unavailable: { witness_quorum: 'input_missing' },
      reasons: { anchor_inclusion: 'consistency proof does not verify' },
      bundle: full(0, { anchorCheckpoint: withoutCosignatures(anchorCheckpoint2, anchor), anchorConsistency: [badStep] }),
      note: 'The consistency proof to the newer anchor checkpoint has one wrong node.',
    },
    {
      name: 'witness-down',
      family: 'witness',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, witness_quorum: 'unavailable' },
      unavailable: { witness_quorum: 'not_yet_witnessed' },
      reasons: { witness_quorum: '0 cosignatures, 1 required' },
      registered_at: VECTOR_TIME,
      bundle: full(0, { anchorCheckpoint: withoutCosignatures(anchorCheckpoint2, anchor) }),
      note:
        'The anchor checkpoint holds the shard but no witness cosigned it, as when the witness is down: 0 cosignatures, 1 required. ' +
        'Cosignature lines are not signed by the log, so their absence contradicts nothing; a later anchor checkpoint the witness cosigns, ' +
        'with a consistency proof to it, completes the check.',
    },
    {
      name: 'independence-required-no-outside-witness',
      family: 'witness',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, witness_independence: 'unavailable' },
      unavailable: { witness_independence: 'not_yet_witnessed' },
      reasons: { witness_independence: 'no outside witness yet' },
      bundle: full(0),
      trust: 'independence_required',
      note:
        'A trust file that requires a witness outside the log\'s operator, while the only witness is the operator\'s own: every other ' +
        'check passes, and the check waits for an outside witness.',
    },
    {
      name: 'operator-witness-marked-independent',
      family: 'witness',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, witness_independence: 'unavailable' },
      unavailable: { witness_independence: 'not_yet_witnessed' },
      reasons: { witness_independence: 'no outside witness yet' },
      bundle: full(0),
      trust: 'operator_witness_marked_independent',
      note:
        'Control: the trust file marks the log operator\'s own witness independent. A witness the log\'s operator runs never counts ' +
        'as outside, whatever the file says of it.',
    },
    {
      name: 'outside-witness-cosigned',
      family: 'witness',
      expect: 'VERIFIED',
      checks: { ...validChecks, witness_independence: 'pass' },
      reasons: { witness_quorum: '2 cosignatures, 2 required', witness_independence: OUTSIDE_OPERATOR },
      registered_at: VECTOR_TIME,
      bundle: full(0, { anchorCheckpoint: cosigned2Outside }),
      trust: 'outside_witness_quorum_2',
      note: 'The operator\'s witness and a witness outside the operator both cosigned the anchor checkpoint: a quorum of two, one outside.',
    },
    {
      name: 'outside-witness-not-yet-cosigned',
      family: 'witness',
      expect: 'CANNOT_CHECK',
      checks: { ...validChecks, witness_quorum: 'unavailable', witness_independence: 'unavailable' },
      unavailable: { witness_quorum: 'not_yet_witnessed', witness_independence: 'not_yet_witnessed' },
      reasons: { witness_quorum: '1 cosignatures, 2 required', witness_independence: 'none of the 1 outside witnesses' },
      bundle: full(0),
      trust: 'outside_witness_quorum_2',
      note:
        'The same trust file, and an anchor checkpoint only the operator\'s witness cosigned. The quorum is the trust file\'s: this ' +
        'bundle is VERIFIED under the vectors\' file, which asks for one cosignature, and waits here for the second.',
    },
    {
      name: 'trust-file-tampered',
      family: 'trust',
      expect: 'FAILED',
      checks: { trust_file: 'fail' },
      reasons: { trust_file: 'signature does not verify' },
      bundle: full(0),
      trust: 'tampered',
      note: 'The trust file was changed after the trust root signed it.',
    },
    {
      name: 'valid-disclosure-one-field',
      family: 'disclosure',
      expect: 'VERIFIED',
      checks: { ...validChecks, disclosure: 'pass' },
      bundle: full(0),
      disclosure: selectDisclosure(disclosures[0]!, ['request']),
      note: 'Capsule profile 2: the request is opened with its own salt; the disclosure carries no other salt.',
    },
    {
      name: 'disclosure-salt-of-another-field',
      family: 'disclosure',
      expect: 'FAILED',
      checks: { disclosure: 'fail' },
      reasons: { disclosure: 'request' },
      bundle: full(0),
      disclosure: {
        capsule_id: disclosures[0]!.capsule_id,
        salts: { request: disclosures[0]!.salts['principal.subject']! },
        fields: { request: disclosures[0]!.fields['request'] },
      },
      note: 'The true request value, tried with the salt of the person field: one field\'s salt opens no other commitment.',
    },
    {
      name: 'disclosure-carries-record-salt',
      family: 'disclosure',
      expect: 'FAILED',
      checks: { disclosure: 'fail' },
      reasons: { disclosure: 'salt' },
      bundle: full(0),
      disclosure: {
        ...selectDisclosure(disclosures[0]!, ['request']),
        salt: b64u(sha256(`${LABEL_PREFIX}salt-0`)),
      } as Disclosure,
      note: 'A profile 2 disclosure never carries the record salt, which would open every field.',
    },
  ];

  const receiptCases: CodecCase[] = [
    { name: 'valid', bytes: b64u(receipts[0]!), valid: true, format: 2 },
    {
      name: 'format-1-content-type',
      bytes: b64u(
        await customReceipt(
          log,
          protectedV2(
            log.kid,
            [
              [CWT_CLAIM.iss, shardA],
              [CWT_CLAIM.sub, 'sha256:entry-0'],
              [CWT_CLAIM.iat, VECTOR_TIME],
            ],
            [[COSE_LABEL.contentType, CONTENT_TYPE_SCITT_RECEIPT]],
          ),
          shardRoot,
          proof0,
        ),
      ),
      valid: true,
      format: 1,
    },
    { name: 'carries-sub', bytes: b64u(withSub), valid: false, error: 'carries sub' },
    { name: 'lacks-iss', bytes: b64u(lacksIss), valid: false, error: 'lacks iss' },
    { name: 'lacks-iat', bytes: b64u(lacksIat), valid: false, error: 'lacks iat' },
    {
      name: 'iss-not-text',
      bytes: b64u(await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, 7], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0)),
      valid: false,
      error: 'iss is not a non-empty text string',
    },
    {
      name: 'iat-negative',
      bytes: b64u(await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, -1]]), shardRoot, proof0)),
      valid: false,
      error: 'iat is not an unsigned integer',
    },
    {
      name: 'other-claim',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [4, VECTOR_TIME + DAY], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0),
      ),
      valid: false,
      error: 'CWT claims carry claim 4',
    },
    {
      name: 'other-protected-label',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]], [[33, 'x']]), shardRoot, proof0),
      ),
      valid: false,
      error: 'protected header carries label 33',
    },
    {
      name: 'vds-2',
      bytes: b64u(
        await customReceipt(
          log,
          new Map<number, unknown>([
            [COSE_LABEL.alg, COSE_ALG.EdDSA],
            [COSE_LABEL.kid, Buffer.from(log.kid, 'utf8')],
            [COSE_LABEL.cwtClaims, new Map<number, unknown>([[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]])],
            [COSE_LABEL.vds, 2],
          ]),
          shardRoot,
          proof0,
        ),
      ),
      valid: false,
      error: 'lacks vds 1',
    },
    {
      name: 'untagged',
      bytes: b64u(await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0, { untagged: true })),
      valid: false,
      error: 'not a tagged COSE_Sign1',
    },
    {
      name: 'payload-attached',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0, { payload: shardRoot }),
      ),
      valid: false,
      error: 'payload is not detached',
    },
    {
      name: 'two-inclusion-proofs',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, proof0, {
          unprotected: new Map<number, unknown>([
            [
              COSE_LABEL.vdp,
              new Map<number, unknown>([
                [
                  COSE_LABEL.inclusionProof,
                  [cborEncode([3, 0, proof0.hashes] as never), cborEncode([3, 1, inclusionProof(1, shardLeaves).hashes] as never)],
                ],
              ]),
            ],
          ]),
        }),
      ),
      valid: false,
      error: 'other than one inclusion proof',
    },
    {
      name: 'leaf-index-not-below-tree-size',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, {
          treeSize: 3,
          leafIndex: 3,
          hashes: proof0.hashes,
        }),
      ),
      valid: false,
      error: 'leaf index is not below its tree size',
    },
    {
      name: 'short-hash',
      bytes: b64u(
        await customReceipt(log, protectedV2(log.kid, [[CWT_CLAIM.iss, shardA], [CWT_CLAIM.iat, VECTOR_TIME]]), shardRoot, {
          treeSize: 3,
          leafIndex: 0,
          hashes: [proof0.hashes[0]!.subarray(0, 31), ...proof0.hashes.slice(1)],
        }),
      ),
      valid: false,
      error: 'not a 32-byte hash',
    },
  ];

  const origins: Format2Codec['origins'] = [
    { origin: 'receipts.hivemindax.com/log/eu/1', kind: 'anchor' },
    { origin: `receipts.hivemindax.com/log/eu/1/shard/${shardId('shard-a')}`, kind: 'shard' },
    { origin: 'receipts.hivemindax.com/log/eu2/12', kind: 'anchor' },
    { origin: 'log.hivemindax.com/2026', kind: null, error: 'has 2 parts' },
    { origin: 'Receipts.hivemindax.com/log/eu/1', kind: null, error: 'not a lowercase DNS name' },
    { origin: 'receipts.hivemindax.com/log/eu/0', kind: null, error: 'not a positive decimal' },
    { origin: 'receipts.hivemindax.com/log/eu/01', kind: null, error: 'not a positive decimal' },
    { origin: 'receipts.hivemindax.com/log/e/1', kind: null, error: 'region' },
    { origin: 'receipts.hivemindax.com/logs/eu/1', kind: null, error: 'does not continue with /log/' },
    { origin: 'receipts.hivemindax.com/log/eu/1/shard/abc', kind: null, error: 'shard id' },
    { origin: `receipts.hivemindax.com/log/eu/1/shard/${shardId('shard-a').toUpperCase()}`, kind: null, error: 'shard id' },
    { origin: `receipts.hivemindax.com/log/eu/1/shards/${shardId('shard-a')}`, kind: null, error: 'does not continue with /shard/' },
  ];

  const entryA = anchorEntries[1]!;
  const entryText = entryA.toString('utf8');
  const lines = entryText.slice(0, -1).split('\n');
  const anchorEntryCases: CodecCase[] = [
    { name: 'valid', bytes: b64u(entryA), valid: true },
    { name: 'no-final-newline', bytes: b64u(Buffer.from(entryText.slice(0, -1), 'utf8')), valid: false, error: 'does not end with a newline' },
    { name: 'extension-line', bytes: b64u(Buffer.from(`${entryText}extension\n`, 'utf8')), valid: false, error: 'has 4 lines' },
    { name: 'anchor-origin', bytes: b64u(Buffer.from(`${anchor}\n${lines[1]}\n${lines[2]}\n`, 'utf8')), valid: false, error: 'is not a shard origin' },
    { name: 'size-leading-zero', bytes: b64u(Buffer.from(`${lines[0]}\n03\n${lines[2]}\n`, 'utf8')), valid: false, error: 'without leading zeros' },
    { name: 'size-plus-sign', bytes: b64u(Buffer.from(`${lines[0]}\n+3\n${lines[2]}\n`, 'utf8')), valid: false, error: 'without leading zeros' },
    { name: 'size-hex', bytes: b64u(Buffer.from(`${lines[0]}\n0x3\n${lines[2]}\n`, 'utf8')), valid: false, error: 'without leading zeros' },
    {
      name: 'root-unpadded-base64',
      bytes: b64u(Buffer.from(`${lines[0]}\n${lines[1]}\n${lines[2]!.replace(/=+$/, '')}\n`, 'utf8')),
      valid: false,
      error: 'base64',
    },
    {
      name: 'root-non-canonical-base64',
      bytes: b64u(Buffer.from(`${lines[0]}\n${lines[1]}\n${nonCanonicalBase64(lines[2]!)}\n`, 'utf8')),
      valid: false,
      error: 'not canonical base64',
    },
    {
      name: 'root-31-bytes',
      bytes: b64u(Buffer.from(`${lines[0]}\n${lines[1]}\n${shardRoot.subarray(0, 31).toString('base64')}\n`, 'utf8')),
      valid: false,
      error: 'is 31 bytes',
    },
    { name: 'invalid-utf8', bytes: b64u(Buffer.concat([entryA.subarray(0, 5), Buffer.from([0xff]), entryA.subarray(5)])), valid: false, error: 'not valid UTF-8' },
  ];

  const fullBundle = Buffer.from(full(0), 'base64url');
  const rawMap = (entriesList: Array<[string, unknown]>) => b64u(cborEncode(new Map(entriesList)));
  const bundleCases: CodecCase[] = [
    { name: 'valid-full', bytes: b64u(fullBundle), valid: true, format: 2 },
    {
      name: 'valid-with-consistency',
      bytes: full(0, { anchorCheckpoint: withoutCosignatures(anchorCheckpoint2, anchor), anchorConsistency: [step] }),
      valid: true,
      format: 2,
    },
    { name: 'valid-statement-only', bytes: bundleOf({ statement: transparent[0]! }), valid: true, format: 2 },
    { name: 'format-1-bare-statement', bytes: b64u(transparent[0]!), valid: true, format: 1 },
    { name: 'unknown-key', bytes: rawMap([['v', 2], ['statement', transparent[0]!], ['workspace', 'acme']]), valid: false, error: 'unknown key workspace' },
    { name: 'version-1', bytes: rawMap([['v', 1], ['statement', transparent[0]!]]), valid: false, error: 'bundle format 1 is not 2' },
    { name: 'version-3', bytes: rawMap([['v', 3], ['statement', transparent[0]!]]), valid: false, error: 'bundle format 3 is not 2' },
    { name: 'no-statement', bytes: rawMap([['v', 2]]), valid: false, error: 'lacks the statement' },
    {
      name: 'anchor-leaf-index-out-of-range',
      bytes: rawMap([['v', 2], ['statement', transparent[0]!], ['anchor_inclusion', [2, 2, []]]]),
      valid: false,
      error: 'not below its tree size',
    },
    {
      name: 'anchor-short-hash',
      bytes: rawMap([['v', 2], ['statement', transparent[0]!], ['anchor_inclusion', [2, 1, [Buffer.alloc(31)]]]]),
      valid: false,
      error: 'not a 32-byte hash',
    },
    {
      name: 'empty-consistency',
      bytes: rawMap([['v', 2], ['statement', transparent[0]!], ['anchor_consistency', []]]),
      valid: false,
      error: 'not a non-empty array',
    },
    {
      name: 'tag-other-than-18',
      bytes: b64u(cborEncode(new CborTag(98, [Buffer.alloc(0), new Map(), null, []] as never))),
      valid: false,
      error: 'must be a COSE_Sign1 (tag 18)',
    },
  ];

  const trustJson = (t: TrustFileV2): unknown => JSON.parse(JSON.stringify(t));
  const mutate = (f: (t: Record<string, unknown>) => void): unknown => {
    const copy = trustJson(unsignedTrust) as Record<string, unknown>;
    f(copy);
    return copy;
  };
  type J = Record<string, unknown>;
  const keyAt = (t: J, i: number) => (t['keys'] as J[])[i]!;
  const trustCases: Format2Codec['trust_files'] = [
    { name: 'valid-signed', json: trustJson(trust), valid: true, signature: 'pass' },
    { name: 'valid-unsigned', json: trustJson(unsignedTrust), valid: true, signature: 'unsigned' },
    { name: 'valid-tampered-after-signing', json: trustJson(tampered), valid: true, signature: 'fail' },
    { name: 'workspace-field', json: mutate((t) => (t['workspace_id'] = 'ws-1')), valid: false, error: '$.workspace_id: is not a field' },
    { name: 'issuer-name-field', json: mutate((t) => ((t['issuers'] as J[])[0]!['name'] = 'Acme')), valid: false, error: '$.issuers[0].name: is not a field' },
    { name: 'version-1', json: mutate((t) => (t['version'] = 1)), valid: false, error: '$.version: is not 2' },
    { name: 'null-optional', json: mutate((t) => (keyAt(t, 0)['valid_until'] = null)), valid: false, error: 'valid_until: is not whole seconds' },
    { name: 'window-reversed', json: mutate((t) => (keyAt(t, 1)['valid_until'] = VECTOR_TIME - 40 * DAY)), valid: false, error: 'is not after valid_from' },
    { name: 'alg-mismatch', json: mutate((t) => (keyAt(t, 1)['alg'] = 'ES256')), valid: false, error: 'does not match the COSE_Key' },
    { name: 'kid-mismatch', json: mutate((t) => (keyAt(t, 1)['kid'] = 'another-kid')), valid: false, error: 'is the key of kid' },
    {
      name: 'duplicate-kid',
      json: mutate((t) => (t['keys'] as J[]).push({ ...keyAt(t, 0) })),
      valid: false,
      error: 'repeats key',
    },
    {
      name: 'key-in-log-and-issuer',
      json: mutate((t) => ((t['issuers'] as J[])[0]!['keys'] = [log.kid])),
      valid: false,
      error: 'already belongs to another log or issuer',
    },
    { name: 'issuer-id-not-opaque', json: mutate((t) => ((t['issuers'] as J[])[0]!['id'] = 'acme-corp')), valid: false, error: 'is not "iss_"' },
    {
      name: 'witness-key-type-0x01',
      json: mutate((t) => {
        const w = ((t['witness_policy'] as J)['witnesses'] as J[])[0]!;
        w['key'] = noteVerifierString(WITNESS_NAME, NOTE_KEY_ED25519, ed25519RawPublic(witness.publicKeyObject()));
      }),
      valid: false,
      error: 'is not a timestamped Ed25519 cosignature key',
    },
    {
      name: 'witness-name-with-plus',
      json: mutate((t) => (((t['witness_policy'] as J)['witnesses'] as J[])[0]!['name'] = 'witness+1.vectors.example')),
      valid: false,
      error: 'is not a valid witness name',
    },
    { name: 'quorum-zero', json: mutate((t) => ((t['witness_policy'] as J)['quorum'] = 0)), valid: false, error: 'quorum: is not a whole number from 1 to 1' },
    { name: 'quorum-above-witnesses', json: mutate((t) => ((t['witness_policy'] as J)['quorum'] = 2)), valid: false, error: 'quorum: is not a whole number from 1 to 1' },
    { name: 'unknown-required-check', json: mutate((t) => (t['required_checks'] as string[]).push('looks_fine')), valid: false, error: 'required_checks[10]: is not one of' },
    {
      name: 'required-checks-without-signature',
      json: mutate((t) => (t['required_checks'] = (t['required_checks'] as string[]).filter((c) => c !== 'signature'))),
      valid: false,
      error: 'required_checks: lacks signature, which every verdict needs',
    },
    { name: 'log-origin-with-space', json: mutate((t) => ((t['logs'] as J[])[0]!['origin'] = 'receipts.vectors.example/log/eu 1')), valid: false, error: 'is not a valid log origin' },
  ];

  // Capsule profile 2 commitments cover text in five languages.
  const commitmentSalt = fieldSalt(sha256(`${LABEL_PREFIX}commitment-record-salt`), 'effect.summary');
  const commitmentCase = (name: string, committed: string, presented: string) => ({
    name,
    field: 'effect.summary',
    salt: b64u(commitmentSalt),
    value: presented,
    commitment: saltedCommitment(commitmentSalt, 'effect.summary', committed),
    opens: committed === presented,
  });
  const lastCodePointPlusOne = (text: string): string => {
    const cps = [...text];
    cps[cps.length - 1] = String.fromCodePoint(cps[cps.length - 1]!.codePointAt(0)! + 1);
    return cps.join('');
  };
  const scripts: Array<[string, string]> = [
    ['english', 'Refund approved for the March invoice'],
    ['italian', 'Il rimborso \u00e8 stato approvato'],
    ['russian', '\u0412\u043e\u0437\u0432\u0440\u0430\u0442 \u043e\u0434\u043e\u0431\u0440\u0435\u043d'],
    ['arabic', '\u062a\u0645\u062a \u0627\u0644\u0645\u0648\u0627\u0641\u0642\u0629 \u0639\u0644\u0649 \u0627\u0644\u0627\u0633\u062a\u0631\u062f\u0627\u062f'],
    ['japanese', '\u6255\u3044\u623b\u3057\u304c\u627f\u8a8d\u3055\u308c\u307e\u3057\u305f'],
  ];
  const commitments = [
    ...scripts.flatMap(([script, text]) => [
      commitmentCase(`${script}-opens`, text, text),
      commitmentCase(`${script}-one-code-point-changed`, text, lastCodePointPlusOne(text)),
    ]),
    // Committed on U+00E8; presented as e followed by U+0300, which NFC turns into U+00E8.
    commitmentCase('italian-decomposed-against-composed', 'Il rimborso \u00e8 stato approvato', 'Il rimborso e\u0300 stato approvato'),
    commitmentCase('italian-composed-against-decomposed', 'Il rimborso e\u0300 stato approvato', 'Il rimborso \u00e8 stato approvato'),
  ];

  return {
    vectors: {
      suite: FORMAT2_SUITE,
      note:
        'Receipt format 2 with private shards under a public anchor log, the .hvr format 2 bundle and the version 2 trust file. ' +
        'Keys are vector keys derived from public labels; expectations are by construction. expect is VERIFIED, FAILED or ' +
        'CANNOT_CHECK (a required check could not run and none failed); unavailable names the reason each check that could ' +
        'not run must carry; unreachable is a fetch the caller made and that failed, as the verifier receives it. ' +
        'registered_at is the time key_validity compares with the key window: the iat the log signed in the receipt, ' +
        'bounded above by the earliest witness cosignature on an anchor checkpoint holding the entry; the time the issuer ' +
        'wrote in the statement never decides.',
      trust_root: trustRootKey,
      trust,
      trust_variants: trustVariants,
      cases,
    },
    codec: {
      suite: `${FORMAT2_SUITE}-codec`,
      note: 'Decoder cases: each input is accepted or refused by the format rules alone, before any signature is checked.',
      receipts: receiptCases,
      origins,
      anchor_entries: anchorEntryCases,
      bundles: bundleCases,
      trust_files: trustCases,
      commitments,
    },
  };
}

/** Returns the serialized text of both files under `spec/conformance/format2/`. */
export async function format2VectorFiles(): Promise<{ 'vectors.json': string; 'codec.json': string }> {
  const { vectors, codec } = await generateFormat2Vectors();
  return {
    'vectors.json': `${JSON.stringify(vectors, null, 1)}\n`,
    'codec.json': `${JSON.stringify(codec, null, 1)}\n`,
  };
}
