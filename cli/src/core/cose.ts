/**
 * COSE_Sign1 (RFC 9052), CWT claims header (RFC 9597), COSE receipts
 * (RFC 9942) and countersignatures (RFC 9338): the receipt envelope.
 *
 * Statement protected header: alg(1), content-type(3), kid(4), CWT claims(15)
 * {iss(1), sub(2), iat(6)}. The signature covers the payload even when it
 * is detached. For a capsule, the verifier also checks the capsule_id
 * inside the payload and refuses a digest mismatch.
 *
 * Receipts ride in the statement's unprotected header at label 394. Each
 * receipt is a COSE_Sign1 by the log key whose detached payload is the Merkle
 * root at the receipt's tree size (RFC 9942 section 5.2.1); the inclusion
 * proof sits in the receipt's unprotected vdp(396) under -1, so the verifier
 * recomputes the root from the statement's leaf and checks the signature over
 * that root, with an empty external_aad.
 *
 * Receipt format 2 (the only format issued here) has a protected header of exactly
 * {alg(1), kid(4), CWT claims(15) {iss(1) = shard origin, iat(6) = integration
 * time}, vds(395) = 1}. No content type and no sub: nothing in the signed bytes
 * names one entry, so one log signature covers every entry of a batch.
 * Format 1 (content type application/scitt-receipt+cose and a CWT sub) is
 * still read, so receipts issued before format 2 keep verifying as format 1.
 *
 * Countersignatures (legacy label 7) hold a second signature, which can be
 * post-quantum, over the Countersign_structure used here (see RFC 9338).
 */
import { CborTag, cborDecode, cborEncode } from './cbor.js';
import { leafHash, verifyInclusion, type InclusionProof, VDS_RFC9162_SHA256 } from './merkle.js';
import {
  COSE_ALG,
  HYPEREUM_OPERATED_ALLOWED_ALGS,
  sha256,
  verifyWithAlg,
  type CoseAlg,
  type ReceiptSigner,
} from './keys.js';
import type { KeyObject } from 'node:crypto';

export const COSE_LABEL = {
  alg: 1,
  contentType: 3,
  kid: 4,
  counterSignature: 7,
  cwtClaims: 15,
  receipts: 394,
  vds: 395,
  vdp: 396,
  inclusionProof: -1,
  consistencyProof: -2,
} as const;

export const CONTENT_TYPE_CAPSULE = 'application/vnd.hivemind.agent-action-capsule+cbor';
export const CONTENT_TYPE_STATEMENT_GENERIC = 'application/cose';
/** SCRAPI media types (draft-ietf-scitt-scrapi): statement and receipt bodies. */
export const MEDIA_TYPE_SCITT_STATEMENT = 'application/scitt-statement+cose';
export const CONTENT_TYPE_SCITT_RECEIPT = 'application/scitt-receipt+cose';

export interface CwtClaims {
  iss: string;
  sub: string;
  iat: number; // seconds
}

function headerMap(entries: Array<[number, unknown]>): Map<number, unknown> {
  return new Map(entries);
}

export function sigStructure(
  context: 'Signature1' | 'CounterSignature',
  protectedBytes: Buffer,
  externalAad: Buffer,
  payload: Buffer | null,
): Buffer {
  return cborEncode([context, protectedBytes, externalAad, payload ?? Buffer.alloc(0)]);
}

export interface Sign1Options {
  contentType?: string;
  cwt?: CwtClaims;
  extraProtected?: Map<number, unknown>;
  extraUnprotected?: Map<number, unknown>;
  externalAad?: Buffer;
  detached?: boolean;
}

/** Signs the payload and returns the tagged (18) COSE_Sign1 bytes. */
export async function coseSign1(
  signer: ReceiptSigner,
  payload: Buffer,
  opts: Sign1Options = {},
): Promise<Buffer> {
  const prot = headerMap([
    [COSE_LABEL.alg, signer.alg],
    [COSE_LABEL.kid, Buffer.from(signer.kid, 'utf8')],
  ]);
  if (opts.contentType) prot.set(COSE_LABEL.contentType, opts.contentType);
  if (opts.cwt) {
    prot.set(
      COSE_LABEL.cwtClaims,
      headerMap([
        [1, opts.cwt.iss],
        [2, opts.cwt.sub],
        [6, opts.cwt.iat],
      ]),
    );
  }
  if (opts.extraProtected) for (const [k, v] of opts.extraProtected) prot.set(k, v);
  const protBytes = cborEncode(prot);
  const toSign = sigStructure('Signature1', protBytes, opts.externalAad ?? Buffer.alloc(0), payload);
  const sig = await signer.sign(toSign);
  const unprot = opts.extraUnprotected ?? new Map<number, unknown>();
  return cborEncode(
    new CborTag(18, [protBytes, unprot, opts.detached ? null : payload, sig] as never),
  );
}

export interface ParsedSign1 {
  raw: Buffer;
  protectedBytes: Buffer;
  protectedHeader: Map<unknown, unknown>;
  unprotected: Map<unknown, unknown>;
  payload: Buffer | null;
  signature: Buffer;
  alg: CoseAlg;
  kid: string;
  cwt: CwtClaims | null;
}

export function parseSign1(bytes: Uint8Array): ParsedSign1 {
  let v = cborDecode(bytes);
  if (v instanceof CborTag) {
    if (v.tag !== 18) throw new Error(`expected COSE_Sign1 tag 18, got ${v.tag}`);
    v = v.value;
  }
  if (!Array.isArray(v) || v.length !== 4) throw new Error('COSE_Sign1 must be an array of 4');
  const [protBytesRaw, unprotRaw, payloadRaw, sigRaw] = v as unknown[];
  if (!(protBytesRaw instanceof Uint8Array)) throw new Error('protected header must be bstr');
  const protBytes = Buffer.from(protBytesRaw);
  const protDecoded = protBytes.length === 0 ? new Map() : cborDecode(protBytes);
  if (!(protDecoded instanceof Map)) throw new Error('protected header must decode to a map');
  const unprotected =
    unprotRaw instanceof Map ? (unprotRaw as Map<unknown, unknown>) : new Map<unknown, unknown>();
  if (!(sigRaw instanceof Uint8Array)) throw new Error('signature must be bstr');
  const payload =
    payloadRaw === null ? null : payloadRaw instanceof Uint8Array ? Buffer.from(payloadRaw) : (() => {
      throw new Error('payload must be bstr or null');
    })();
  const cwtRaw = protDecoded.get(COSE_LABEL.cwtClaims);
  let cwt: CwtClaims | null = null;
  if (cwtRaw instanceof Map) {
    cwt = {
      iss: String(cwtRaw.get(1) ?? ''),
      sub: String(cwtRaw.get(2) ?? ''),
      iat: Number(cwtRaw.get(6) ?? 0),
    };
  }
  const kidRaw = protDecoded.get(COSE_LABEL.kid);
  return {
    raw: Buffer.from(bytes),
    protectedBytes: protBytes,
    protectedHeader: protDecoded as Map<unknown, unknown>,
    unprotected,
    payload,
    signature: Buffer.from(sigRaw as Uint8Array),
    alg: Number(protDecoded.get(COSE_LABEL.alg)) as CoseAlg,
    kid: kidRaw instanceof Uint8Array ? Buffer.from(kidRaw).toString('utf8') : String(kidRaw ?? ''),
    cwt,
  };
}

export function verifySign1(
  parsed: ParsedSign1,
  publicKey: KeyObject,
  opts: { externalAad?: Buffer; detachedPayload?: Buffer } = {},
): boolean {
  // When the caller expects a detached payload (e.g. SCITT checkpointRoot),
  // reject any COSE_Sign1 carrying an embedded payload so a forged non-null payload
  // cannot silently override detachedPayload.
  if (opts.detachedPayload !== undefined && parsed.payload !== null) {
    return false;
  }
  const payload = opts.detachedPayload ?? parsed.payload;
  if (!payload) throw new Error('detached COSE_Sign1 needs the detached payload to verify');
  const toVerify = sigStructure(
    'Signature1',
    parsed.protectedBytes,
    opts.externalAad ?? Buffer.alloc(0),
    payload,
  );
  try {
    return verifyWithAlg(parsed.alg, publicKey, toVerify, parsed.signature);
  } catch {
    return false;
  }
}

/** Returns a finished COSE_Sign1 with a legacy countersignature ("CounterSignature" context, see RFC 9338). */
export async function addCountersignature(
  statementBytes: Buffer,
  counterSigner: ReceiptSigner,
): Promise<Buffer> {
  const parsed = parseSign1(statementBytes);
  const counterProt = headerMap([
    [COSE_LABEL.alg, counterSigner.alg],
    [COSE_LABEL.kid, Buffer.from(counterSigner.kid, 'utf8')],
  ]);
  const counterProtBytes = cborEncode(counterProt);
  // Countersign_structure payload is the target signature value.
  const toSign = cborEncode([
    'CounterSignature',
    parsed.protectedBytes,
    counterProtBytes,
    Buffer.alloc(0),
    parsed.signature,
  ]);
  const sig = await counterSigner.sign(toSign);
  const counterSigArray = [counterProtBytes, new Map(), sig];
  const unprot = new Map(parsed.unprotected as Map<number, unknown>);
  const existing = unprot.get(COSE_LABEL.counterSignature);
  unprot.set(
    COSE_LABEL.counterSignature,
    Array.isArray(existing) ? [...existing, counterSigArray] : [counterSigArray],
  );
  return cborEncode(
    new CborTag(18, [parsed.protectedBytes, unprot, parsed.payload, parsed.signature] as never),
  );
}

export function verifyCountersignature(
  parsed: ParsedSign1,
  counterKid: string,
  publicKey: KeyObject,
  alg: CoseAlg,
): boolean {
  const raw = (parsed.unprotected as Map<unknown, unknown>).get(COSE_LABEL.counterSignature);
  if (!Array.isArray(raw)) return false;
  for (const entry of raw) {
    if (!Array.isArray(entry) || entry.length !== 3) continue;
    const [protBytesRaw, , sigRaw] = entry as unknown[];
    if (!(protBytesRaw instanceof Uint8Array) || !(sigRaw instanceof Uint8Array)) continue;
    const protBytes = Buffer.from(protBytesRaw);
    // A countersignature whose protected header does not decode is passed over like any other malformed entry,
    // never thrown out of the verifier.
    let prot: unknown;
    try {
      prot = cborDecode(protBytes);
    } catch {
      continue;
    }
    if (!(prot instanceof Map)) continue;
    const kidRaw = prot.get(COSE_LABEL.kid);
    const kid = kidRaw instanceof Uint8Array ? Buffer.from(kidRaw).toString('utf8') : '';
    if (kid !== counterKid || Number(prot.get(COSE_LABEL.alg)) !== alg) continue;
    const toVerify = cborEncode([
      'CounterSignature',
      parsed.protectedBytes,
      protBytes,
      Buffer.alloc(0),
      parsed.signature,
    ]);
    try {
      if (verifyWithAlg(alg, publicKey, toVerify, Buffer.from(sigRaw as Uint8Array))) return true;
    } catch {
    }
  }
  return false;
}

/** CWT claim keys (RFC 8392) used in receipt and statement headers. */
export const CWT_CLAIM = { iss: 1, sub: 2, iat: 6 } as const;

/** Receipt formats this verifier reads. This module issues only format 2. */
export type ReceiptFormat = 1 | 2;

export interface ScittReceipt {
  bytes: Buffer;
  format: ReceiptFormat;
  inclusion: InclusionProof;
  logKid: string;
  alg: CoseAlg;
  /** Format 2: the origin of the shard log the entry was integrated into (CWT iss). */
  iss: string | null;
  /** Format 2: the integration time in seconds (CWT iat), one value per batch. */
  iat: number | null;
}

/** What a format 2 receipt signs besides the root: the log's origin and the integration time. */
export interface ReceiptHeader {
  /** The shard origin (CWT iss). */
  origin: string;
  /** Integration time, whole seconds since the epoch (CWT iat). */
  iat: number;
}

/** One log signature over a Merkle root, shared by every receipt of a batch. */
export interface SignedReceiptRoot {
  protectedBytes: Buffer;
  signature: Buffer;
  alg: CoseAlg;
  kid: string;
  origin: string;
  iat: number;
  treeSize: number;
  root: Buffer;
}

const RECEIPT_V2_PROTECTED_LABELS = [COSE_LABEL.alg, COSE_LABEL.kid, COSE_LABEL.cwtClaims, COSE_LABEL.vds] as const;

/** The protected header bytes of a format 2 receipt: exactly {alg, kid, CWT {iss, iat}, vds = 1}. */
export function receiptProtectedHeader(alg: CoseAlg, kid: string, header: ReceiptHeader): Buffer {
  if (typeof header.origin !== 'string' || header.origin.length === 0) throw new Error('receipt header needs the shard origin');
  if (!Number.isSafeInteger(header.iat) || header.iat < 0) throw new Error('receipt header needs an integration time in whole seconds');
  if (kid.length === 0) throw new Error('receipt header needs the log key id');
  return cborEncode(
    new Map<number, unknown>([
      [COSE_LABEL.alg, alg],
      [COSE_LABEL.kid, Buffer.from(kid, 'utf8')],
      [
        COSE_LABEL.cwtClaims,
        new Map<number, unknown>([
          [CWT_CLAIM.iss, header.origin],
          [CWT_CLAIM.iat, header.iat],
        ]),
      ],
      [COSE_LABEL.vds, VDS_RFC9162_SHA256],
    ]),
  );
}

/**
 * Signs a Merkle root once for a whole batch (format 2). Every entry the batch
 * integrated gets its receipt from this one signature and its own inclusion
 * proof (`receiptForEntry`).
 */
export async function signReceiptRoot(
  logSigner: ReceiptSigner,
  root: Buffer,
  treeSize: number,
  header: ReceiptHeader,
): Promise<SignedReceiptRoot> {
  if (!HYPEREUM_OPERATED_ALLOWED_ALGS.includes(logSigner.alg)) {
    throw new Error(
      `signReceiptRoot: log receipt key must use EdDSA (-8), got alg ${String(logSigner.alg)}`,
    );
  }
  if (root.length !== 32) throw new Error('signReceiptRoot: the root must be a 32-byte SHA-256 hash');
  if (!Number.isSafeInteger(treeSize) || treeSize < 1) throw new Error('signReceiptRoot: tree size must be at least 1');
  const protectedBytes = receiptProtectedHeader(logSigner.alg, logSigner.kid, header);
  const signature = await logSigner.sign(sigStructure('Signature1', protectedBytes, Buffer.alloc(0), root));
  return {
    protectedBytes,
    signature,
    alg: logSigner.alg,
    kid: logSigner.kid,
    origin: header.origin,
    iat: header.iat,
    treeSize,
    root: Buffer.from(root),
  };
}

/**
 * The format 2 receipt of one entry: the batch signature plus the entry's own
 * inclusion proof in the unprotected vdp. Refuses a proof that does not
 * recompute the signed root from the entry's leaf bytes.
 */
export function receiptForEntry(signed: SignedReceiptRoot, entryLeafBytes: Buffer, proof: InclusionProof): Buffer {
  if (proof.treeSize !== signed.treeSize) throw new Error('receiptForEntry: proof tree size differs from the signed tree size');
  if (!verifyInclusion(leafHash(entryLeafBytes), proof, signed.root)) {
    throw new Error('receiptForEntry: proof does not recompute the signed root');
  }
  const proofContent = cborEncode([proof.treeSize, proof.leafIndex, proof.hashes] as never);
  const vdp = new Map<number, unknown>([[COSE_LABEL.inclusionProof, [proofContent]]]);
  return cborEncode(
    new CborTag(18, [
      signed.protectedBytes,
      new Map<number, unknown>([[COSE_LABEL.vdp, vdp]]),
      null,
      signed.signature,
    ] as never),
  );
}

/** Receipts for every entry of one batch, all under one log signature. */
export async function issueBatchReceipts(
  logSigner: ReceiptSigner,
  root: Buffer,
  entries: ReadonlyArray<{ leafBytes: Buffer; proof: InclusionProof }>,
  header: ReceiptHeader,
): Promise<Buffer[]> {
  if (entries.length === 0) return [];
  const treeSize = entries[0]!.proof.treeSize;
  const signed = await signReceiptRoot(logSigner, root, treeSize, header);
  return entries.map((e) => receiptForEntry(signed, e.leafBytes, e.proof));
}

/**
 * Issues one format 2 receipt (RFC 9942 Receipt of Inclusion). For a batch,
 * `signReceiptRoot` signs once. `issuerOrigin` is the shard origin the receipt
 * names. Callers that verify receipts need to supply it. The fallback for other
 * callers is the log key ID.
 */
export async function issueReceipt(
  logSigner: ReceiptSigner,
  statementBytes: Buffer,
  proof: InclusionProof,
  root?: Buffer,
  opts: { issuerOrigin?: string; iat?: number } = {},
): Promise<Buffer> {
  if (!HYPEREUM_OPERATED_ALLOWED_ALGS.includes(logSigner.alg)) {
    throw new Error(
      `issueReceipt: log receipt key must use EdDSA (-8), got alg ${String(logSigner.alg)}`,
    );
  }
  const leaf = leafHash(statementBytes);
  const merkleRoot = root ?? computeRootFromProof(leaf, proof);
  if (!verifyInclusion(leaf, proof, merkleRoot)) throw new Error('issueReceipt: proof does not recompute the root');
  const signed = await signReceiptRoot(logSigner, merkleRoot, proof.treeSize, {
    origin: opts.issuerOrigin ?? logSigner.kid,
    iat: opts.iat ?? Math.floor(Date.now() / 1000),
  });
  return receiptForEntry(signed, statementBytes, proof);
}

function computeRootFromProof(leaf: Buffer, proof: InclusionProof): Buffer {
  // Recompute the root by folding the audit path (mirror of verifyInclusion).
  let fn = proof.leafIndex;
  let sn = proof.treeSize - 1;
  let r = leaf;
  for (const p of proof.hashes) {
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHashBuf(p, r);
      while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
    } else {
      r = nodeHashBuf(r, p);
    }
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return r;
}

function nodeHashBuf(left: Buffer, right: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.from([1]), left, right]));
}

/** A format 1 receipt carries the scitt-receipt content type, or its vdp in the protected header (older dev form). */
function isFormat1Receipt(p: ParsedSign1): boolean {
  return (
    p.protectedHeader.get(COSE_LABEL.contentType) === CONTENT_TYPE_SCITT_RECEIPT ||
    p.protectedHeader.has(COSE_LABEL.vdp)
  );
}

/** Format 2 inclusion proof content: bstr .cbor [tree_size, leaf_index, [* 32-byte hash]], strictly typed. */
function parseInclusionContent(raw: unknown): InclusionProof {
  if (!(raw instanceof Uint8Array)) throw new Error('receipt inclusion proof is not a byte string');
  const content = cborDecode(Buffer.from(raw));
  if (!Array.isArray(content) || content.length !== 3) throw new Error('receipt inclusion proof is not [tree_size, leaf_index, path]');
  const [treeSize, leafIndex, path] = content as [unknown, unknown, unknown];
  if (typeof treeSize !== 'number' || typeof leafIndex !== 'number') throw new Error('receipt tree size and leaf index must be unsigned integers');
  if (!Number.isSafeInteger(treeSize) || !Number.isSafeInteger(leafIndex) || treeSize < 1 || leafIndex < 0) {
    throw new Error('receipt tree size and leaf index must be unsigned integers');
  }
  if (leafIndex >= treeSize) throw new Error('receipt leaf index is not below its tree size');
  if (!Array.isArray(path)) throw new Error('receipt inclusion path is not an array');
  const hashes = path.map((h) => {
    if (!(h instanceof Uint8Array) || h.length !== 32) throw new Error('receipt inclusion path holds a value that is not a 32-byte hash');
    return Buffer.from(h);
  });
  return { treeSize, leafIndex, hashes };
}

/**
 * Returns the origin, time and inclusion proof after checking the format 2 rules.
 * These require a tagged COSE_Sign1, protected header exactly {alg, kid, CWT claims, vds},
 * CWT claims exactly {iss, iat} with no `sub`, vds = 1, a detached payload and an
 * unprotected header of exactly {vdp} with one inclusion proof under -1.
 */
function parseFormat2(p: ParsedSign1): { iss: string; iat: number; inclusion: InclusionProof } {
  if (p.raw[0] !== 0xd2) throw new Error('format 2 receipt is not a tagged COSE_Sign1');
  for (const label of p.protectedHeader.keys()) {
    if (!(RECEIPT_V2_PROTECTED_LABELS as readonly unknown[]).includes(label)) {
      throw new Error(`format 2 receipt protected header carries label ${String(label)}`);
    }
  }
  if (typeof p.protectedHeader.get(COSE_LABEL.alg) !== 'number') throw new Error('format 2 receipt protected header lacks alg');
  const kid = p.protectedHeader.get(COSE_LABEL.kid);
  if (!(kid instanceof Uint8Array) || kid.length === 0) throw new Error('format 2 receipt protected header lacks kid');
  if (p.protectedHeader.get(COSE_LABEL.vds) !== VDS_RFC9162_SHA256) throw new Error('format 2 receipt protected header lacks vds 1');
  const cwt = p.protectedHeader.get(COSE_LABEL.cwtClaims);
  if (!(cwt instanceof Map)) throw new Error('format 2 receipt protected header lacks CWT claims');
  if (cwt.has(CWT_CLAIM.sub)) throw new Error('format 2 receipt protected header carries sub');
  for (const claim of cwt.keys()) {
    if (claim !== CWT_CLAIM.iss && claim !== CWT_CLAIM.iat) throw new Error(`format 2 receipt CWT claims carry claim ${String(claim)}`);
  }
  const iss = cwt.get(CWT_CLAIM.iss);
  if (iss === undefined) throw new Error('format 2 receipt protected header lacks iss');
  if (typeof iss !== 'string' || iss.length === 0) throw new Error('format 2 receipt iss is not a non-empty text string');
  const iat = cwt.get(CWT_CLAIM.iat);
  if (iat === undefined) throw new Error('format 2 receipt protected header lacks iat');
  if (typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat < 0) throw new Error('format 2 receipt iat is not an unsigned integer');
  if (p.payload !== null) throw new Error('format 2 receipt payload is not detached');
  for (const label of p.unprotected.keys()) {
    if (label !== COSE_LABEL.vdp) throw new Error(`format 2 receipt unprotected header carries label ${String(label)}`);
  }
  const vdp = p.unprotected.get(COSE_LABEL.vdp);
  if (!(vdp instanceof Map)) throw new Error('format 2 receipt lacks vdp');
  for (const key of vdp.keys()) {
    if (key !== COSE_LABEL.inclusionProof) throw new Error(`format 2 receipt vdp carries key ${String(key)}`);
  }
  const inc = vdp.get(COSE_LABEL.inclusionProof);
  if (!Array.isArray(inc) || inc.length !== 1) throw new Error('format 2 receipt carries other than one inclusion proof');
  return { iss, iat, inclusion: parseInclusionContent(inc[0]) };
}

export function parseReceipt(bytes: Uint8Array): ScittReceipt {
  const p = parseSign1(bytes);
  if (!isFormat1Receipt(p)) {
    const v2 = parseFormat2(p);
    return {
      bytes: Buffer.from(bytes),
      format: 2,
      inclusion: v2.inclusion,
      logKid: p.kid,
      alg: p.alg,
      iss: v2.iss,
      iat: v2.iat,
    };
  }
  // Format 1 retains the earlier receipt rules and requires a detached payload (null)
  // per RFC 9942. Earlier receipts are checked under their own format.
  if (p.payload !== null) {
    throw new Error('SCITT receipt must carry a detached (null) payload');
  }
  const vds = p.protectedHeader.get(COSE_LABEL.vds);
  if (vds !== VDS_RFC9162_SHA256) throw new Error(`unsupported VDS ${String(vds)}`);
  const vdp = (p.unprotected as Map<unknown, unknown>).get(COSE_LABEL.vdp) ??
    p.protectedHeader.get(COSE_LABEL.vdp);
  if (!(vdp instanceof Map)) throw new Error('receipt missing vdp');
  const inc = vdp.get(COSE_LABEL.inclusionProof);
  if (!Array.isArray(inc) || inc.length < 1) throw new Error('receipt missing inclusion proof');
  const first = inc[0] as unknown;
  let treeSize: number, leafIndex: number, hashes: Buffer[];
  if (first instanceof Uint8Array) {
    // RFC 9942 form: array of bstr-wrapped CBOR proof contents.
    const content = cborDecode(Buffer.from(first)) as unknown[];
    treeSize = Number(content[0]);
    leafIndex = Number(content[1]);
    hashes = (content[2] as Uint8Array[]).map((h) => Buffer.from(h));
  } else {
    // Pre-conformance inline form (accepted on read for old dev receipts).
    treeSize = Number(inc[0]);
    leafIndex = Number(inc[1]);
    hashes = (inc.slice(2) as Uint8Array[]).map((h) => Buffer.from(h));
  }
  // The CWT claims as signed: a claim that is absent or of the wrong type is
  // null here, never a stand-in value.
  const claims = p.protectedHeader.get(COSE_LABEL.cwtClaims);
  const issRaw = claims instanceof Map ? claims.get(CWT_CLAIM.iss) : undefined;
  const iatRaw = claims instanceof Map ? claims.get(CWT_CLAIM.iat) : undefined;
  return {
    bytes: Buffer.from(bytes),
    format: 1,
    inclusion: { treeSize, leafIndex, hashes },
    logKid: p.kid,
    alg: p.alg,
    iss: typeof issRaw === 'string' && issRaw.length > 0 ? issRaw : null,
    iat: typeof iatRaw === 'number' && Number.isSafeInteger(iatRaw) && iatRaw >= 0 ? iatRaw : null,
  };
}

/**
 * Verifies a receipt per RFC 9942 section 5.2.1. The inclusion proof applied to the
 * candidate entry bytes must reproduce the root. The log signature over that
 * root as a detached payload must also verify. Returns true only if both steps pass.
 */
export function verifyReceipt(
  receiptBytes: Uint8Array,
  statementBytes: Buffer,
  checkpointRoot: Buffer,
  logPublicKey: KeyObject,
): boolean {
  try {
    const receipt = parseReceipt(receiptBytes);
    const p = parseSign1(receipt.bytes);
    if (!HYPEREUM_OPERATED_ALLOWED_ALGS.includes(receipt.alg) || p.alg !== COSE_ALG.EdDSA) {
      return false;
    }
    if (logPublicKey.asymmetricKeyType !== 'ed25519') {
      return false;
    }
    const leaf = leafHash(statementBytes);
    if (!verifyInclusion(leaf, receipt.inclusion, checkpointRoot)) return false;
    return verifySign1(p, logPublicKey, { detachedPayload: checkpointRoot });
  } catch {
    return false;
  }
}

/** Private-use label -25900 for RFC 3161 tokens on a statement. */
export const TIMESTAMP_TOKEN_LABEL = -25900;
/** Returns the statement with receipts attached under unprotected label 394, preserving any RFC 3161 tokens. */
export function attachReceipts(statementBytes: Buffer, receiptByteList: Buffer[]): Buffer {
  const parsed = parseSign1(statementBytes);
  const unprot = new Map(parsed.unprotected as Map<number, unknown>);
  unprot.set(COSE_LABEL.receipts, receiptByteList);
  return cborEncode(
    new CborTag(18, [parsed.protectedBytes, unprot, parsed.payload, parsed.signature] as never),
  );
}

export function extractReceipts(statementBytes: Uint8Array): Buffer[] {
  const parsed = parseSign1(Buffer.from(statementBytes));
  const raw = (parsed.unprotected as Map<unknown, unknown>).get(COSE_LABEL.receipts);
  if (!Array.isArray(raw)) return [];
  return raw.filter((r): r is Uint8Array => r instanceof Uint8Array).map((r) => Buffer.from(r));
}

/** Returns the signed-statement bytes the log leaf commits to, excluding unprotected receipts and timestamp tokens. */
export function statementLeafBytes(statementBytes: Uint8Array): Buffer {
  const parsed = parseSign1(Buffer.from(statementBytes));
  const unprot = new Map(parsed.unprotected as Map<number, unknown>);
  unprot.delete(COSE_LABEL.receipts);
  unprot.delete(TIMESTAMP_TOKEN_LABEL);
  return cborEncode(
    new CborTag(18, [parsed.protectedBytes, unprot, parsed.payload, parsed.signature] as never),
  );
}

import { mlDsaVerify } from './mldsa.js';

/** ML-DSA (RFC 9964) countersignature verification, same Countersign_structure. */
export function verifyCountersignatureMlDsa(
  parsed: ParsedSign1,
  counterKid: string,
  publicKey: Buffer,
  alg: CoseAlg,
): boolean {
  const raw = (parsed.unprotected as Map<unknown, unknown>).get(COSE_LABEL.counterSignature);
  if (!Array.isArray(raw)) return false;
  for (const entry of raw) {
    if (!Array.isArray(entry) || entry.length !== 3) continue;
    const [protBytesRaw, , sigRaw] = entry as unknown[];
    if (!(protBytesRaw instanceof Uint8Array) || !(sigRaw instanceof Uint8Array)) continue;
    const protBytes = Buffer.from(protBytesRaw);
    // An ML-DSA countersignature whose protected header does not decode is passed over like any other malformed
    // entry, never thrown out of the verifier.
    let prot: unknown;
    try {
      prot = cborDecode(protBytes);
    } catch {
      continue;
    }
    if (!(prot instanceof Map)) continue;
    const kidRaw = prot.get(COSE_LABEL.kid);
    const kid = kidRaw instanceof Uint8Array ? Buffer.from(kidRaw).toString('utf8') : '';
    if (kid !== counterKid || Number(prot.get(COSE_LABEL.alg)) !== alg) continue;
    const toVerify = cborEncode([
      'CounterSignature',
      parsed.protectedBytes,
      protBytes,
      Buffer.alloc(0),
      parsed.signature,
    ]);
    if (mlDsaVerify(alg, publicKey, toVerify, Buffer.from(sigRaw as Uint8Array))) return true;
  }
  return false;
}
