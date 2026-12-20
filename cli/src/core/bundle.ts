/**
 * The receipt bundle, `.hvr` format 2, carries evidence for one action in a
 * deterministic CBOR map. An offline verifier also needs its own trust roots.
 *
 *   "v"                  2
 *   "statement"          bstr  the transparent statement: the signed statement
 *                              with its receipts in the unprotected header (394)
 *   "shard_checkpoint"   tstr  the shard log's signed checkpoint at the
 *                              receipt's tree size (C2SP signed note)
 *   "anchor_inclusion"   [tree_size, leaf_index, [* bstr]]  inclusion of the
 *                              shard checkpoint body in the anchor log (empty path for a singleton tree)
 *   "anchor_checkpoint"  tstr  the anchor log's checkpoint with its witness
 *                              cosignatures
 *   "anchor_consistency" [+ [tstr, [first_size, second_size, [* bstr]]]]
 *                              optional: newer anchor checkpoints, each with
 *                              the RFC 9162 consistency proof from the one before
 *   "timestamp_token"    bstr  optional: an RFC 3161 token whose message
 *                              imprint is SHA-256 over the anchor checkpoint body
 *   "counterparty_confirmation" bstr  optional bilateral confirmation JSON
 *
 * Only "v" and "statement" are required by the codec. A bundle without its
 * shard checkpoint or anchor parts still decodes, so a verifier can say what
 * is missing instead of refusing the file. A format 1 `.hvr` is the bare
 * transparent statement (a tagged COSE_Sign1); `decodeBundleAnyFormat` reads both.
 */
import { CborTag, cborDecode, cborEncode } from './cbor.js';
import type { ConsistencyProof, InclusionProof } from './merkle.js';

export const BUNDLE_FORMAT = 2;
export const BUNDLE_MEDIA_TYPE = 'application/vnd.hivemind.receipt-bundle+cbor';

export interface AnchorConsistencyStep {
  /** A newer anchor checkpoint, with its cosignatures. */
  checkpoint: string;
  /** RFC 9162 consistency proof from the previous anchor checkpoint to this one. */
  proof: ConsistencyProof;
}

export interface ReceiptBundle {
  statement: Buffer;
  shardCheckpoint: string | null;
  anchorInclusion: InclusionProof | null;
  anchorCheckpoint: string | null;
  anchorConsistency: AnchorConsistencyStep[];
  timestampToken: Buffer | null;
  /** Optional bilateral counterparty confirmation JSON bytes (COSE_Sign1 or RFC 9421). */
  counterpartyConfirmation?: Buffer | null | undefined;
}

const KEYS = [
  'v',
  'statement',
  'shard_checkpoint',
  'anchor_inclusion',
  'anchor_checkpoint',
  'anchor_consistency',
  'timestamp_token',
  'counterparty_confirmation',
] as const;

function hashList(hashes: readonly Buffer[]): Buffer[] {
  return hashes.map((h) => {
    if (h.length !== 32) throw new Error('bundle proof hash is not 32 bytes');
    return Buffer.from(h);
  });
}

export function encodeBundle(b: ReceiptBundle): Buffer {
  const m = new Map<string, unknown>([
    ['v', BUNDLE_FORMAT],
    ['statement', Buffer.from(b.statement)],
  ]);
  if (b.shardCheckpoint !== null) m.set('shard_checkpoint', b.shardCheckpoint);
  if (b.anchorInclusion !== null) {
    m.set('anchor_inclusion', [b.anchorInclusion.treeSize, b.anchorInclusion.leafIndex, hashList(b.anchorInclusion.hashes)]);
  }
  if (b.anchorCheckpoint !== null) m.set('anchor_checkpoint', b.anchorCheckpoint);
  if (b.anchorConsistency.length > 0) {
    m.set(
      'anchor_consistency',
      b.anchorConsistency.map((s) => [s.checkpoint, [s.proof.firstSize, s.proof.secondSize, hashList(s.proof.hashes)]]),
    );
  }
  if (b.timestampToken !== null) m.set('timestamp_token', Buffer.from(b.timestampToken));
  if (b.counterpartyConfirmation !== undefined && b.counterpartyConfirmation !== null) {
    m.set('counterparty_confirmation', Buffer.from(b.counterpartyConfirmation));
  }
  return cborEncode(m);
}

function uint(v: unknown, what: string): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new Error(`bundle ${what} is not an unsigned integer`);
  return v;
}

function bytesList(v: unknown, what: string): Buffer[] {
  if (!Array.isArray(v)) throw new Error(`bundle ${what} is not an array of hashes`);
  return v.map((h) => {
    if (!(h instanceof Uint8Array) || h.length !== 32) throw new Error(`bundle ${what} holds a value that is not a 32-byte hash`);
    return Buffer.from(h);
  });
}

function text(v: unknown, what: string): string {
  if (typeof v !== 'string' || v.length === 0) throw new Error(`bundle ${what} is not a non-empty text string`);
  return v;
}

/** Decodes a format 2 bundle, accepting only known keys and checking each value against its declared type. */
export function decodeBundle(bytes: Uint8Array): ReceiptBundle {
  const m = cborDecode(bytes);
  if (!(m instanceof Map)) throw new Error('bundle is not a CBOR map');
  for (const k of m.keys()) {
    if (typeof k !== 'string' || !(KEYS as readonly string[]).includes(k)) throw new Error(`bundle carries unknown key ${String(k)}`);
  }
  if (m.get('v') !== BUNDLE_FORMAT) throw new Error(`bundle format ${String(m.get('v'))} is not ${BUNDLE_FORMAT}`);
  const statement = m.get('statement');
  if (!(statement instanceof Uint8Array) || statement.length === 0) throw new Error('bundle lacks the statement');
  const shard = m.has('shard_checkpoint') ? text(m.get('shard_checkpoint'), 'shard_checkpoint') : null;
  let anchorInclusion: InclusionProof | null = null;
  if (m.has('anchor_inclusion')) {
    const a = m.get('anchor_inclusion');
    if (!Array.isArray(a) || a.length !== 3) throw new Error('bundle anchor_inclusion is not [tree_size, leaf_index, path]');
    const treeSize = uint(a[0], 'anchor tree size');
    const leafIndex = uint(a[1], 'anchor leaf index');
    if (treeSize < 1 || leafIndex >= treeSize) throw new Error('bundle anchor leaf index is not below its tree size');
    anchorInclusion = { treeSize, leafIndex, hashes: bytesList(a[2], 'anchor inclusion path') };
  }
  const anchorCheckpoint = m.has('anchor_checkpoint') ? text(m.get('anchor_checkpoint'), 'anchor_checkpoint') : null;
  const anchorConsistency: AnchorConsistencyStep[] = [];
  if (m.has('anchor_consistency')) {
    const steps = m.get('anchor_consistency');
    if (!Array.isArray(steps) || steps.length === 0) throw new Error('bundle anchor_consistency is not a non-empty array');
    for (const s of steps) {
      if (!Array.isArray(s) || s.length !== 2) throw new Error('bundle anchor_consistency step is not [checkpoint, proof]');
      const p = s[1];
      if (!Array.isArray(p) || p.length !== 3) throw new Error('bundle consistency proof is not [first_size, second_size, path]');
      anchorConsistency.push({
        checkpoint: text(s[0], 'anchor_consistency checkpoint'),
        proof: {
          firstSize: uint(p[0], 'consistency first size'),
          secondSize: uint(p[1], 'consistency second size'),
          hashes: bytesList(p[2], 'consistency path'),
        },
      });
    }
  }
  let timestampToken: Buffer | null = null;
  if (m.has('timestamp_token')) {
    const t = m.get('timestamp_token');
    if (!(t instanceof Uint8Array) || t.length === 0) throw new Error('bundle timestamp_token is not a byte string');
    timestampToken = Buffer.from(t);
  }
  let counterpartyConfirmation: Buffer | null = null;
  if (m.has('counterparty_confirmation')) {
    const c = m.get('counterparty_confirmation');
    if (!(c instanceof Uint8Array) || c.length === 0) throw new Error('bundle counterparty_confirmation is not a byte string');
    counterpartyConfirmation = Buffer.from(c);
  }
  return {
    statement: Buffer.from(statement),
    shardCheckpoint: shard,
    anchorInclusion,
    anchorCheckpoint,
    anchorConsistency,
    timestampToken,
    ...(counterpartyConfirmation !== null ? { counterpartyConfirmation } : {}),
  };
}

/**
 * The version a bundle declares when it is a CBOR map whose `v` is a whole
 * number above this format's: a newer bundle this verifier cannot read, which
 * is unsupported rather than broken. Null for anything else.
 */
export function newerBundleVersion(bytes: Uint8Array): number | null {
  let m: unknown;
  try {
    m = cborDecode(bytes);
  } catch {
    return null;
  }
  if (!(m instanceof Map)) return null;
  const v = m.get('v');
  return typeof v === 'number' && Number.isSafeInteger(v) && v > BUNDLE_FORMAT ? v : null;
}

/**
 * Returns the format and bundle for a `.hvr` file. Format 1 is a bare COSE_Sign1 (tagged,
 * or the untagged array the statement parser also reads). Format 2 is a CBOR map.
 */
export function decodeBundleAnyFormat(bytes: Uint8Array): { format: 1 | 2; bundle: ReceiptBundle } {
  const top = cborDecode(bytes);
  if (top instanceof CborTag || Array.isArray(top)) {
    if (top instanceof CborTag && top.tag !== 18) throw new Error(`.hvr format 1 must be a COSE_Sign1 (tag 18), got tag ${top.tag}`);
    return {
      format: 1,
      bundle: {
        statement: Buffer.from(bytes),
        shardCheckpoint: null,
        anchorInclusion: null,
        anchorCheckpoint: null,
        anchorConsistency: [],
        timestampToken: null,
      },
    };
  }
  return { format: 2, bundle: decodeBundle(bytes) };
}

/** JSON view for vectors and the Rust and WASM verifiers. Bytes use base64url. This view omits counterparty confirmations. */
export interface ReceiptBundleJson {
  v: 2;
  statement: string;
  shard_checkpoint?: string;
  anchor_inclusion?: { tree_size: number; leaf_index: number; hashes: string[] };
  anchor_checkpoint?: string;
  anchor_consistency?: Array<{ checkpoint: string; proof: { first_size: number; second_size: number; hashes: string[] } }>;
  timestamp_token?: string;
}

const b64u = (b: Buffer) => b.toString('base64url');

export function bundleToJson(b: ReceiptBundle): ReceiptBundleJson {
  return {
    v: 2,
    statement: b64u(b.statement),
    ...(b.shardCheckpoint !== null ? { shard_checkpoint: b.shardCheckpoint } : {}),
    ...(b.anchorInclusion !== null
      ? {
          anchor_inclusion: {
            tree_size: b.anchorInclusion.treeSize,
            leaf_index: b.anchorInclusion.leafIndex,
            hashes: b.anchorInclusion.hashes.map(b64u),
          },
        }
      : {}),
    ...(b.anchorCheckpoint !== null ? { anchor_checkpoint: b.anchorCheckpoint } : {}),
    ...(b.anchorConsistency.length > 0
      ? {
          anchor_consistency: b.anchorConsistency.map((s) => ({
            checkpoint: s.checkpoint,
            proof: { first_size: s.proof.firstSize, second_size: s.proof.secondSize, hashes: s.proof.hashes.map(b64u) },
          })),
        }
      : {}),
    ...(b.timestampToken !== null ? { timestamp_token: b64u(b.timestampToken) } : {}),
  };
}

/** Converts the JSON view back to a bundle through the CBOR codec so both views check their shared fields alike. */
export function bundleFromJson(j: ReceiptBundleJson): ReceiptBundle {
  const fromB64u = (s: string) => Buffer.from(s, 'base64url');
  const bundle: ReceiptBundle = {
    statement: fromB64u(j.statement),
    shardCheckpoint: j.shard_checkpoint ?? null,
    anchorInclusion: j.anchor_inclusion
      ? {
          treeSize: j.anchor_inclusion.tree_size,
          leafIndex: j.anchor_inclusion.leaf_index,
          hashes: j.anchor_inclusion.hashes.map(fromB64u),
        }
      : null,
    anchorCheckpoint: j.anchor_checkpoint ?? null,
    anchorConsistency: (j.anchor_consistency ?? []).map((s) => ({
      checkpoint: s.checkpoint,
      proof: { firstSize: s.proof.first_size, secondSize: s.proof.second_size, hashes: s.proof.hashes.map(fromB64u) },
    })),
    timestampToken: j.timestamp_token !== undefined ? fromB64u(j.timestamp_token) : null,
  };
  return decodeBundle(encodeBundle(bundle));
}
