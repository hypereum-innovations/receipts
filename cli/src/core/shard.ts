/**
 * Private shards and the public anchor log (receipt format 2).
 *
 * In format 2, each workspace has its own shard log. Each shard checkpoint
 * becomes an entry of one public anchor log per region and generation, and
 * the witnesses cosign only the anchor log.
 *
 * Origins:
 *   anchor log  <host>/log/<region>/<generation>       receipts.hivemindax.com/log/eu/1
 *   shard log   <anchor origin>/shard/<shard id>       receipts.hivemindax.com/log/eu/1/shard/<id>
 * The profile assigns each generation to one log key without reuse. A new
 * key starts a new generation (`.../log/eu/2`). The opaque shard id (16 to 64
 * lowercase letters and digits) must differ from the workspace id and name.
 * Parsing checks syntax only, without looking up key history or workspaces.
 *
 * Anchor entry: the shard checkpoint body exactly as the log signed it,
 * "<shard origin>\n<tree size>\n<base64 root>\n", without its signature lines.
 * Its leaf in the anchor tree is H(0x00 || body) (RFC 9162).
 */
import { canonicalizeJson } from './canonical-json.js';
import { COSE_LABEL, parseSign1 } from './cose.js';
import { COSE_ALG } from './keys.js';
import { leafHash } from './merkle.js';
import { decodeBase64Strict, parseTreeSizeStrict } from './strict.js';

export const RECEIPTS_LOG_HOST = 'receipts.hivemindax.com';
export const CONTENT_TYPE_KEY_EVENT = 'application/vnd.hivemind.receipts.key-event+json';
export const KEY_EVENT_PAYLOAD_TYPE = 'hivemind-receipts-key-event/v1';

const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const REGION_RE = /^[a-z]{2}[a-z0-9]{0,14}$/;
const GENERATION_RE = /^[1-9][0-9]{0,8}$/;
const SHARD_ID_RE = /^[a-z0-9]{16,64}$/;

export interface AnchorLogOrigin {
  kind: 'anchor';
  origin: string;
  host: string;
  region: string;
  generation: number;
}

export interface ShardLogOrigin {
  kind: 'shard';
  origin: string;
  anchor: AnchorLogOrigin;
  shardId: string;
}

export type LogOrigin = AnchorLogOrigin | ShardLogOrigin;

/** The origin of the public anchor log for one region and one generation of its log key. */
export function anchorOrigin(region: string, generation: number, host: string = RECEIPTS_LOG_HOST): string {
  const origin = `${host}/log/${region}/${generation}`;
  const parsed = parseLogOrigin(origin);
  if (parsed.kind !== 'anchor') throw new Error(`not an anchor origin: ${origin}`);
  return origin;
}

/** The origin of one private shard under an anchor log. */
export function shardOrigin(anchor: string, shardId: string): string {
  const origin = `${anchor}/shard/${shardId}`;
  const parsed = parseLogOrigin(origin);
  if (parsed.kind !== 'shard' || parsed.anchor.origin !== anchor) throw new Error(`not a shard origin: ${origin}`);
  return origin;
}

/** Returns a parsed anchor or shard origin, or throws an error naming the malformed part. */
export function parseLogOrigin(origin: string): LogOrigin {
  const parts = origin.split('/');
  if (parts.length !== 4 && parts.length !== 6) throw new Error(`log origin ${JSON.stringify(origin)} has ${parts.length} parts`);
  const [host, logWord, region, generation] = parts as [string, string, string, string];
  if (!HOST_RE.test(host)) throw new Error(`log origin host ${JSON.stringify(host)} is not a lowercase DNS name`);
  if (logWord !== 'log') throw new Error(`log origin ${JSON.stringify(origin)} does not continue with /log/`);
  if (!REGION_RE.test(region)) throw new Error(`log origin region ${JSON.stringify(region)} is not 2 to 16 lowercase letters and digits`);
  if (!GENERATION_RE.test(generation)) throw new Error(`log origin generation ${JSON.stringify(generation)} is not a positive decimal`);
  const anchor: AnchorLogOrigin = {
    kind: 'anchor',
    origin: `${host}/log/${region}/${generation}`,
    host,
    region,
    generation: Number(generation),
  };
  if (parts.length === 4) return anchor;
  const [, , , , shardWord, shardId] = parts as [string, string, string, string, string, string];
  if (shardWord !== 'shard') throw new Error(`log origin ${JSON.stringify(origin)} does not continue with /shard/`);
  if (!SHARD_ID_RE.test(shardId)) throw new Error(`shard id ${JSON.stringify(shardId)} is not 16 to 64 lowercase letters and digits`);
  return { kind: 'shard', origin, anchor, shardId };
}

/** True when `shard` is a shard origin directly under the anchor origin `anchor`. */
export function isShardOf(shard: string, anchor: string): boolean {
  try {
    const parsed = parseLogOrigin(shard);
    return parsed.kind === 'shard' && parsed.anchor.origin === anchor;
  } catch {
    return false;
  }
}

export interface AnchorEntry {
  /** The shard origin, first line of the shard checkpoint. */
  origin: string;
  treeSize: number;
  root: Buffer;
  /** The checkpoint body text, which is also the entry. */
  body: string;
  bytes: Buffer;
}

/**
 * Parses an anchor entry from valid UTF-8. It requires exactly the three checkpoint
 * lines each ending in a newline, a shard origin, a canonical tree size and a
 * canonical base64 root of 32 bytes. No extension lines.
 */
export function parseAnchorEntry(bytes: Uint8Array): AnchorEntry {
  let body: string;
  try {
    body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error('anchor entry is not valid UTF-8');
  }
  if (!body.endsWith('\n')) throw new Error('anchor entry does not end with a newline');
  const lines = body.slice(0, -1).split('\n');
  if (lines.length !== 3) throw new Error(`anchor entry has ${lines.length} lines, expected the 3 checkpoint lines`);
  const [origin, sizeText, rootText] = lines as [string, string, string];
  const parsedOrigin = parseLogOrigin(origin);
  if (parsedOrigin.kind !== 'shard') throw new Error(`anchor entry origin ${JSON.stringify(origin)} is not a shard origin`);
  const treeSize = parseTreeSizeStrict(sizeText, 'anchor entry tree size');
  const root = decodeBase64Strict(rootText, 'anchor entry root');
  if (root.length !== 32) throw new Error(`anchor entry root is ${root.length} bytes, expected 32`);
  return { origin, treeSize, root, body, bytes: Buffer.from(bytes) };
}

/**
 * The anchor entry for a signed shard checkpoint: its body, byte for byte,
 * without the signature lines. Refuses a checkpoint whose body does not parse
 * as an anchor entry.
 */
export function anchorEntryFromShardCheckpoint(checkpointText: string): Buffer {
  const sep = checkpointText.lastIndexOf('\n\n');
  if (sep < 0) throw new Error('shard checkpoint has no signature block');
  const body = checkpointText.slice(0, sep + 1);
  const bytes = Buffer.from(body, 'utf8');
  parseAnchorEntry(bytes);
  return bytes;
}

/** Leaf hash of an anchor entry in the anchor tree: H(0x00 || entry). */
export function anchorEntryLeafHash(entry: Uint8Array): Buffer {
  return leafHash(entry);
}

export type KeyEventRole = 'log' | 'issuer' | 'witness';

export interface KeyEventAnchorPayload {
  type: typeof KEY_EVENT_PAYLOAD_TYPE;
  event: 'activated' | 'revoked';
  anchor_origin: string;
  kid: string;
  role: KeyEventRole;
  region: string;
  effective_at: number;
  public_key?: string;
  valid_from?: number;
  valid_until?: number;
  issuer_id?: string;
  log_origin?: string;
  witness_name?: string;
  operator?: string;
  independent?: boolean;
  reason?: string;
}

export interface KeyEventAnchorEntry {
  signerKid: string;
  anchorOrigin: string;
  kid: string;
  effectiveAt: number;
  payload: KeyEventAnchorPayload;
  bytes: Buffer;
}

export type AnyAnchorEntry =
  | ({ kind: 'shard_checkpoint' } & AnchorEntry)
  | ({ kind: 'key_event' } & KeyEventAnchorEntry);

/**
 * True when an anchor log entry begins with CBOR tag 18 (`0xd2`), which marks
 * a tagged COSE_Sign1 key-event statement rather than a plain-text shard
 * checkpoint body.
 */
export function isKeyEventAnchorEntry(bytes: Uint8Array): boolean {
  return bytes.length > 0 && bytes[0] === 0xd2;
}

/**
 * Returns the parsed key-event statement from the public anchor log, a tagged
 * COSE_Sign1 (EdDSA, content type
 * `application/vnd.hivemind.receipts.key-event+json`, empty unprotected map)
 * over the canonical JSON `KeyEventAnchorPayload`.
 */
export function parseKeyEventAnchorEntry(bytes: Uint8Array): KeyEventAnchorEntry {
  if (!isKeyEventAnchorEntry(bytes)) {
    throw new Error('key-event anchor entry does not start with CBOR tag 18 (0xd2)');
  }
  const sign1 = parseSign1(bytes);
  if (sign1.alg !== COSE_ALG.EdDSA) {
    throw new Error(`key-event anchor entry alg ${String(sign1.alg)} is not EdDSA (-8)`);
  }
  const ct = sign1.protectedHeader.get(COSE_LABEL.contentType);
  if (ct !== CONTENT_TYPE_KEY_EVENT) {
    throw new Error(`key-event anchor entry content-type ${JSON.stringify(ct)} is not ${CONTENT_TYPE_KEY_EVENT}`);
  }
  if (!sign1.kid || sign1.kid.length === 0) {
    throw new Error('key-event anchor entry has no signer kid');
  }
  if (sign1.unprotected.size !== 0) {
    throw new Error('key-event anchor entry unprotected header is not empty');
  }
  if (!sign1.cwt) {
    throw new Error('key-event anchor entry has no CWT claims');
  }
  const anchorParsed = parseLogOrigin(sign1.cwt.iss);
  if (anchorParsed.kind !== 'anchor') {
    throw new Error(`key-event anchor entry iss ${JSON.stringify(sign1.cwt.iss)} is not an anchor origin`);
  }
  if (!Number.isSafeInteger(sign1.cwt.iat) || sign1.cwt.iat < 0) {
    throw new Error('key-event anchor entry CWT iat is not whole seconds since the epoch');
  }
  if (!sign1.payload) {
    throw new Error('key-event anchor entry has no payload');
  }
  let payloadText: string;
  try {
    payloadText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(sign1.payload);
  } catch {
    throw new Error('key-event anchor entry payload is not valid UTF-8');
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(payloadText);
  } catch {
    throw new Error('key-event anchor entry payload is not valid JSON');
  }
  if (typeof parsedJson !== 'object' || parsedJson === null || Array.isArray(parsedJson)) {
    throw new Error('key-event anchor entry payload is not a JSON object');
  }
  if (canonicalizeJson(parsedJson) !== payloadText) {
    throw new Error('key-event anchor entry payload is not canonical JSON');
  }
  const p = parsedJson as Record<string, unknown>;
  if (p['type'] !== KEY_EVENT_PAYLOAD_TYPE) {
    throw new Error(`key-event anchor entry payload type is not ${KEY_EVENT_PAYLOAD_TYPE}`);
  }
  if (p['event'] !== 'activated' && p['event'] !== 'revoked') {
    throw new Error(`key-event anchor entry event ${JSON.stringify(p['event'])} is not activated or revoked`);
  }
  if (p['anchor_origin'] !== sign1.cwt.iss) {
    throw new Error('key-event anchor entry anchor_origin does not match CWT iss');
  }
  if (typeof p['kid'] !== 'string' || p['kid'].length === 0 || p['kid'] !== sign1.cwt.sub) {
    throw new Error('key-event anchor entry kid does not match CWT sub');
  }
  if (p['role'] !== 'log' && p['role'] !== 'issuer' && p['role'] !== 'witness') {
    throw new Error(`key-event anchor entry role ${JSON.stringify(p['role'])} is not log, issuer or witness`);
  }
  if (p['region'] !== anchorParsed.region) {
    throw new Error('key-event anchor entry region does not match anchor_origin');
  }
  if (p['effective_at'] !== sign1.cwt.iat) {
    throw new Error('key-event anchor entry effective_at does not match CWT iat');
  }
  if (p['event'] === 'activated') {
    if (typeof p['public_key'] !== 'string' || p['public_key'].length === 0) {
      throw new Error('activated key-event anchor entry lacks public_key');
    }
    if (typeof p['valid_from'] !== 'number' || !Number.isSafeInteger(p['valid_from']) || p['valid_from'] < 0) {
      throw new Error('activated key-event anchor entry lacks valid_from');
    }
  } else {
    if (typeof p['reason'] !== 'string' || p['reason'].length === 0) {
      throw new Error('revoked key-event anchor entry lacks reason');
    }
  }
  return {
    signerKid: sign1.kid,
    anchorOrigin: sign1.cwt.iss,
    kid: sign1.cwt.sub,
    effectiveAt: sign1.cwt.iat,
    payload: p as unknown as KeyEventAnchorPayload,
    bytes: Buffer.from(bytes),
  };
}

/**
 * Returns the parsed anchor log entry, a key-event statement when it begins with `0xd2`
 * (CBOR tag 18), or a shard checkpoint body otherwise.
 */
export function parseAnyAnchorEntry(bytes: Uint8Array): AnyAnchorEntry {
  if (isKeyEventAnchorEntry(bytes)) {
    return { kind: 'key_event', ...parseKeyEventAnchorEntry(bytes) };
  }
  return { kind: 'shard_checkpoint', ...parseAnchorEntry(bytes) };
}
