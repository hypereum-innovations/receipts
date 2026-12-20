/**
 * C2SP tlog-checkpoint + signed notes + tlog-cosignature + tlog-policy.
 * Checkpoint body: "<origin>\n<treeSize>\n<base64 root>\n". Signatures ride
 * after a blank line as "— <name> <base64>" lines; the key id is the first
 * four bytes of SHA-256(name || 0x0A || keyType || publicKey).
 *
 * Checkpoint key algorithms and note verifier keyType bytes from this profile.
 *  - `NOTE_KEY_ED25519 = 0x01`: Ed25519 (`COSE_ALG.EdDSA`), 32-byte raw public key
 *    (e.g. HSM, AWS KMS `ED25519_SHA_512` or a local development key).
 *  - `NOTE_KEY_ECDSA_P256 = 0x02`: ECDSA P-256 (`COSE_ALG.ES256`), 65-byte ANSI X9.62
 *    uncompressed point `0x04 || x(32) || y(32)`, signed over SHA-256. Local keys support
 *    P-256. The AWS KMS signer here accepts only Ed25519 and refuses `ECDSA_SHA_256`.
 *  - `NOTE_KEY_COSIGNATURE = 0x04`: Witness cosignature (v1), timestamp(8 bytes,
 *    big-endian, seconds) || Ed25519 signature over "cosignature/v1\ntime <ts>\n" || checkpointBody.
 *    The type is "timestamped Ed25519 checkpoint cosignatures" (c2sp.org/signed-note): a
 *    P-256 key under it is refused.
 *  - `NOTE_KEY_MLDSA = 0x05`: ML-DSA checkpoint countersignatures in this profile.
 *    This module has no verification branch for them. A relying party needs a separate ML-DSA verifier.
 *
 * `noteVerifierForSigner(name, signer)` emits a verifier string whose `keyType`
 * and `publicKeyRaw` match the signer's algorithm (`0x01` for Ed25519, `0x02` for P-256).
 *
 * Decoding is strict (c2sp.org/signed-note, tlog-checkpoint): the note is valid
 * UTF-8. Among controls below U+0020 only newline is allowed. Its text ends at the last
 * empty line; key names hold no Unicode space and no plus sign; base64 is the
 * standard alphabet with padding in its one canonical form; the tree size is an
 * ASCII decimal with no leading zero; a checkpoint has at least three lines and
 * none of them is empty. Anything else is refused, never repaired.
 */
import { createPublicKey, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { COSE_ALG, sha256, type ReceiptSigner } from './keys.js';
import { assertSignedNoteText, decodeBase64Strict, isSignedNoteKeyName, parseTreeSizeStrict } from './strict.js';

export const NOTE_KEY_ED25519 = 0x01;
export const NOTE_KEY_ECDSA_P256 = 0x02;
export const NOTE_KEY_COSIGNATURE = 0x04;
export const NOTE_KEY_MLDSA = 0x05;

export function noteKeyId(name: string, keyType: number, publicKeyRaw: Buffer): Buffer {
  return sha256(
    Buffer.concat([Buffer.from(name, 'utf8'), Buffer.from([0x0a, keyType]), publicKeyRaw]),
  ).subarray(0, 4);
}

export function ed25519RawPublic(key: KeyObject): Buffer {
  const jwk = key.export({ format: 'jwk' }) as { x?: string };
  if (!jwk.x) throw new Error('not an Ed25519 key');
  return Buffer.from(jwk.x, 'base64url');
}

export function ed25519FromRaw(raw: Buffer): KeyObject {
  return createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') },
  });
}

/** Exports a P-256 public key as a 65-byte uncompressed ANSI X9.62 point (`0x04 || x(32) || y(32)`). */
export function p256RawPublic(key: KeyObject): Buffer {
  const jwk = key.export({ format: 'jwk' }) as { kty?: string; crv?: string; x?: string; y?: string };
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
    throw new Error('not a P-256 EC key');
  }
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  if (x.length !== 32 || y.length !== 32) {
    throw new Error('invalid P-256 coordinate length');
  }
  return Buffer.concat([Buffer.from([0x04]), x, y]);
}

/** Reconstructs a P-256 `KeyObject` from a 65-byte uncompressed ANSI X9.62 point (`0x04 || x || y`). */
export function p256FromRaw(raw: Buffer): KeyObject {
  if (raw.length !== 65 || raw[0] !== 0x04) {
    throw new Error('invalid uncompressed P-256 public key (expected 65 bytes 0x04||x||y)');
  }
  const x = raw.subarray(1, 33).toString('base64url');
  const y = raw.subarray(33, 65).toString('base64url');
  return createPublicKey({
    format: 'jwk',
    key: { kty: 'EC', crv: 'P-256', x, y },
  });
}

/** Note verifier string: "<name>+<8-hex keyid>+<base64 keyType||rawKey>". */
export function noteVerifierString(name: string, keyType: number, publicKeyRaw: Buffer): string {
  const id = noteKeyId(name, keyType, publicKeyRaw).toString('hex');
  const key = Buffer.concat([Buffer.from([keyType]), publicKeyRaw]).toString('base64');
  return `${name}+${id}+${key}`;
}

/**
 * Returns a note verifier string matching `signer.alg` (`0x01` for Ed25519, `0x02` for ECDSA P-256,
 * or `0x04` when `role === 'witness'`).
 */
export function noteVerifierForSigner(
  name: string,
  signer: ReceiptSigner,
  role: 'log' | 'witness' = 'log',
): string {
  if (role === 'witness') {
    if (signer.alg !== COSE_ALG.EdDSA) throw new Error('a witness cosignature key (type 0x04) is Ed25519 only');
    return noteVerifierString(name, NOTE_KEY_COSIGNATURE, ed25519RawPublic(signer.publicKeyObject()));
  }
  if (signer.alg === COSE_ALG.EdDSA) {
    return noteVerifierString(name, NOTE_KEY_ED25519, ed25519RawPublic(signer.publicKeyObject()));
  }
  if (signer.alg === COSE_ALG.ES256) {
    return noteVerifierString(name, NOTE_KEY_ECDSA_P256, p256RawPublic(signer.publicKeyObject()));
  }
  throw new Error(`unsupported checkpoint signer algorithm: ${signer.alg}`);
}

/** The key types whose public key is a raw 32-byte Ed25519 key. */
const ED25519_NOTE_KEY_TYPES: readonly number[] = [NOTE_KEY_ED25519, NOTE_KEY_COSIGNATURE];

export function parseNoteVerifierString(s: string): { name: string; keyId: Buffer; keyType: number; publicKeyRaw: Buffer } {
  // The base64 key may itself contain '+', so split on the first two '+' only.
  const first = s.indexOf('+');
  const second = first < 0 ? -1 : s.indexOf('+', first + 1);
  if (first <= 0 || second < 0) throw new Error('bad note verifier string');
  const name = s.slice(0, first);
  const idHex = s.slice(first + 1, second);
  if (!isSignedNoteKeyName(name)) throw new Error('note verifier: the key name holds a Unicode space or is empty');
  if (!/^[0-9a-fA-F]{8}$/.test(idHex)) throw new Error('note verifier: the key id is not 8 hex digits');
  const keyBytes = decodeBase64Strict(s.slice(second + 1), 'note verifier key');
  if (keyBytes.length < 2) throw new Error('note verifier: no key after the type byte');
  const keyType = keyBytes[0]!;
  const publicKeyRaw = keyBytes.subarray(1);
  if (ED25519_NOTE_KEY_TYPES.includes(keyType) && publicKeyRaw.length !== 32) {
    throw new Error(`note verifier: key type 0x0${keyType.toString(16)} takes a 32-byte Ed25519 key, not ${publicKeyRaw.length} bytes`);
  }
  return { name, keyId: Buffer.from(idHex, 'hex'), keyType, publicKeyRaw };
}

export interface Checkpoint {
  origin: string;
  treeSize: number;
  root: Buffer;
  body: string;
}

export function checkpointBody(origin: string, treeSize: number, root: Buffer): string {
  return `${origin}\n${treeSize}\n${root.toString('base64')}\n`;
}

export function parseCheckpoint(text: string): { checkpoint: Checkpoint; note: SignedNote } {
  const note = parseSignedNote(text);
  // The origin, the tree size, the root hash, then extension lines: at least three lines, none of them empty.
  const lines = note.body.slice(0, -1).split('\n');
  if (lines.length < 3) throw new Error('checkpoint body too short');
  if (lines.some((line) => line.length === 0)) throw new Error('checkpoint body holds an empty line');
  const treeSize = parseTreeSizeStrict(lines[1]!, 'checkpoint tree size');
  const root = decodeBase64Strict(lines[2]!, 'checkpoint root hash');
  if (root.length !== 32) throw new Error('bad checkpoint root length');
  return {
    checkpoint: { origin: lines[0]!, treeSize, root, body: note.body },
    note,
  };
}

export interface NoteSignature {
  name: string;
  keyId: Buffer;
  signature: Buffer; // Ed25519 or P-256 signature for log keys, ts||sig for cosignatures
}

export interface SignedNote {
  body: string;
  signatures: NoteSignature[];
  text: string;
}

export function parseSignedNote(text: string): SignedNote {
  assertSignedNoteText(text);
  // The text may itself hold empty lines: it ends at the last one, and the signature lines follow.
  const sep = text.lastIndexOf('\n\n');
  if (sep < 0) throw new Error('signed note has no signature block');
  const body = text.slice(0, sep + 1);
  const sigBlock = text.slice(sep + 2);
  if (!sigBlock.endsWith('\n')) throw new Error('signed note: the signature lines must end with a newline');
  const signatures: NoteSignature[] = [];
  for (const line of sigBlock.slice(0, -1).split('\n')) {
    if (!line.startsWith('— ')) throw new Error('bad signature line');
    const rest = line.slice(2);
    const sp = rest.indexOf(' ');
    if (sp < 0) throw new Error('bad signature line');
    const name = rest.slice(0, sp);
    if (!isSignedNoteKeyName(name)) throw new Error('signature line: the key name holds a Unicode space or is empty');
    const raw = decodeBase64Strict(rest.slice(sp + 1), 'signature line');
    if (raw.length < 5) throw new Error('signature too short');
    signatures.push({ name, keyId: raw.subarray(0, 4), signature: raw.subarray(4) });
  }
  return { body, signatures, text };
}

function sigLine(name: string, keyId: Buffer, sig: Buffer): string {
  return `— ${name} ${Buffer.concat([keyId, sig]).toString('base64')}\n`;
}

/**
 * Returns the checkpoint body signed by the log with Ed25519 (`NOTE_KEY_ED25519 = 0x01`)
 * or ECDSA P-256 (`NOTE_KEY_ECDSA_P256 = 0x02`).
 */
export async function signCheckpoint(
  origin: string,
  treeSize: number,
  root: Buffer,
  logSigner: ReceiptSigner,
  logName = origin,
): Promise<string> {
  const body = checkpointBody(origin, treeSize, root);
  const isEs256 = logSigner.alg === COSE_ALG.ES256;
  const raw = isEs256
    ? p256RawPublic(logSigner.publicKeyObject())
    : ed25519RawPublic(logSigner.publicKeyObject());
  const keyType = isEs256 ? NOTE_KEY_ECDSA_P256 : NOTE_KEY_ED25519;
  const keyId = noteKeyId(logName, keyType, raw);
  const sig = await logSigner.sign(Buffer.from(body, 'utf8'));
  return `${body}\n${sigLine(logName, keyId, sig)}`;
}

/** Appends a cosignature. The witness must first check consistency with the last tree it saw. */
export async function cosignCheckpoint(
  checkpointText: string,
  witnessSigner: ReceiptSigner,
  witnessName: string,
  timestampSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  if (witnessSigner.alg !== COSE_ALG.EdDSA) throw new Error('a witness cosignature (type 0x04) is Ed25519 only');
  const { checkpoint } = parseCheckpoint(checkpointText);
  const ts = Buffer.alloc(8);
  ts.writeBigUInt64BE(BigInt(timestampSeconds));
  const msg = Buffer.from(`cosignature/v1\ntime ${timestampSeconds}\n${checkpoint.body}`, 'utf8');
  const sig = await witnessSigner.sign(msg);
  const raw = ed25519RawPublic(witnessSigner.publicKeyObject());
  const keyId = noteKeyId(witnessName, NOTE_KEY_COSIGNATURE, raw);
  const line = sigLine(witnessName, keyId, Buffer.concat([ts, sig]));
  return checkpointText.endsWith('\n') ? checkpointText + line : `${checkpointText}\n${line}`;
}

export interface CosignatureResult {
  name: string;
  timestamp: number;
  valid: boolean;
}

function verifyP256Sig(key: KeyObject, msg: Buffer, sig: Buffer): boolean {
  if (sig.length === 64) {
    return cryptoVerify('sha256', msg, { key, dsaEncoding: 'ieee-p1363' }, sig);
  }
  return cryptoVerify('sha256', msg, key, sig);
}

export function verifyCheckpointSignatures(
  text: string,
  verifiers: string[], // note verifier strings (log + witnesses)
): { checkpoint: Checkpoint; logValid: boolean; logSignerKeyIds: string[]; cosignatures: CosignatureResult[] } {
  const { checkpoint, note } = parseCheckpoint(text);
  const parsed = verifiers.map(parseNoteVerifierString);
  let logValid = false;
  const logSignerKeyIds: string[] = [];
  const cosignatures: CosignatureResult[] = [];
  for (const sig of note.signatures) {
    const v = parsed.find((p) => p.name === sig.name && p.keyId.equals(sig.keyId));
    if (!v) continue;
    const rawPub = Buffer.from(v.publicKeyRaw);
    if (v.keyType === NOTE_KEY_ED25519) {
      // Matching both names to checkpoint.origin prevents cross-log origin confusion.
      if (v.name !== checkpoint.origin || sig.name !== checkpoint.origin) continue;
      const key = ed25519FromRaw(rawPub);
      if (cryptoVerify(null, Buffer.from(checkpoint.body), key, sig.signature)) {
        logValid = true;
        const hexId = sig.keyId.toString('hex');
        if (!logSignerKeyIds.includes(hexId)) logSignerKeyIds.push(hexId);
      }
    } else if (v.keyType === NOTE_KEY_ECDSA_P256) {
      // Matching both names to checkpoint.origin prevents cross-log origin confusion.
      if (v.name !== checkpoint.origin || sig.name !== checkpoint.origin) continue;
      const key = p256FromRaw(rawPub);
      if (verifyP256Sig(key, Buffer.from(checkpoint.body), sig.signature)) {
        logValid = true;
        const hexId = sig.keyId.toString('hex');
        if (!logSignerKeyIds.includes(hexId)) logSignerKeyIds.push(hexId);
      }
    } else if (v.keyType === NOTE_KEY_COSIGNATURE) {
      // Timestamped Ed25519 only: the timestamp (8 bytes) and a 64-byte signature, under a 32-byte key.
      if (sig.signature.length !== 72) {
        cosignatures.push({ name: sig.name, timestamp: 0, valid: false });
        continue;
      }
      const ts = sig.signature.readBigUInt64BE(0);
      const msg = Buffer.from(`cosignature/v1\ntime ${ts}\n${checkpoint.body}`, 'utf8');
      const valid = cryptoVerify(null, msg, ed25519FromRaw(rawPub), sig.signature.subarray(8));
      cosignatures.push({
        name: sig.name,
        timestamp: Number(ts),
        valid,
      });
    }
  }
  return { checkpoint, logValid, logSignerKeyIds, cosignatures };
}

/** C2SP tlog-policy, Hivemind form: named witnesses + a k-of-n quorum line. */
export interface WitnessPolicy {
  quorum: number;
  witnesses: Array<{ name: string; verifier: string }>;
}

export function parseWitnessPolicy(text: string): WitnessPolicy {
  const witnesses: WitnessPolicy['witnesses'] = [];
  let quorum = 0;
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    if (t.startsWith('quorum ')) quorum = Number(t.slice(7));
    else if (t.startsWith('witness ')) {
      const verifier = t.slice(8).trim();
      witnesses.push({ name: parseNoteVerifierString(verifier).name, verifier });
    } else throw new Error(`bad witness policy line: ${t}`);
  }
  if (quorum < 1 || quorum > witnesses.length) throw new Error('witness quorum out of range');
  return { quorum, witnesses };
}

export function formatWitnessPolicy(p: WitnessPolicy): string {
  return [
    '# C2SP tlog-policy (Hivemind encoding): quorum of named witnesses',
    `quorum ${p.quorum}`,
    ...p.witnesses.map((w) => `witness ${w.verifier}`),
    '',
  ].join('\n');
}

export function quorumSatisfied(policy: WitnessPolicy, validNames: readonly string[]): boolean {
  const known = new Set(policy.witnesses.map((w) => w.name));
  const counted = new Set(validNames.filter((n) => known.has(n)));
  return counted.size >= policy.quorum;
}
