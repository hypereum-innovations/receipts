/**
 * RFC 3161 time-stamping. Includes a DER request builder, an HTTP client for
 * external TSAs, and a local TSA producing CMS tokens for tests and self-hosting.
 * Token verification checks the following properties without determining whether
 * the TSA is qualified.
 *  - A non-empty trusted TSA root/certificate store. Embedded certificates alone do not establish trust.
 *  - SHA-2 digests only (SHA-1 is explicitly forbidden with `sha1_forbidden`),
 *  - SignerInfo.sid binding (IssuerAndSerialNumber or SubjectKeyIdentifier matches leaf cert),
 *  - SignerInfo.signatureAlgorithm consistency with digestAlgorithm and public key type (RSA or ECDSA),
 *  - RFC 5652 Section 5.3 signedAttrs, when present (mandatory messageDigest + contentType = id-ct-TSTInfo, each once),
 *  - RFC 3161 Section 2.3 id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8) on the TSA leaf certificate,
 *  - certificate validity window (`notBefore <= genTime <= notAfter`),
 *  - multi-hop X.509 chain verification (leaf -> intermediate(s) -> trusted root) with CA constraints,
 *  - distinct modes for a pre-hashed digest imprint and raw message input.
 */
import {
  createHash,
  createSign,
  createVerify,
  randomBytes,
  X509Certificate,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
} from 'node:crypto';
import {
  der,
  derExplicit,
  derGeneralizedTime,
  derInt,
  derNull,
  derOctetString,
  derOid,
  derSeq,
  derSet,
  oidToString,
  parseDer,
  parseGeneralizedTime,
  type DerNode,
} from './asn1.js';
import { sha256 } from './keys.js';

const OID_SHA1 = '1.3.14.3.2.26';
const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const OID_SHA512 = '2.16.840.1.101.3.4.2.3';
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
export const OID_TSTINFO = '1.2.840.113549.1.9.16.1.4';
const OID_TSTINFO_PKCS9 = '1.2.840.113549.1.9.16.1.4';
const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_CONTENT_TYPE_ATTR = '1.2.840.113549.1.9.3';
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_RSA_SHA1 = '1.2.840.113549.1.1.5';
const OID_RSA_SHA256 = '1.2.840.113549.1.1.11';
const OID_RSA_SHA384 = '1.2.840.113549.1.1.12';
const OID_RSA_SHA512 = '1.2.840.113549.1.1.13';
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const OID_ECDSA_SHA1 = '1.2.840.10045.4.3.1';
const OID_ECDSA_SHA256 = '1.2.840.10045.4.3.2';
const OID_ECDSA_SHA384 = '1.2.840.10045.4.3.3';
const OID_ECDSA_SHA512 = '1.2.840.10045.4.3.4';
const OID_EXT_SKI = '2.5.29.14';
const OID_EXT_KEY_USAGE = '2.5.29.15';
const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_EXT_EKU = '2.5.29.37';
const OID_EKU_TIMESTAMPING = '1.3.6.1.5.5.7.3.8';
const MAX_CHAIN_DEPTH = 8;

const SHA1_OIDS = new Set([OID_SHA1, OID_RSA_SHA1, OID_ECDSA_SHA1]);

function assertNotSha1(oid: string, context: string): void {
  if (SHA1_OIDS.has(oid)) {
    throw new Error(`sha1_forbidden: SHA-1 OID ${oid} is forbidden in RFC 3161 (${context})`);
  }
}

function digestByOid(oid: string, data: Uint8Array): Buffer {
  assertNotSha1(oid, 'digest');
  switch (oid) {
    case OID_SHA256:
      return sha256(data);
    case OID_SHA384:
      return createHash('sha384').update(data).digest();
    case OID_SHA512:
      return createHash('sha512').update(data).digest();
    default:
      throw new Error(`RFC3161: unsupported digest algorithm OID ${oid}`);
  }
}

function expectedDigestLength(oid: string): number {
  assertNotSha1(oid, 'messageImprint');
  switch (oid) {
    case OID_SHA256:
      return 32;
    case OID_SHA384:
      return 48;
    case OID_SHA512:
      return 64;
    default:
      throw new Error(`RFC3161: unsupported digest algorithm OID ${oid}`);
  }
}

function hashNameByDigestOid(oid: string): 'sha256' | 'sha384' | 'sha512' {
  assertNotSha1(oid, 'signature digest');
  switch (oid) {
    case OID_SHA256:
      return 'sha256';
    case OID_SHA384:
      return 'sha384';
    case OID_SHA512:
      return 'sha512';
    default:
      throw new Error(`RFC3161: unsupported signature digest algorithm OID ${oid}`);
  }
}

function validateSignatureAlgorithm(sigAlgOid: string, digestAlgOid: string, keyType: string | undefined): void {
  assertNotSha1(sigAlgOid, 'SignerInfo.signatureAlgorithm');
  assertNotSha1(digestAlgOid, 'SignerInfo.digestAlgorithm');
  switch (sigAlgOid) {
    case OID_RSA_ENCRYPTION:
      if (keyType !== 'rsa') throw new Error(`RFC3161: RSA signatureAlgorithm does not match ${String(keyType)} key`);
      return;
    case OID_RSA_SHA256:
      if (keyType !== 'rsa' || digestAlgOid !== OID_SHA256) {
        throw new Error('RFC3161: sha256WithRSAEncryption mismatch with key type or digestAlgorithm');
      }
      return;
    case OID_RSA_SHA384:
      if (keyType !== 'rsa' || digestAlgOid !== OID_SHA384) {
        throw new Error('RFC3161: sha384WithRSAEncryption mismatch with key type or digestAlgorithm');
      }
      return;
    case OID_RSA_SHA512:
      if (keyType !== 'rsa' || digestAlgOid !== OID_SHA512) {
        throw new Error('RFC3161: sha512WithRSAEncryption mismatch with key type or digestAlgorithm');
      }
      return;
    case OID_EC_PUBLIC_KEY:
      if (keyType !== 'ec') throw new Error(`RFC3161: EC signatureAlgorithm does not match ${String(keyType)} key`);
      return;
    case OID_ECDSA_SHA256:
      if (keyType !== 'ec' || digestAlgOid !== OID_SHA256) {
        throw new Error('RFC3161: ecdsa-with-SHA256 mismatch with key type or digestAlgorithm');
      }
      return;
    case OID_ECDSA_SHA384:
      if (keyType !== 'ec' || digestAlgOid !== OID_SHA384) {
        throw new Error('RFC3161: ecdsa-with-SHA384 mismatch with key type or digestAlgorithm');
      }
      return;
    case OID_ECDSA_SHA512:
      if (keyType !== 'ec' || digestAlgOid !== OID_SHA512) {
        throw new Error('RFC3161: ecdsa-with-SHA512 mismatch with key type or digestAlgorithm');
      }
      return;
    default:
      throw new Error(`RFC3161: unsupported SignerInfo.signatureAlgorithm OID ${sigAlgOid}`);
  }
}

function algId(oid: string, params: Buffer | null = derNull()): Buffer {
  return derSeq(params ? [derOid(oid), params] : [derOid(oid)]);
}

export function buildTimestampRequest(messageImprintDigest: Buffer, nonce = randomBytes(8)): Buffer {
  const imprint = derSeq([algId(OID_SHA256), derOctetString(messageImprintDigest)]);
  return derSeq([
    derInt(1),
    imprint,
    derInt(BigInt('0x' + nonce.toString('hex'))),
    der(0x01, Buffer.from([0xff])), // certReq = true
  ]);
}

export interface TimestampTokenInfo {
  imprint: Buffer;
  genTime: Date;
  policy: string;
  serial: Buffer;
  tokenDer: Buffer;
  signerCertPem: string | null;
  embeddedCertPems: string[];
}

export interface ParsedSignerSid {
  kind: 'issuerAndSerial' | 'subjectKeyIdentifier';
  issuerDer?: Buffer;
  serial?: Buffer;
  ski?: Buffer;
}

function expectSeq(node: DerNode | undefined, what: string): DerNode[] {
  if (!node || node.tag !== 0x30 || !node.children) throw new Error(`RFC3161: expected SEQUENCE for ${what}`);
  return node.children;
}

function derToPem(certDer: Buffer): string {
  return (
    '-----BEGIN CERTIFICATE-----\n' +
    certDer.toString('base64').replace(/(.{64})/g, '$1\n') +
    '\n-----END CERTIFICATE-----'
  );
}

/** Parses a TimeStampResp and returns token (ContentInfo) DER. A refusal throws with the PKIStatus. */
export function extractTokenFromResponse(respDer: Buffer): Buffer {
  const resp = expectSeq(parseDer(respDer), 'TimeStampResp');
  const statusInfo = expectSeq(resp[0], 'PKIStatusInfo');
  const statusNode = statusInfo[0];
  if (!statusNode || statusNode.tag !== 0x02 || statusNode.content.length === 0) {
    throw new Error('RFC3161: malformed PKIStatus');
  }
  const status = statusNode.content.readUIntBE(0, Math.min(4, statusNode.content.length));
  if (status !== 0 && status !== 1) throw new Error(`RFC3161: TSA refused with PKIStatus ${status}`);
  if (!resp[1]) throw new Error('RFC3161: response has no token');
  return resp[1].raw;
}

/** Parses CMS SignedData (or outer TimeStampResp) and returns TSTInfo fields + signer material. */
export function parseTimestampToken(inputDer: Buffer): TimestampTokenInfo & {
  eContent: Buffer;
  signedAttrs: DerNode | null;
  signature: Buffer;
  digestAlg: string;
  signatureAlg: string;
  sid: ParsedSignerSid;
  hashAlgorithmOid: string;
  hashedMessage: Buffer;
} {
  let tokenDer: Buffer = Buffer.from(inputDer);
  let outerSeq = expectSeq(parseDer(tokenDer), 'ContentInfo');
  // Auto-unwrap TimeStampResp (starts with PKIStatusInfo SEQUENCE 0x30 instead of OID 0x06)
  if (outerSeq[0]?.tag === 0x30) {
    tokenDer = Buffer.from(extractTokenFromResponse(tokenDer));
    outerSeq = expectSeq(parseDer(tokenDer), 'ContentInfo');
  }
  const contentInfo = outerSeq;
  if (contentInfo.length !== 2 || !contentInfo[0] || !contentInfo[1]) {
    throw new Error('RFC3161: malformed ContentInfo');
  }
  if (oidToString(contentInfo[0].content) !== OID_SIGNED_DATA) throw new Error('token is not SignedData');
  const signedData = expectSeq(contentInfo[1].children?.[0], 'SignedData');
  // signedData: version, digestAlgorithms SET, encapContentInfo, [0] certs?, [1] crls?, signerInfos SET
  let idx = 2;
  const encap = expectSeq(signedData[idx++], 'EncapsulatedContentInfo');
  const encapOid = oidToString(encap[0]!.content);
  if (encapOid !== OID_TSTINFO_PKCS9 && encapOid !== OID_TSTINFO) {
    throw new Error('eContentType is not TSTInfo');
  }
  const eContentNode = encap[1]?.children?.[0];
  if (!eContentNode || eContentNode.tag !== 0x04) {
    throw new Error('RFC3161: encapContentInfo missing eContent OCTET STRING');
  }
  const eContent = eContentNode.content;
  const embeddedCertPems: string[] = [];
  if (signedData[idx]?.tag === 0xa0) {
    for (const child of signedData[idx]!.children ?? []) {
      if (child.tag === 0x30) {
        embeddedCertPems.push(derToPem(child.raw));
      }
    }
    idx++;
  }
  if (signedData[idx]?.tag === 0xa1) {
    idx++; // skip optional crls [1]
  }
  const signerCertPem = embeddedCertPems[0] ?? null;
  const signerInfos = signedData[idx];
  if (!signerInfos || signerInfos.tag !== 0x31 || !signerInfos.children?.length) {
    throw new Error('RFC3161: missing signerInfos');
  }
  const signerInfo = expectSeq(signerInfos.children[0], 'SignerInfo');
  // SignerInfo: version, sid, digestAlg, [0] signedAttrs?, sigAlg, signature, [1] unsignedAttrs?
  const sidNode = signerInfo[1];
  if (!sidNode) throw new Error('RFC3161: SignerInfo missing sid');
  let sid: ParsedSignerSid;
  if (sidNode.tag === 0x30 && sidNode.children && sidNode.children.length === 2) {
    const issuerNode = sidNode.children[0]!;
    const serialNode = sidNode.children[1]!;
    if (issuerNode.tag !== 0x30 || serialNode.tag !== 0x02) {
      throw new Error('RFC3161: malformed IssuerAndSerialNumber');
    }
    sid = {
      kind: 'issuerAndSerial',
      issuerDer: Buffer.from(issuerNode.raw),
      serial: Buffer.from(serialNode.content),
    };
  } else if (sidNode.tag === 0x80 && sidNode.content.length > 0) {
    sid = { kind: 'subjectKeyIdentifier', ski: Buffer.from(sidNode.content) };
  } else {
    throw new Error('RFC3161: malformed SignerInfo.sid');
  }

  let si = 2;
  const digestAlgNode = expectSeq(signerInfo[si++], 'digestAlgorithm');
  if (!digestAlgNode[0] || digestAlgNode[0].tag !== 0x06) {
    throw new Error('RFC3161: SignerInfo missing digestAlgorithm OID');
  }
  const digestAlg = oidToString(digestAlgNode[0].content);
  let signedAttrs: DerNode | null = null;
  if (signerInfo[si]?.tag === 0xa0) signedAttrs = signerInfo[si++]!;
  const sigAlgNode = expectSeq(signerInfo[si++], 'signatureAlgorithm');
  if (!sigAlgNode[0] || sigAlgNode[0].tag !== 0x06) {
    throw new Error('RFC3161: SignerInfo missing signatureAlgorithm OID');
  }
  const signatureAlg = oidToString(sigAlgNode[0].content);
  const sigNode = signerInfo[si];
  if (!sigNode || sigNode.tag !== 0x04) {
    throw new Error('RFC3161: SignerInfo missing signature OCTET STRING');
  }
  const signature = sigNode.content;

  const tst = expectSeq(parseDer(Buffer.from(eContent)), 'TSTInfo');
  // TSTInfo: version, policy OID, messageImprint, serial, genTime, ...
  if (tst.length < 5) throw new Error('RFC3161: TSTInfo truncated');
  const policy = oidToString(tst[1]!.content);
  const imprintSeq = expectSeq(tst[2], 'MessageImprint');
  const imprintAlgNode = expectSeq(imprintSeq[0], 'MessageImprint.hashAlgorithm');
  if (!imprintAlgNode[0] || imprintAlgNode[0].tag !== 0x06) {
    throw new Error('RFC3161: MessageImprint missing hashAlgorithm OID');
  }
  const hashAlgorithmOid = oidToString(imprintAlgNode[0].content);
  if (!imprintSeq[1] || imprintSeq[1].tag !== 0x04) {
    throw new Error('RFC3161: MessageImprint missing hashedMessage OCTET STRING');
  }
  const imprint = Buffer.from(imprintSeq[1].content);
  const serial = Buffer.from(tst[3]!.content);
  const genTime = parseGeneralizedTime(tst[4]!.content);
  return {
    imprint,
    hashedMessage: imprint,
    hashAlgorithmOid,
    genTime,
    policy,
    serial,
    tokenDer,
    signerCertPem,
    embeddedCertPems,
    eContent: Buffer.from(eContent),
    signedAttrs,
    signature: Buffer.from(signature),
    digestAlg,
    signatureAlg,
    sid,
  };
}

interface ParsedCertMeta {
  cert: X509Certificate;
  der: Buffer;
  issuerDer: Buffer;
  subjectDer: Buffer;
  serial: Buffer;
  sigAlgOid: string;
  ski: Buffer | null;
  hasTimestampingEku: boolean;
  isCa: boolean;
  pathLenConstraint: number | null;
  hasKeyCertSign: boolean;
  hasKeyUsageExt: boolean;
  notBeforeMs: number;
  notAfterMs: number;
}

function trimLeadingZeroes(b: Buffer): Buffer {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

function parseCertMeta(cert: X509Certificate): ParsedCertMeta {
  const derBuf = Buffer.from(cert.raw);
  const root = parseDer(derBuf);
  const top = expectSeq(root, 'Certificate');
  const tbs = expectSeq(top[0], 'TBSCertificate');
  const certSigAlgSeq = expectSeq(top[1], 'Certificate.signatureAlgorithm');
  const sigAlgOid = certSigAlgSeq[0] ? oidToString(certSigAlgSeq[0].content) : '';
  let i = 0;
  if (tbs[0]?.tag === 0xa0) i++; // optional [0] version
  const serialNode = tbs[i++];
  if (!serialNode || serialNode.tag !== 0x02) throw new Error('X509: missing serialNumber');
  i++; // signature algorithm inside TBS
  const issuerNode = tbs[i++];
  if (!issuerNode || issuerNode.tag !== 0x30) throw new Error('X509: missing issuer');
  i++; // validity
  const subjectNode = tbs[i++];
  if (!subjectNode || subjectNode.tag !== 0x30) throw new Error('X509: missing subject');

  let ski: Buffer | null = null;
  let hasTimestampingEku = false;
  let isCa = false;
  let pathLenConstraint: number | null = null;
  let hasKeyUsageExt = false;
  let hasKeyCertSign = false;

  for (let j = i; j < tbs.length; j++) {
    const field = tbs[j]!;
    if (field.tag === 0xa3 && field.children?.[0]?.tag === 0x30) {
      for (const extNode of field.children[0].children ?? []) {
        const ext = expectSeq(extNode, 'Extension');
        if (!ext[0] || ext[0].tag !== 0x06) continue;
        const oid = oidToString(ext[0].content);
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
        const valNode = ext[ext.length - 1];
        if (!valNode || valNode.tag !== 0x04) continue;
        if (oid === OID_EXT_EKU) {
          const ekuSeq = expectSeq(parseDer(valNode.content), 'ExtKeyUsage');
          if (ekuSeq.some((n) => n.tag === 0x06 && oidToString(n.content) === OID_EKU_TIMESTAMPING)) {
            hasTimestampingEku = true;
          }
        } else if (oid === OID_EXT_SKI) {
          const skiNode = parseDer(valNode.content);
          if (skiNode.tag === 0x04) ski = Buffer.from(skiNode.content);
        } else if (oid === OID_EXT_BASIC_CONSTRAINTS) {
          const bcSeq = expectSeq(parseDer(valNode.content), 'BasicConstraints');
          if (bcSeq[0]?.tag === 0x01 && bcSeq[0].content[0] !== 0) {
            isCa = true;
            if (bcSeq[1]?.tag === 0x02 && bcSeq[1].content.length > 0) {
              const pLen = bcSeq[1].content.readUIntBE(0, Math.min(4, bcSeq[1].content.length));
              pathLenConstraint = pLen;
            }
          }
        } else if (oid === OID_EXT_KEY_USAGE) {
          hasKeyUsageExt = true;
          const kuNode = parseDer(valNode.content);
          if (kuNode.tag === 0x03 && kuNode.content.length >= 2) {
            const unused = kuNode.content[0]!;
            const b0 = kuNode.content[1]!;
            const validBits = kuNode.content.length === 2 ? Math.max(0, 8 - unused) : 8;
            // Bit 5 (keyCertSign) is 0x04 in MSB-first bitstring byte 0
            if (validBits >= 6 && (b0 & 0x04) !== 0) hasKeyCertSign = true;
          }
        }
      }
    }
  }

  return {
    cert,
    der: derBuf,
    issuerDer: Buffer.from(issuerNode.raw),
    subjectDer: Buffer.from(subjectNode.raw),
    serial: Buffer.from(serialNode.content),
    sigAlgOid,
    ski,
    hasTimestampingEku,
    isCa,
    pathLenConstraint,
    hasKeyCertSign,
    hasKeyUsageExt,
    notBeforeMs: Date.parse(cert.validFrom),
    notAfterMs: Date.parse(cert.validTo),
  };
}

function certMatchesSid(meta: ParsedCertMeta, sid: ParsedSignerSid): boolean {
  if (sid.kind === 'issuerAndSerial') {
    return (
      Boolean(sid.issuerDer && sid.serial) &&
      meta.issuerDer.equals(sid.issuerDer!) &&
      trimLeadingZeroes(meta.serial).equals(trimLeadingZeroes(sid.serial!))
    );
  }
  return Boolean(sid.ski && meta.ski && meta.ski.equals(sid.ski));
}

function certValidAt(meta: ParsedCertMeta, atMs: number): boolean {
  return Number.isFinite(meta.notBeforeMs) && Number.isFinite(meta.notAfterMs) && atMs >= meta.notBeforeMs && atMs <= meta.notAfterMs;
}

function certCanIssue(meta: ParsedCertMeta): boolean {
  return meta.isCa && (!meta.hasKeyUsageExt || meta.hasKeyCertSign);
}

function verifyChainToTrusted(
  leaf: ParsedCertMeta,
  allCerts: readonly ParsedCertMeta[],
  trustedDers: readonly Buffer[],
  atMs: number,
): boolean {
  if (trustedDers.some((t) => t.equals(leaf.der))) return true;
  // Depth-first chain search with cycle prevention and pathLenConstraint checks.
  // MAX_CHAIN_DEPTH bounds the number of non-self-issued intermediates below the current certificate.
  const walk = (current: ParsedCertMeta, visited: Set<string>, intermediatesBelow: number): boolean => {
    if (intermediatesBelow > MAX_CHAIN_DEPTH) return false;
    if (SHA1_OIDS.has(current.sigAlgOid)) return false;
    for (const cand of allCerts) {
      if (!cand.subjectDer.equals(current.issuerDer)) continue;
      if (!certValidAt(cand, atMs)) continue;
      if (!certCanIssue(cand)) continue;
      if (cand.pathLenConstraint !== null && intermediatesBelow > cand.pathLenConstraint) continue;
      const candKey = cand.der.toString('hex');
      if (visited.has(candKey)) continue;
      let sigOk = false;
      try {
        sigOk = current.cert.verify(cand.cert.publicKey);
      } catch {
        sigOk = false;
      }
      if (!sigOk) continue;
      if (trustedDers.some((t) => t.equals(cand.der))) return true;
      const nextVisited = new Set(visited);
      nextVisited.add(candKey);
      const isSelfIssued = cand.subjectDer.equals(cand.issuerDer);
      if (walk(cand, nextVisited, isSelfIssued ? intermediatesBelow : intermediatesBelow + 1)) return true;
    }
    return false;
  };
  return walk(leaf, new Set([leaf.der.toString('hex')]), 0);
}

export interface VerifyTimestampOptions {
  /** Trusted TSA leaf or CA root certificate PEMs. Verification fails when this list is empty or missing. */
  trustedTsaCertPems?: string[];
  /**
   * Whether the second argument is already the pre-hashed digest imprint (`'imprint'`, default)
   * or the raw unhashed message (`'message'`, which will be hashed using MessageImprint.hashAlgorithm).
   */
  inputMode?: 'imprint' | 'message';
}

/**
 * Verifies an RFC 3161 TimeStampToken (ContentInfo or TimeStampResp DER) over an expected digest imprint
 * or raw message when `opts.inputMode === 'message'`. Returns validity, generation time when available
 * and a diagnostic. Missing or empty `trustedTsaCertPems` and SHA-1 (`sha1_forbidden`) fail verification.
 */
export function verifyTimestampToken(
  tokenDer: Buffer,
  expectedImprintOrMessage: Buffer,
  opts: VerifyTimestampOptions = {},
): { valid: boolean; genTime: Date | null; detail: string } {
  try {
    const pemBlocks: string[] = [];
    for (const entry of opts.trustedTsaCertPems ?? []) {
      const matches = entry.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      if (matches) pemBlocks.push(...matches);
      else if (entry.trim()) pemBlocks.push(entry.trim());
    }
    if (pemBlocks.length === 0) {
      return { valid: false, genTime: null, detail: 'no trusted TSA certificates configured' };
    }

    const t = parseTimestampToken(tokenDer);
    // Reject SHA-1 across imprint, SignerInfo digest, and signature algorithm.
    assertNotSha1(t.hashAlgorithmOid, 'MessageImprint.hashAlgorithm');
    assertNotSha1(t.digestAlg, 'SignerInfo.digestAlgorithm');
    assertNotSha1(t.signatureAlg, 'SignerInfo.signatureAlgorithm');

    const mode = opts.inputMode ?? 'imprint';
    const wantLen = expectedDigestLength(t.hashAlgorithmOid);
    if (t.imprint.length !== wantLen) {
      return { valid: false, genTime: t.genTime, detail: `message imprint length ${t.imprint.length} != ${wantLen}` };
    }
    const expectedImprint =
      mode === 'message' ? digestByOid(t.hashAlgorithmOid, expectedImprintOrMessage) : expectedImprintOrMessage;
    if (expectedImprint.length !== wantLen || !t.imprint.equals(expectedImprint)) {
      return { valid: false, genTime: t.genTime, detail: 'message imprint mismatch' };
    }

    let signedData: Buffer;
    if (t.signedAttrs) {
      // RFC 5652 Section 5.3: signedAttrs MUST carry both messageDigest and contentType (= id-ct-TSTInfo), each once.
      let mdCount = 0;
      let ctCount = 0;
      let md: Buffer | null = null;
      let ctOid: string | null = null;
      for (const attr of t.signedAttrs.children ?? []) {
        const parts = expectSeq(attr, 'Attribute');
        if (!parts[0] || parts[0].tag !== 0x06 || !parts[1] || parts[1].tag !== 0x31 || !parts[1].children?.length) {
          return { valid: false, genTime: t.genTime, detail: 'malformed signedAttr' };
        }
        const oid = oidToString(parts[0].content);
        if (oid === OID_MESSAGE_DIGEST) {
          mdCount++;
          if (parts[1].children.length !== 1 || parts[1].children[0]!.tag !== 0x04) {
            return { valid: false, genTime: t.genTime, detail: 'malformed messageDigest attribute' };
          }
          md = Buffer.from(parts[1].children[0]!.content);
        } else if (oid === OID_CONTENT_TYPE_ATTR) {
          ctCount++;
          if (parts[1].children.length !== 1 || parts[1].children[0]!.tag !== 0x06) {
            return { valid: false, genTime: t.genTime, detail: 'malformed contentType attribute' };
          }
          ctOid = oidToString(parts[1].children[0]!.content);
        }
      }
      if (mdCount !== 1 || !md) {
        return { valid: false, genTime: t.genTime, detail: 'signedAttrs missing unique messageDigest attribute' };
      }
      if (ctCount !== 1 || ctOid !== OID_TSTINFO) {
        return { valid: false, genTime: t.genTime, detail: 'signedAttrs contentType is not id-ct-TSTInfo' };
      }
      const expectedMd = digestByOid(t.digestAlg, t.eContent);
      if (!md.equals(expectedMd)) {
        return { valid: false, genTime: t.genTime, detail: 'messageDigest attribute mismatch' };
      }
      // Signature is over the DER SET encoding of the attributes (tag 0x31, not [0]).
      signedData = Buffer.concat([Buffer.from([0x31]), t.signedAttrs.raw.subarray(1)]);
    } else {
      signedData = t.eContent;
    }

    const trustedMetas: ParsedCertMeta[] = [];
    const allMetas: ParsedCertMeta[] = [];
    const seen = new Set<string>();
    const addPem = (pem: string, isTrusted: boolean): void => {
      const x509 = new X509Certificate(pem);
      const meta = parseCertMeta(x509);
      if (isTrusted) trustedMetas.push(meta);
      const hex = meta.der.toString('hex');
      if (!seen.has(hex)) {
        seen.add(hex);
        allMetas.push(meta);
      }
    };
    for (const pem of pemBlocks) addPem(pem, true);
    for (const pem of t.embeddedCertPems) {
      try {
        addPem(pem, false);
      } catch {
        // A malformed embedded certificate can be skipped. A signer must still parse and match the SID.
      }
    }

    const sidMatched = allMetas.filter((m) => certMatchesSid(m, t.sid));
    if (sidMatched.length === 0) {
      return { valid: false, genTime: t.genTime, detail: 'no certificate matches SignerInfo.sid' };
    }

    const genTimeMs = t.genTime.getTime();
    const hashAlg = hashNameByDigestOid(t.digestAlg);
    const trustedDers = trustedMetas.map((m) => m.der);

    let lastFailure = 'CMS signature does not verify';
    for (const leaf of sidMatched) {
      if (!leaf.hasTimestampingEku) {
        lastFailure = 'TSA signer certificate lacks id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8)';
        continue;
      }
      if (!certValidAt(leaf, genTimeMs)) {
        lastFailure = 'TSA signer certificate is not valid at token genTime';
        continue;
      }
      try {
        validateSignatureAlgorithm(t.signatureAlg, t.digestAlg, leaf.cert.publicKey.asymmetricKeyType);
      } catch (e) {
        lastFailure = (e as Error).message;
        continue;
      }
      const v = createVerify(hashAlg);
      v.update(signedData);
      v.end();
      const sigOk = v.verify(leaf.cert.publicKey, t.signature);
      if (!sigOk) {
        lastFailure = 'CMS signature does not verify';
        continue;
      }
      if (!verifyChainToTrusted(leaf, allMetas, trustedDers, genTimeMs)) {
        lastFailure = 'TSA certificate does not chain to a pinned root';
        continue;
      }
      return {
        valid: true,
        genTime: t.genTime,
        detail: `TSA token verified, genTime ${t.genTime.toISOString()}`,
      };
    }

    return { valid: false, genTime: t.genTime, detail: lastFailure };
  } catch (e) {
    return { valid: false, genTime: null, detail: (e as Error).message };
  }
}

export interface TsaClient {
  stamp(digest: Buffer): Promise<Buffer>;
}

export class HttpTsaClient implements TsaClient {
  constructor(
    private readonly url: string,
    private readonly fetchFn: typeof fetch = fetch,
  ) {}
  async stamp(digest: Buffer): Promise<Buffer> {
    const req = buildTimestampRequest(digest);
    const res = await this.fetchFn(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/timestamp-query' },
      body: new Uint8Array(req),
    });
    if (!res.ok) throw new Error(`TSA ${this.url} answered ${res.status}`);
    return extractTokenFromResponse(Buffer.from(await res.arrayBuffer()));
  }
}

/** A local RFC 3161 TSA (RSA or ECDSA) for development, tests and self-hosted witnesses of time. */
export class LocalTsa implements TsaClient {
  private serial = 1;
  private key: KeyObject;
  constructor(
    private readonly certPem: string,
    keyPem: string,
    private readonly policy = '1.3.6.1.4.1.99999.1',
    private readonly now: () => Date = () => new Date(),
    private readonly extraCertPems: string[] = [],
  ) {
    this.key = createPrivateKey(keyPem);
  }

  async stamp(digest: Buffer): Promise<Buffer> {
    const genTime = this.now();
    const cert = new X509Certificate(this.certPem);
    const isEc = this.key.asymmetricKeyType === 'ec';
    const isP384 = isEc && (this.key.asymmetricKeyDetails?.namedCurve === 'secp384r1' || this.key.asymmetricKeyDetails?.namedCurve === 'P-384');
    const sigDigestOid = isP384 ? OID_SHA384 : OID_SHA256;
    const sigHashAlg = isP384 ? 'sha384' : 'sha256';
    const sigAlgId = isEc
      ? algId(isP384 ? OID_ECDSA_SHA384 : OID_ECDSA_SHA256, null)
      : algId(OID_RSA_SHA256);

    const tstInfo = derSeq([
      derInt(1),
      derOid(this.policy),
      derSeq([algId(OID_SHA256), derOctetString(digest)]),
      derInt(this.serial++),
      derGeneralizedTime(genTime),
      derSeq([derInt(1)]), // accuracy: 1 second
    ]);
    const eContentDigest = digestByOid(sigDigestOid, tstInfo);
    const utcTime = der(
      0x17,
      Buffer.from(
        genTime.toISOString().slice(2).replace(/[-:]/g, '').replace('T', '').replace(/\.\d{3}/, ''),
        'ascii',
      ),
    );
    const signedAttrsContent = Buffer.concat(
      [
        derSeq([derOid(OID_CONTENT_TYPE_ATTR), derSet([derOid(OID_TSTINFO)])]),
        derSeq([derOid(OID_SIGNING_TIME), derSet([utcTime])]),
        derSeq([derOid(OID_MESSAGE_DIGEST), derSet([derOctetString(eContentDigest)])]),
      ].sort((a, b) => Buffer.compare(a as never, b as never)),
    );
    const attrsForSigning = der(0x31, signedAttrsContent);
    const signer = createSign(sigHashAlg);
    signer.update(attrsForSigning);
    signer.end();
    const signature = signer.sign(this.key);
    const certDer = cert.raw;
    const allCertDers = [certDer, ...this.extraCertPems.map((p) => new X509Certificate(p).raw)];
    const issuerAndSerial = derSeq([
      extractIssuerName(certDer),
      derInt(Buffer.from(cert.serialNumber.replace(/:/g, ''), 'hex')),
    ]);
    const signerInfo = derSeq([
      derInt(1),
      issuerAndSerial,
      algId(sigDigestOid),
      der(0xa0, signedAttrsContent),
      sigAlgId,
      derOctetString(signature),
    ]);
    const encap = derSeq([derOid(OID_TSTINFO), derExplicit(0, derOctetString(tstInfo))]);
    const signedData = derSeq([
      derInt(3),
      derSet([algId(sigDigestOid)]),
      encap,
      derExplicit(0, Buffer.concat(allCertDers)),
      derSet([signerInfo]),
    ]);
    return derSeq([derOid(OID_SIGNED_DATA), derExplicit(0, signedData)]);
  }
}

function extractIssuerName(certDer: Buffer): Buffer {
  const cert = parseDer(certDer);
  const tbs = cert.children![0]!;
  // TBSCertificate: [0] version?, serial, signature, issuer, ...
  let i = tbs.children![0]!.tag === 0xa0 ? 1 : 0;
  i += 2; // serial, signature alg
  return tbs.children![i]!.raw;
}

/** Dev TSA identity: self-signed RSA cert with timeStamping EKU, via node-forge. */
export async function createDevTsaIdentity(): Promise<{ certPem: string; keyPem: string }> {
  const forge = (await import('node-forge')).default;
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '02';
  cert.validity.notBefore = new Date(Date.now() - 3600_000);
  cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 3600_000);
  const attrs = [{ name: 'commonName', value: 'Hivemind Receipts Dev TSA' }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true },
    { name: 'extKeyUsage', timeStamping: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { certPem: forge.pki.certificateToPem(cert), keyPem: forge.pki.privateKeyToPem(keys.privateKey) };
}

export function tsaPublicKey(certPem: string): KeyObject {
  return createPublicKey(new X509Certificate(certPem).publicKey);
}
