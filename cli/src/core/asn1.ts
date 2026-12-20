/** A node in the minimal DER reader/writer for RFC 3161 tokens and CMS. */
export interface DerNode {
  tag: number; // full first byte (class+constructed+number) for low tags
  constructed: boolean;
  content: Buffer;
  children: DerNode[] | null;
  raw: Buffer;
}

const MAX_DER_DEPTH = 32;

export function parseDer(buf: Buffer): DerNode {
  const { node, next } = parseAt(buf, 0);
  if (next !== buf.length) throw new Error('DER: trailing bytes');
  return node;
}

export function parseAt(buf: Buffer, offset: number, depth = 0): { node: DerNode; next: number } {
  if (depth > MAX_DER_DEPTH) throw new Error('DER: nesting too deep');
  if (offset + 2 > buf.length) throw new Error('DER: truncated');
  const tag = buf[offset]!;
  let i = offset + 1;
  let len = buf[i++]!;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('DER: bad length');
    if (i + n > buf.length) throw new Error('DER: truncated length');
    // X.690 Section 10.1: definite long-form length must use the minimum number of octets (no leading 0x00, value >= 128).
    if (buf[i]! === 0x00) throw new Error('DER: non-minimal length encoding');
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[i++]!;
    if (len < 128) throw new Error('DER: non-minimal length encoding');
  }
  if (i + len > buf.length) throw new Error('DER: truncated content');
  const content = Buffer.from(buf.subarray(i, i + len));
  const raw = Buffer.from(buf.subarray(offset, i + len));
  const constructed = Boolean(tag & 0x20);
  let children: DerNode[] | null = null;
  if (constructed) {
    children = [];
    let c = 0;
    while (c < content.length) {
      const parsed = parseAt(content, c, depth + 1);
      children.push(parsed.node);
      c = parsed.next;
    }
  }
  return { node: { tag, constructed, content, children, raw }, next: i + len };
}

export function oidToString(content: Buffer): string {
  const out: number[] = [Math.floor(content[0]! / 40), content[0]! % 40];
  let v = 0;
  for (let i = 1; i < content.length; i++) {
    v = v * 128 + (content[i]! & 0x7f);
    if (!(content[i]! & 0x80)) {
      out.push(v);
      v = 0;
    }
  }
  return out.join('.');
}

function lengthBytes(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  for (let v = len; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function der(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), lengthBytes(content.length), content]);
}
export const derSeq = (parts: Buffer[]): Buffer => der(0x30, Buffer.concat(parts));
export const derSet = (parts: Buffer[]): Buffer => der(0x31, Buffer.concat(parts));
export const derOctetString = (b: Buffer): Buffer => der(0x04, b);
export const derNull = (): Buffer => Buffer.from([0x05, 0x00]);
export const derExplicit = (n: number, inner: Buffer): Buffer => der(0xa0 + n, inner);

export function derInt(value: number | bigint | Buffer): Buffer {
  let bytes: Buffer;
  if (Buffer.isBuffer(value)) bytes = Buffer.from(value);
  else {
    let v = BigInt(value);
    if (v === 0n) bytes = Buffer.from([0]);
    else {
      const rev: number[] = [];
      while (v > 0n) {
        rev.unshift(Number(v & 0xffn));
        v >>= 8n;
      }
      bytes = Buffer.from(rev);
    }
  }
  while (bytes.length > 1 && bytes[0] === 0 && !(bytes[1]! & 0x80)) bytes = bytes.subarray(1);
  if (bytes[0]! & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return der(0x02, bytes);
}

export function derOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const bytes = [40 * parts[0]! + parts[1]!];
  for (const p of parts.slice(2)) {
    const enc = [p & 0x7f];
    for (let v = p >> 7; v > 0; v >>= 7) enc.unshift(0x80 | (v & 0x7f));
    bytes.push(...enc);
  }
  return der(0x06, Buffer.from(bytes));
}

export function derGeneralizedTime(d: Date): Buffer {
  const s = d.toISOString().replace(/[-:]/g, '').replace('T', '').replace(/\.\d{3}/, '');
  return der(0x18, Buffer.from(s, 'ascii'));
}

function daysInCalendarMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
    default:
      return 0;
  }
}

export function parseGeneralizedTime(content: Buffer): Date {
  // Reject non-ASCII bytes before converting so high bytes cannot alias ASCII.
  for (let i = 0; i < content.length; i++) {
    if (content[i]! > 0x7f) throw new Error('bad GeneralizedTime: non-ASCII');
  }
  const s = content.toString('ascii');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(s);
  if (!m) throw new Error(`bad GeneralizedTime ${s}`);
  const year = Number(m[1]!);
  const month = Number(m[2]!);
  const day = Number(m[3]!);
  const hour = Number(m[4]!);
  const minute = Number(m[5]!);
  const second = Number(m[6]!);
  const maxDay = daysInCalendarMonth(year, month);
  if (month < 1 || month > 12 || day < 1 || day > maxDay || hour > 23 || minute > 59 || second > 60) {
    throw new Error(`bad GeneralizedTime calendar date ${s}`);
  }
  const ms = m[7] ? Math.floor(Number(`0.${m[7]}`) * 1000) : 0;
  return new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
}
