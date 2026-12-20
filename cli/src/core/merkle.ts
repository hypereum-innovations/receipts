/**
 * RFC 9162 SHA-256 Merkle tree - the RFC9162_SHA256 verifiable data structure
 * (value 1 in the RFC 9942 registry). Leaf hash H(0x00||data), node hash
 * H(0x01||left||right), largest-power-of-two split, no padding. Inclusion and
 * consistency proofs follow RFC 9162 Section 2.1, with iterative verification.
 * The same code serves the public log and 4,096-capsule batches. The causal
 * graph root in capsule.ts hashes a sorted array instead.
 */
import { sha256 } from './keys.js';

export const VDS_RFC9162_SHA256 = 1;
const EMPTY_ROOT = sha256(new Uint8Array(0));

export function leafHash(data: Uint8Array): Buffer {
  return sha256(Buffer.concat([Buffer.from([0x00]), data]));
}
function nodeHash(left: Buffer, right: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.from([0x01]), left, right]));
}
/**
 * Halves a tree index. Tree sizes reach 2^53 - 1, past the 32 bits that the shift operators work in. A shift
 * turned size 2^32 + 3 into 3 and a proof for the small tree verified against the large one.
 */
function half(n: number): number {
  return Math.floor(n / 2);
}
/** Tests for powers of two without truncating exactly representable numbers to 32 bits. */
function isPowerOfTwo(n: number): boolean {
  let k = 1;
  while (k < n) k *= 2;
  return k === n;
}
function largestPow2LessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Merkle Tree Hash over leaf hashes. */
export function mth(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0) return Buffer.from(EMPTY_ROOT);
  if (leaves.length === 1) return Buffer.from(leaves[0]!);
  const k = largestPow2LessThan(leaves.length);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

export function rootFromLeafData(data: readonly Uint8Array[]): Buffer {
  return mth(data.map(leafHash));
}

function auditPath(m: number, leaves: readonly Buffer[]): Buffer[] {
  if (leaves.length === 1) return [];
  const k = largestPow2LessThan(leaves.length);
  if (m < k) return [...auditPath(m, leaves.slice(0, k)), mth(leaves.slice(k))];
  return [...auditPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}

export interface InclusionProof {
  treeSize: number;
  leafIndex: number;
  hashes: Buffer[];
}

export function inclusionProof(leafIndex: number, leaves: readonly Buffer[]): InclusionProof {
  if (leafIndex < 0 || leafIndex >= leaves.length) throw new Error('leaf index out of range');
  return { treeSize: leaves.length, leafIndex, hashes: auditPath(leafIndex, leaves) };
}

/** Returns whether the proof verifies under RFC 9162 Section 2.1.3.2. `leaf` is already the leaf hash H(0x00||data). */
export function verifyInclusion(leaf: Buffer, proof: InclusionProof, root: Buffer): boolean {
  const { treeSize, leafIndex, hashes } = proof;
  if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize || treeSize < 1) return false;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leaf;
  for (const p of hashes) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && r.equals(root);
}

function subproof(m: number, leaves: readonly Buffer[], complete: boolean): Buffer[] {
  const n = leaves.length;
  if (m === n) return complete ? [] : [mth(leaves)];
  const k = largestPow2LessThan(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), complete), mth(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
}

export interface ConsistencyProof {
  firstSize: number;
  secondSize: number;
  hashes: Buffer[];
}

export function consistencyProof(firstSize: number, leaves: readonly Buffer[]): ConsistencyProof {
  if (firstSize < 1 || firstSize > leaves.length) throw new Error('consistency size out of range');
  if (firstSize === leaves.length) return { firstSize, secondSize: leaves.length, hashes: [] };
  return { firstSize, secondSize: leaves.length, hashes: subproof(firstSize, leaves, true) };
}

/** What a consistency proof shows about two roots: see `classifyConsistency`. */
export type ConsistencyResult = 'consistent' | 'conflict' | 'unbound';

/**
 * Classifies a consistency proof against two signed roots under RFC 9162 Section 2.1.4.2.
 *
 * - `consistent`: for 0 < firstSize < secondSize, the path has the length the two sizes require and its nodes
 *   rebuild both roots. For equal sizes, the path is empty and the two roots are equal.
 * - `conflict`: for 0 < firstSize < secondSize, the path has the right length and its nodes rebuild secondRoot,
 *   but the root they give for firstSize is not firstRoot.
 * - `unbound`: anything else.
 *
 * Why `conflict` is a proof and `unbound` is not. A leaf is hashed with the prefix 0x00 and an interior node with
 * 0x01 (RFC 9162 Section 2.1.1), and the two sizes fix the shape of the path: which node joins on which side at
 * each step. If the nodes rebuild secondRoot along that shape, they are the nodes of the tree that secondRoot
 * signs, unless SHA-256 collides. The root they give for firstSize is then the root of the first firstSize entries
 * of that tree. If it differs from firstRoot, the two signed roots cover two histories that cannot both be one
 * append-only log, and anyone can check it from the two roots and the nodes. If the nodes do not rebuild
 * secondRoot, nothing ties them to that tree, so a changed, shortened or lengthened path, a proof for other sizes
 * and a fork all look alike and none of them shows anything about the log.
 *
 * When firstSize is a power of two, Section 2.1.4.2 starts the computation from firstRoot itself and the root
 * for firstSize is never recomputed, so the path carries no node that could contradict firstRoot. Such a pair
 * gives `consistent` or `unbound`, never `conflict`.
 */
export function classifyConsistency(
  proof: ConsistencyProof,
  firstRoot: Buffer,
  secondRoot: Buffer,
): ConsistencyResult {
  const { firstSize, secondSize } = proof;
  let hashes = proof.hashes;
  if (firstSize === secondSize) return hashes.length === 0 && firstRoot.equals(secondRoot) ? 'consistent' : 'unbound';
  if (firstSize < 1 || firstSize >= secondSize) return 'unbound';
  // When firstSize is an exact power of two (1 included), prepend firstRoot.
  if (isPowerOfTwo(firstSize)) hashes = [firstRoot, ...hashes];
  if (hashes.length === 0) return 'unbound';
  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while (fn % 2 === 1) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr = hashes[0]!;
  let sr = hashes[0]!;
  for (const c of hashes.slice(1)) {
    // A node left over after the path reached the top: the path is longer than the sizes allow.
    if (sn === 0) return 'unbound';
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (fn % 2 === 0 && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  // The path ended below the top: it is shorter than the sizes require.
  if (sn !== 0 || !sr.equals(secondRoot)) return 'unbound';
  return fr.equals(firstRoot) ? 'consistent' : 'conflict';
}

/** Returns whether the proof verifies against both roots under RFC 9162 Section 2.1.4.2: `classifyConsistency` gives `consistent`. */
export function verifyConsistency(
  proof: ConsistencyProof,
  firstRoot: Buffer,
  secondRoot: Buffer,
): boolean {
  return classifyConsistency(proof, firstRoot, secondRoot) === 'consistent';
}

/** Returns the C2SP tlog-tiles hash for a power-of-two list of children. A full level-`level` tile has 256 child hashes. */
export function tileHash(childHashes: readonly Buffer[]): Buffer {
  if (childHashes.length === 0 || (childHashes.length & (childHashes.length - 1)) !== 0)
    throw new Error('tile children must be a non-empty power of two');
  let level = [...childHashes];
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(nodeHash(level[i]!, level[i + 1]!));
    level = next;
  }
  return level[0]!;
}

export const EMPTY_TREE_ROOT_HEX = EMPTY_ROOT.toString('hex');
