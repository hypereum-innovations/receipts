/**
 * Equivocation checks for C2SP transparency logs.
 *
 * Given two signed checkpoints (checkpointA, checkpointB), trust roots and an optional
 * RFC 9162 consistency proof, the verifier checks both origin-bound log signatures
 * for the same origin under trusted log keys.
 *
 * It reports `verdict: 'EQUIVOCATION_PROVEN'`, `equivocation_proven: true` only when the two
 * signed checkpoints and the supplied nodes prove it:
 *  1. `a.treeSize === b.treeSize` and `!a.root.equals(b.root)` (direct same-size split-view fork), or
 *  2. `a.treeSize === 0` or `b.treeSize === 0` with a root hash other than `SHA-256("")`, or
 *  3. both sizes are positive and differ, the proof is for exactly those sizes, and its nodes
 *     rebuild the root of the larger checkpoint and give a root for the smaller size that
 *     differs from the smaller checkpoint (`classifyConsistency` in merkle.ts gives `conflict`).
 * When the smaller size is a power of two, a standard proof cannot show a conflict: a fork
 * between such checkpoints appears only as a proof that does not verify.
 *
 * `CONSISTENT` covers matching valid roots at the same size, a valid empty tree and
 * successful consistency proofs. `CANNOT_CHECK` means no trusted log key is pinned for
 * the origin, or positive sizes differ and the proof is missing. `INVALID_INPUT` covers
 * strict parsing failures, different origins, a missing or invalid origin-bound signature,
 * a malformed proof from an empty tree, a proof for other sizes, and a proof whose nodes do
 * not rebuild the root of the larger checkpoint. Such a proof shows nothing about the log:
 * it may have been altered by anyone who handled it.
 */
import {
  NOTE_KEY_ED25519,
  noteVerifierString,
  parseCheckpoint,
  parseNoteVerifierString,
  verifyCheckpointSignatures,
} from './checkpoint.js';
import { classifyConsistency, EMPTY_TREE_ROOT_HEX, type ConsistencyProof } from './merkle.js';
import { parseLogOrigin } from './shard.js';
import type { TrustRoots } from './verify.js';

export type EquivocationVerdict = 'EQUIVOCATION_PROVEN' | 'CONSISTENT' | 'CANNOT_CHECK' | 'INVALID_INPUT';

export interface EquivocationCheckpointSummary {
  origin: string;
  tree_size: number;
  root_hash: string;
  signer_key_ids: string[];
}

export interface EquivocationReport {
  verdict: EquivocationVerdict;
  equivocation_proven: boolean;
  origin: string | null;
  checkpoint_a: EquivocationCheckpointSummary | null;
  checkpoint_b: EquivocationCheckpointSummary | null;
  reason: string;
}

const EMPTY_ROOT_BUF = Buffer.from(EMPTY_TREE_ROOT_HEX, 'hex');

function logVerifiersForOrigin(trust: TrustRoots, origin: string): string[] {
  const direct = trust.noteVerifiers.filter((v) => {
    try {
      const p = parseNoteVerifierString(v);
      return p.name === origin && (p.keyType === NOTE_KEY_ED25519 || p.keyType === 0x02);
    } catch {
      return false;
    }
  });
  if (direct.length > 0) return direct;
  // Shard checkpoint: signed by the anchor log's key under the shard's origin name.
  try {
    const parsed = parseLogOrigin(origin);
    if (parsed.kind === 'shard') {
      const out: string[] = [];
      for (const v of trust.noteVerifiers) {
        try {
          const p = parseNoteVerifierString(v);
          if (p.name === parsed.anchor.origin && p.keyType === NOTE_KEY_ED25519 && p.publicKeyRaw.length === 32) {
            out.push(noteVerifierString(origin, NOTE_KEY_ED25519, Buffer.from(p.publicKeyRaw)));
          }
        } catch {
        }
      }
      return out;
    }
  } catch {
    // not a format-2 shard origin
  }
  return [];
}

/** Compares two signed checkpoints and reports the verdict, checkpoint summaries and reason. */
export function verifyEquivocation(
  checkpointA: string,
  checkpointB: string,
  trustRoots: TrustRoots,
  consistencyProof?: ConsistencyProof | null,
): EquivocationReport {
  let parsedA: ReturnType<typeof parseCheckpoint>;
  try {
    parsedA = parseCheckpoint(checkpointA);
  } catch (e) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: null,
      checkpoint_b: null,
      reason: `checkpoint A failed to parse: ${(e as Error).message}`,
    };
  }
  let parsedB: ReturnType<typeof parseCheckpoint>;
  try {
    parsedB = parseCheckpoint(checkpointB);
  } catch (e) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: {
        origin: parsedA.checkpoint.origin,
        tree_size: parsedA.checkpoint.treeSize,
        root_hash: parsedA.checkpoint.root.toString('hex'),
        signer_key_ids: [],
      },
      checkpoint_b: null,
      reason: `checkpoint B failed to parse: ${(e as Error).message}`,
    };
  }

  const cpA = parsedA.checkpoint;
  const cpB = parsedB.checkpoint;

  const summaryA: EquivocationCheckpointSummary = {
    origin: cpA.origin,
    tree_size: cpA.treeSize,
    root_hash: cpA.root.toString('hex'),
    signer_key_ids: [],
  };
  const summaryB: EquivocationCheckpointSummary = {
    origin: cpB.origin,
    tree_size: cpB.treeSize,
    root_hash: cpB.root.toString('hex'),
    signer_key_ids: [],
  };

  if (cpA.origin !== cpB.origin) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin: null,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `checkpoints have different origins: ${cpA.origin} vs ${cpB.origin}`,
    };
  }

  const origin = cpA.origin;
  const verifiers = logVerifiersForOrigin(trustRoots, origin);
  if (verifiers.length === 0) {
    return {
      verdict: 'CANNOT_CHECK',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `no trusted log key pinned for origin ${origin}`,
    };
  }

  const sigA = verifyCheckpointSignatures(checkpointA, verifiers);
  const sigB = verifyCheckpointSignatures(checkpointB, verifiers);
  summaryA.signer_key_ids = sigA.logSignerKeyIds;
  summaryB.signer_key_ids = sigB.logSignerKeyIds;

  if (!sigA.logValid) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `checkpoint A does not carry a valid origin-bound log signature for ${origin}`,
    };
  }
  if (!sigB.logValid) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `checkpoint B does not carry a valid origin-bound log signature for ${origin}`,
    };
  }

  // Both checkpoints are authentically signed by a trusted key bound to `origin`.
  if (cpA.treeSize === cpB.treeSize) {
    if (!cpA.root.equals(cpB.root)) {
      return {
        verdict: 'EQUIVOCATION_PROVEN',
        equivocation_proven: true,
        origin,
        checkpoint_a: summaryA,
        checkpoint_b: summaryB,
        reason: `direct split-view fork at tree size ${cpA.treeSize}: root ${summaryA.root_hash} != ${summaryB.root_hash}`,
      };
    }
    if (cpA.treeSize === 0 && !cpA.root.equals(EMPTY_ROOT_BUF)) {
      return {
        verdict: 'EQUIVOCATION_PROVEN',
        equivocation_proven: true,
        origin,
        checkpoint_a: summaryA,
        checkpoint_b: summaryB,
        reason: `signed empty tree (size 0) carries invalid root hash ${summaryA.root_hash}`,
      };
    }
    return {
      verdict: 'CONSISTENT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `checkpoints are identical at tree size ${cpA.treeSize}`,
    };
  }

  const [smaller, larger] = cpA.treeSize < cpB.treeSize ? [cpA, cpB] : [cpB, cpA];

  if (smaller.treeSize === 0) {
    if (!smaller.root.equals(EMPTY_ROOT_BUF)) {
      return {
        verdict: 'EQUIVOCATION_PROVEN',
        equivocation_proven: true,
        origin,
        checkpoint_a: summaryA,
        checkpoint_b: summaryB,
        reason: `signed empty tree (size 0) carries invalid root hash ${smaller.root.toString('hex')} (expected ${EMPTY_TREE_ROOT_HEX})`,
      };
    }
    if (
      consistencyProof &&
      (consistencyProof.firstSize !== 0 ||
        consistencyProof.secondSize !== larger.treeSize ||
        consistencyProof.hashes.length !== 0)
    ) {
      return {
        verdict: 'INVALID_INPUT',
        equivocation_proven: false,
        origin,
        checkpoint_a: summaryA,
        checkpoint_b: summaryB,
        reason: `malformed consistency proof from empty tree size 0 to ${larger.treeSize}`,
      };
    }
    return {
      verdict: 'CONSISTENT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `valid empty tree (size 0) is consistent with tree size ${larger.treeSize}`,
    };
  }

  if (!consistencyProof) {
    return {
      verdict: 'CANNOT_CHECK',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `tree sizes differ (${smaller.treeSize} vs ${larger.treeSize}) and no consistency proof was supplied`,
    };
  }

  if (consistencyProof.firstSize !== smaller.treeSize || consistencyProof.secondSize !== larger.treeSize) {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `consistency proof is for tree sizes ${consistencyProof.firstSize} -> ${consistencyProof.secondSize}, expected ${smaller.treeSize} -> ${larger.treeSize}`,
    };
  }

  const result = classifyConsistency(consistencyProof, smaller.root, larger.root);
  if (result === 'conflict') {
    return {
      verdict: 'EQUIVOCATION_PROVEN',
      equivocation_proven: true,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `RFC 9162 consistency proof nodes rebuild the signed root at tree size ${larger.treeSize} and give another root at tree size ${smaller.treeSize}`,
    };
  }
  if (result === 'unbound') {
    return {
      verdict: 'INVALID_INPUT',
      equivocation_proven: false,
      origin,
      checkpoint_a: summaryA,
      checkpoint_b: summaryB,
      reason: `RFC 9162 consistency proof nodes do not rebuild the signed root at tree size ${larger.treeSize}, which shows nothing about the log between tree sizes ${smaller.treeSize} and ${larger.treeSize}`,
    };
  }

  return {
    verdict: 'CONSISTENT',
    equivocation_proven: false,
    origin,
    checkpoint_a: summaryA,
    checkpoint_b: summaryB,
    reason: `RFC 9162 consistency proof verifies from tree size ${smaller.treeSize} to ${larger.treeSize}`,
  };
}
