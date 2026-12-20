/**
 * `spec/conformance/checkpoint-comparison.json` pairs two signed checkpoints of one log, a trust file and, where
 * given, a consistency proof with the whole report a comparison must give (`verifyEquivocation` in
 * equivocation.ts, `verify_equivocation` in the Rust crate and its WebAssembly build).
 *
 * The cases use one log of seven entries and one fork of it in which entry 1 was rewritten. Every case is also
 * written with the two checkpoints in the other order. The expected reports follow the rule for the verdict, not a
 * run of either verifier: `EQUIVOCATION_PROVEN` only for the same size with different roots, a signed empty tree
 * whose root is not the empty-tree root, or a proof whose nodes rebuild the root of the larger checkpoint and give
 * another root for the smaller size.
 *
 * Deterministic: every key is an Ed25519 test key whose 32-byte seed is SHA-256 of a public label, and the seeds
 * are written in the file. Ed25519 signatures are deterministic. The writer is `cli/src/cli/comparison-vectors.ts`.
 */
import { createHash, createPrivateKey } from 'node:crypto';
import { cborEncode } from './cbor.js';
import type { CheckName } from './checks.js';
import { ed25519RawPublic, NOTE_KEY_ED25519, noteKeyId, noteVerifierString, signCheckpoint } from './checkpoint.js';
import { vectorFileText } from './conformance-strict.js';
import { coseKeyFromPublic, LocalSigner } from './keys.js';
import { consistencyProof, EMPTY_TREE_ROOT_HEX, leafHash, mth, type ConsistencyProof } from './merkle.js';
import { buildTrustFileV2, signTrustFile, type TrustFileV2 } from './trust.js';

export const COMPARISON_SUITE = 'hivemind-receipts-checkpoint-comparison';

const LABEL_PREFIX = 'hivemind-receipts-vectors/checkpoint-comparison/';
/** The fixed DER header of an Ed25519 PKCS#8 private key (RFC 8410); the 32-byte seed follows it. */
const PKCS8_ED25519_HEADER = Buffer.from('302e020100300506032b657004220420', 'hex');
/** When the test keys become valid: noon UTC, thirty days before `VECTOR_TIME` (conformance-format2.ts), the time of the other vector files. */
const VALID_FROM = Date.UTC(2026, 9, 8, 12, 0, 0) / 1000;

const ORIGIN = 'comparison.vectors.example/log/1';
const OTHER_ORIGIN = 'other-log.vectors.example/log/1';
const ENTRIES = Array.from({ length: 7 }, (_, i) => `entry-${i}`);
const FORK_INDEX = 1;
const FORK_ENTRY = 'entry-1-rewritten';

const sha256 = (s: string): Buffer => createHash('sha256').update(s, 'utf8').digest();

interface TestKey {
  label: string;
  kid: string;
  seed: Buffer;
  signer: LocalSigner;
}

function testKey(label: string): TestKey {
  const seed = sha256(LABEL_PREFIX + label);
  const der = Buffer.concat([PKCS8_ED25519_HEADER, seed]);
  const kid = `comparison-${label}`;
  return { label, kid, seed, signer: new LocalSigner(createPrivateKey({ format: 'der', type: 'pkcs8', key: der }), kid) };
}

export interface ComparisonSummary {
  origin: string;
  tree_size: number;
  root_hash: string;
  signer_key_ids: string[];
}

/** The whole report, field for field, as both verifiers write it. */
export interface ComparisonExpect {
  verdict: 'EQUIVOCATION_PROVEN' | 'CONSISTENT' | 'CANNOT_CHECK' | 'INVALID_INPUT';
  equivocation_proven: boolean;
  origin: string | null;
  checkpoint_a: ComparisonSummary | null;
  checkpoint_b: ComparisonSummary | null;
  reason: string;
}

export interface ComparisonCase {
  name: string;
  checkpoint_a: string;
  checkpoint_b: string;
  /** The signed trust file, read under `trust_roots` (base64url COSE keys). */
  trust: TrustFileV2;
  trust_roots: string[];
  /** Sizes and base64 node hashes, as `hvr equivocation --proof` and the WebAssembly request read them. */
  consistency_proof?: { first_size: number; second_size: number; hashes: string[] };
  expect: ComparisonExpect;
}

export interface ComparisonVectors {
  suite: string;
  note: string;
  test_keys: Array<{ label: string; kid: string; seed_hex: string; note_verifier: string | null }>;
  log: { origin: string; entries: string[]; fork: { index: number; entry: string } };
  cases: ComparisonCase[];
}

/** A checkpoint as the comparison reads it: its text and the summary a report gives once signatures were checked. */
interface Signed {
  text: string;
  origin: string;
  size: number;
  root: Buffer;
  /** The key id of the pinned log key that signed it, or null for a key the trust file does not pin. */
  keyId: string | null;
}

/** Changes the first bit of a node. */
function flipFirstBit(b: Buffer): Buffer {
  const out = Buffer.from(b);
  out[0]! ^= 0x80;
  return out;
}

function proofJson(p: ConsistencyProof): NonNullable<ComparisonCase['consistency_proof']> {
  return { first_size: p.firstSize, second_size: p.secondSize, hashes: p.hashes.map((h) => h.toString('base64')) };
}

export async function generateComparisonVectors(): Promise<ComparisonVectors> {
  const root = testKey('trust-root');
  const log = testKey('log');
  const otherLog = testKey('other-log');
  const unpinned = testKey('unpinned');
  const witness = testKey('witness');
  const rawOf = (k: TestKey): Buffer => ed25519RawPublic(k.signer.publicKeyObject());
  const keyIdOf = (origin: string, k: TestKey): string => noteKeyId(origin, NOTE_KEY_ED25519, rawOf(k)).toString('hex');

  const requiredChecks: CheckName[] = ['envelope', 'trust_file', 'issuer_identity', 'signature', 'capsule', 'inclusion', 'checkpoint_signature'];
  const trustFor = (logs: Array<{ origin: string; key: TestKey }>) =>
    signTrustFile(
      buildTrustFileV2({
        keys: logs.map(({ key }) => ({ kid: key.kid, publicKey: key.signer.publicKeyObject(), validFrom: VALID_FROM })),
        logs: logs.map(({ origin, key }) => ({ origin, kid: key.kid, operator: 'Comparison Vectors Operator' })),
        issuers: [],
        witnessPolicy: {
          quorum: 1,
          witnesses: [{ name: 'witness.vectors.example', publicKey: witness.signer.publicKeyObject(), operator: 'Outside Witness Operator', independent: true }],
        },
        requiredChecks,
      }),
      root.signer,
    );
  const trust = await trustFor([
    { origin: ORIGIN, key: log },
    { origin: OTHER_ORIGIN, key: otherLog },
  ]);
  // Pins a key for the other log only, so nothing is pinned for ORIGIN.
  const trustOtherOnly = await trustFor([{ origin: OTHER_ORIGIN, key: otherLog }]);
  const trustRoots = [Buffer.from(cborEncode(coseKeyFromPublic(root.signer.publicKeyObject(), root.kid))).toString('base64url')];

  const honest = ENTRIES.map((e) => leafHash(Buffer.from(e, 'utf8')));
  const fork = honest.map((h, i) => (i === FORK_INDEX ? leafHash(Buffer.from(FORK_ENTRY, 'utf8')) : h));

  const sign = async (origin: string, size: number, rootHash: Buffer, key: TestKey, pinned = true): Promise<Signed> => ({
    text: await signCheckpoint(origin, size, rootHash, key.signer),
    origin,
    size,
    root: rootHash,
    keyId: pinned ? keyIdOf(origin, key) : null,
  });
  const h3 = await sign(ORIGIN, 3, mth(honest.slice(0, 3)), log);
  const h4 = await sign(ORIGIN, 4, mth(honest.slice(0, 4)), log);
  const h7 = await sign(ORIGIN, 7, mth(honest), log);
  const f7 = await sign(ORIGIN, 7, mth(fork), log);
  const empty = await sign(ORIGIN, 0, Buffer.from(EMPTY_TREE_ROOT_HEX, 'hex'), log);
  const emptyOther = await sign(ORIGIN, 0, sha256('not the empty tree'), log);
  const other7 = await sign(OTHER_ORIGIN, 7, mth(honest), otherLog);
  const unpinned7 = await sign(ORIGIN, 7, mth(fork), unpinned, false);

  const honest37 = consistencyProof(3, honest);
  const honest47 = consistencyProof(4, honest);
  const honest27 = consistencyProof(2, honest);
  const fork37 = consistencyProof(3, fork);
  const fork47 = consistencyProof(4, fork);
  const last = honest37.hashes.length - 1;
  const withHashes = (p: ConsistencyProof, hashes: Buffer[]): ConsistencyProof => ({ ...p, hashes });

  // How far the comparison got: before the origins and keys were known, after the signatures were checked.
  type Stage = 'origins' | 'signatures';
  const summary = (c: Signed, stage: Stage): ComparisonSummary => ({
    origin: c.origin,
    tree_size: c.size,
    root_hash: c.root.toString('hex'),
    signer_key_ids: stage === 'signatures' && c.keyId ? [c.keyId] : [],
  });

  const cases: ComparisonCase[] = [];
  /**
   * Adds a case and the same case with the checkpoints in the other order. `reason` receives the checkpoints in
   * the order of the case and the letters they carry in it.
   */
  const add = (
    name: string,
    a: Signed,
    b: Signed,
    expect: {
      verdict: ComparisonExpect['verdict'];
      origin?: string | null;
      stage?: Stage;
      reason: (first: Signed, second: Signed, letters: [string, string]) => string;
    },
    options: { proof?: ConsistencyProof; trust?: TrustFileV2 } = {},
  ) => {
    for (const [suffix, x, y, letters] of [
      ['', a, b, ['A', 'B']],
      [', reversed', b, a, ['B', 'A']],
    ] as const) {
      const stage = expect.stage ?? 'signatures';
      cases.push({
        name: `${name}${suffix}`,
        checkpoint_a: x.text,
        checkpoint_b: y.text,
        trust: options.trust ?? trust,
        trust_roots: trustRoots,
        ...(options.proof ? { consistency_proof: proofJson(options.proof) } : {}),
        expect: {
          verdict: expect.verdict,
          equivocation_proven: expect.verdict === 'EQUIVOCATION_PROVEN',
          origin: expect.origin === undefined ? ORIGIN : expect.origin,
          checkpoint_a: summary(x, stage),
          checkpoint_b: summary(y, stage),
          reason: expect.reason(a, b, [...letters]),
        },
      });
    }
  };

  const conflict = (smaller: number, larger: number) =>
    `RFC 9162 consistency proof nodes rebuild the signed root at tree size ${larger} and give another root at tree size ${smaller}`;
  const unbound = (smaller: number, larger: number) =>
    `RFC 9162 consistency proof nodes do not rebuild the signed root at tree size ${larger}, which shows nothing about the log between tree sizes ${smaller} and ${larger}`;
  const verifies = (smaller: number, larger: number) => `RFC 9162 consistency proof verifies from tree size ${smaller} to ${larger}`;

  add('sizes 7 and 7, same root', h7, h7, { verdict: 'CONSISTENT', reason: () => 'checkpoints are identical at tree size 7' });
  // The same-size fork names the roots in the order the checkpoints were given.
  for (const [suffix, x, y] of [
    ['', h7, f7],
    [', reversed', f7, h7],
  ] as const) {
    cases.push({
      name: `sizes 7 and 7, honest and fork${suffix}`,
      checkpoint_a: x.text,
      checkpoint_b: y.text,
      trust,
      trust_roots: trustRoots,
      expect: {
        verdict: 'EQUIVOCATION_PROVEN',
        equivocation_proven: true,
        origin: ORIGIN,
        checkpoint_a: summary(x, 'signatures'),
        checkpoint_b: summary(y, 'signatures'),
        reason: `direct split-view fork at tree size 7: root ${x.root.toString('hex')} != ${y.root.toString('hex')}`,
      },
    });
  }
  add('sizes 3 and 7, honest, the log\'s proof', h3, h7, { verdict: 'CONSISTENT', reason: () => verifies(3, 7) }, { proof: honest37 });
  add('sizes 4 and 7, honest, the log\'s proof', h4, h7, { verdict: 'CONSISTENT', reason: () => verifies(4, 7) }, { proof: honest47 });
  add('sizes 3 and 7, honest, no proof', h3, h7, {
    verdict: 'CANNOT_CHECK',
    reason: () => 'tree sizes differ (3 vs 7) and no consistency proof was supplied',
  });
  add('sizes 3 and 7, honest, first node changed', h3, h7, { verdict: 'INVALID_INPUT', reason: () => unbound(3, 7) }, {
    proof: withHashes(honest37, honest37.hashes.map((h, i) => (i === 0 ? flipFirstBit(h) : h))),
  });
  add('sizes 3 and 7, honest, last node changed', h3, h7, { verdict: 'INVALID_INPUT', reason: () => unbound(3, 7) }, {
    proof: withHashes(honest37, honest37.hashes.map((h, i) => (i === last ? flipFirstBit(h) : h))),
  });
  add('sizes 3 and 7, honest, path one node short', h3, h7, { verdict: 'INVALID_INPUT', reason: () => unbound(3, 7) }, {
    proof: withHashes(honest37, honest37.hashes.slice(0, last)),
  });
  add('sizes 3 and 7, honest, path one node long', h3, h7, { verdict: 'INVALID_INPUT', reason: () => unbound(3, 7) }, {
    proof: withHashes(honest37, [...honest37.hashes, honest37.hashes[last]!]),
  });
  add('sizes 3 and 7, honest, proof that names sizes 2 and 7', h3, h7, {
    verdict: 'INVALID_INPUT',
    reason: () => 'consistency proof is for tree sizes 2 -> 7, expected 3 -> 7',
  }, { proof: honest27 });
  add('sizes 3 and 7, honest, the proof of the forked log', h3, h7, { verdict: 'INVALID_INPUT', reason: () => unbound(3, 7) }, { proof: fork37 });
  add('size 3 honest and size 7 fork, the forked log\'s proof', h3, f7, { verdict: 'EQUIVOCATION_PROVEN', reason: () => conflict(3, 7) }, { proof: fork37 });
  add('size 4 honest and size 7 fork, the forked log\'s proof', h4, f7, { verdict: 'INVALID_INPUT', reason: () => unbound(4, 7) }, { proof: fork47 });
  add('size 3 honest and size 7 fork, the forked log\'s proof with one node changed', h3, f7, {
    verdict: 'INVALID_INPUT',
    reason: () => unbound(3, 7),
  }, { proof: withHashes(fork37, fork37.hashes.map((h, i) => (i === 0 ? flipFirstBit(h) : h))) });
  add('size 0 with the empty-tree root and size 7, no proof', empty, h7, {
    verdict: 'CONSISTENT',
    reason: () => 'valid empty tree (size 0) is consistent with tree size 7',
  });
  add('size 0 with another root and size 7', emptyOther, h7, {
    verdict: 'EQUIVOCATION_PROVEN',
    reason: () => `signed empty tree (size 0) carries invalid root hash ${emptyOther.root.toString('hex')} (expected ${EMPTY_TREE_ROOT_HEX})`,
  });
  add('size 0 with the empty-tree root and size 7, a proof with a node', empty, h7, {
    verdict: 'INVALID_INPUT',
    reason: () => 'malformed consistency proof from empty tree size 0 to 7',
  }, { proof: { firstSize: 0, secondSize: 7, hashes: [mth(honest)] } });
  add('two origins', h7, other7, {
    verdict: 'INVALID_INPUT',
    origin: null,
    stage: 'origins',
    reason: (first, second, [la]) =>
      la === 'A' ? `checkpoints have different origins: ${first.origin} vs ${second.origin}` : `checkpoints have different origins: ${second.origin} vs ${first.origin}`,
  });
  add('one checkpoint signed by a key that is not pinned', h7, unpinned7, {
    verdict: 'INVALID_INPUT',
    reason: (_first, _second, [, lb]) => `checkpoint ${lb} does not carry a valid origin-bound log signature for ${ORIGIN}`,
  });
  add('no key pinned for the origin', h3, h7, {
    verdict: 'CANNOT_CHECK',
    stage: 'origins',
    reason: () => `no trusted log key pinned for origin ${ORIGIN}`,
  }, { trust: trustOtherOnly });

  return {
    suite: COMPARISON_SUITE,
    note:
      'Comparisons of two signed checkpoints of one log. Each case gives the two checkpoints, a signed trust file ' +
      'with the trust root keys that verify it, and, where given, a consistency proof (sizes and base64 node hashes). ' +
      '`expect` is the whole report a comparison must give: the verdict, whether equivocation is proven, the origin, ' +
      'a summary of each checkpoint and the reason. The log has seven entries; its fork rewrote entry 1. Every case ' +
      'appears twice, the second time with the checkpoints in the other order. A conflict is proven only by the same ' +
      'size with different roots, a signed empty tree with another root, or proof nodes that rebuild the larger root ' +
      'and give another root at the smaller size; any other proof that does not verify is invalid input. Every key ' +
      'here is a test key made from the seed written beside it, used for these cases and nothing else.',
    test_keys: [root, log, otherLog, unpinned, witness].map((k) => ({
      label: k.label,
      kid: k.kid,
      seed_hex: k.seed.toString('hex'),
      note_verifier:
        k === log ? noteVerifierString(ORIGIN, NOTE_KEY_ED25519, rawOf(k)) : k === otherLog ? noteVerifierString(OTHER_ORIGIN, NOTE_KEY_ED25519, rawOf(k)) : null,
    })),
    log: { origin: ORIGIN, entries: ENTRIES, fork: { index: FORK_INDEX, entry: FORK_ENTRY } },
    cases,
  };
}

export async function comparisonVectorFiles(): Promise<{ 'checkpoint-comparison.json': string }> {
  return { 'checkpoint-comparison.json': vectorFileText(await generateComparisonVectors()) };
}
