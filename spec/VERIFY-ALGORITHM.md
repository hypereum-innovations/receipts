# Class-1 offline verification algorithm

Class-1 verification means deterministic offline checks of supplied
evidence against a local trust policy. A verifier MUST make no network
calls, consult no AI model and apply no ambient wall-clock heuristics.
Key validity depends on registration time (the log's signed integration
time bounded by the witness quorum, [step 5](#5-registration-time-and-key-validity)).
The issuer's clock and `Date.now()` play no part in that decision.

The [TypeScript](../cli/src/core/verify.ts) and [Rust](../verifier-rs/src/verify.rs)
implementations support the [capsule profile](PROFILE.md). Rust can also
run in a browser as WebAssembly. In this specification capitalized MUST,
MUST NOT, SHOULD and MAY have their BCP 14 meanings (RFC 2119 and RFC 8174).
In formulas `||` concatenates bytes, `\n` represents LF and `h''` is
an empty byte string.

## 1. Inputs and execution model

- A format 2 `.hvr` verification bundle (a deterministic CBOR map) or
  a raw SCITT transparent statement `S` with explicit checkpoint and
  proof inputs. Preserve the original file bytes.
- Pinned trust material `T`, either a [version 2 trust file](PROFILE.md#3-private-shards-public-anchor-log-and-version-2-trust-file)
  (`version: 2`, `keys`, `logs`, `issuers`, `witness_policy`,
  `required_checks` and, for signed files, `signature`) with separately
  pinned Ed25519 roots, or legacy v1 `TrustRoots`.
- Where applicable, detached payload, selective disclosure `D`, batch
  capsule and proof, consistency chain `(root0, proof0->C)` from an
  earlier root to a later checkpoint `C`, RFC 3161 TimeStampToken and
  trusted timestamp authority certificates, or bilateral confirmation
  with pinned counterparty keys.
  Checkpoint comparisons and Cedar/CEL policy replay have separate inputs.

A run ID identifies a verification run by the verifier build and selected
input bytes. [Step 9](#9-confirmation-equivocation-policy-and-run-id)
gives the formula and defines the four confirmation levels.

## 2. Check statuses, unavailable reasons and verdicts

Every check reports one of four statuses.

- `pass` means the check ran and the evidence held.
- `fail` means the check ran and found a violation.
- `skip` means the check did not run and policy did not require it.
- `unavailable` means the measurement could not complete. A structured
  `UnavailableReason` gives the reason.

| Reason | Meaning |
| --- | --- |
| `input_missing` | A required proof, receipt, checkpoint, trust file signature or detached payload is absent. |
| `unreachable` | The caller failed to fetch evidence before verification. The result carries `host` and `at` in whole Unix seconds. |
| `not_yet_witnessed` | Too few valid named witnesses have cosigned, or a required outside witness is missing. |
| `trust_root_missing` | A necessary key, trust root or witness policy is absent from the pinned material. |
| `unsupported` | The verifier cannot interpret a newer version or lacks a requested feature such as `cedar`, `cel` or `tuf`. An algorithm forbidden by policy fails. |
| `run_not_recorded` | The verifier has no valid run ID. |

Take the required set from policy, independently of which checks ran.
Convert an optional `unavailable` result to `skip`. Preserve passes
and failures. Check the run ID separately after this conversion.

1. Any `fail` gives `FAILED`, including a failed optional check.
2. Otherwise, a required check absent or other than `pass` gives
   `CANNOT_CHECK`. A missing or invalid run ID also gives `CANNOT_CHECK`.
3. Otherwise the verdict is `VERIFIED`.

## 3. Strict decoding rules

1. Deterministic CBOR (RFC 8949 Section 4.2.1) requires shortest integer
   and length encodings. Reject indefinite lengths, floating point,
   simple values other than boolean and null, invalid UTF-8, duplicate
   or out-of-order map keys and trailing bytes. Compare the encoded keys
   in bytewise lexicographic order. The TypeScript decoder starts at
   depth 0 and rejects nesting beyond depth 64.
2. For [signed notes](https://c2sp.org/signed-note) require valid UTF-8.
   Reject ASCII characters below U+0020 except LF. Do not repair invalid
   bytes with U+FFFD or strip a BOM. Split at the last `\n\n` and keep
   the first LF as part of the signed body. Each LF-terminated signature
   line has the form `— <name> <base64>`. A nonempty `<name>` excludes
   Unicode whitespace and the plus sign. A [checkpoint](https://c2sp.org/tlog-checkpoint)
   has a nonempty origin, canonical ASCII decimal tree size (`0` or
   `[1-9][0-9]*`, `<= 2^53 - 1`), a 32-byte root in base64 and optional
   extension lines. No body line may be empty.
3. For base64 use the RFC 4648 Section 4 alphabet, exact `=` padding and
   zero trailing pad bits. Reject whitespace or other noncanonical forms.
4. An Ed25519 note verifier key has form
   `<name>+<8-lowercase-hex-key-id>+<base64(algByte || 32-byte-ed25519-pub)>`.
   Split on the first two plus signs. Use `algByte = 0x01` for logs,
   `algByte = 0x04` for `cosignature/v1` witnesses. The key ID is
   `SHA-256(name || "\n" || algByte || pub)[0..4]`, the first four bytes
   with the name encoded in UTF-8. Match both name and ID on signatures.
   The v2 trust parser checks the derived ID and lowercase spelling.
   The legacy note parser accepts either hex case and uses the supplied
   ID. It also supports P-256 log signatures (type `0x02`).

See the [decoder cases](conformance/strict-decoding.json).

## 4. Verification pipeline

The nine steps below group the checks by their dependencies. Report
order can differ. For example, the TypeScript report inserts
`key_validity` after `signature` once registration evidence is available.

### 1. Trust file and root signature

For `trust_file`, parse the version 2 fields with `parseTrustFileV2`.
Reject unknown fields, repeated key IDs, origins, issuers, witness names
or required checks, and keys shared between log or issuer records.
Detect duplicate object member names before converting JSON to a map.
The TypeScript CLI uses `JSON.parse`, which already collapses those
duplicates.

A `kid` has 1 to 128 base64url characters. Check the decoded COSE_Key's
ID (or RFC 9679 thumbprint when absent) and algorithm against the key
record. Resolve log and issuer references within the file. Require
EdDSA log keys and a quorum from 1 through the number of named
witnesses. Check each witness's name, key type and ID.

Every v2 `required_checks` list MUST include `envelope`, `issuer_identity`,
`signature`, `capsule`, `inclusion` and `checkpoint_signature`.
These are also the v1 requirements, with `witness_quorum` added for v1
when a witness policy is pinned. The other selectable v2 checks are
`trust_file`, `key_validity`, `pq_countersignature`, `batch_inclusion`,
`effect_binding`, `disclosure`, `anchor_inclusion`, `witness_quorum`,
`witness_independence` and `timestamp`.

Verify the Ed25519 signature with the separately pinned root selected
by `signature.kid`. The signed input is the UTF-8 encoding of
`"hivemind-receipts-trust-file/v2\n" || canonicalJson(fileWithoutSignature)`.
For [canonical JSON](../cli/src/core/canonical-json.ts), sort object keys
recursively by UTF-16 code unit, preserve array order and serialize
compactly with JSON string and number escaping as in `JSON.stringify`.
The TypeScript CLI combines `BUILT_IN_TRUST_ROOTS` with `--trust-root`
keys. A bad signature gives `trust_file = fail`. An unpinned signing
root gives `trust_file = unavailable(trust_root_missing)`. Signed v2
files cannot omit this requirement by editing their check list.

A missing signature gives `unavailable(input_missing)`. If `trust_file`
is required this prevents `VERIFIED`. The core permits `skip` for an
explicitly unsigned file whose policy omits the check. By default the
TypeScript CLI requires v2 pinning and refuses unsigned embedded v1
material. An explicit `--trust` file takes precedence over embedded
trust. The `--allow-unpinned` option can relax the CLI's unsigned-file
rule. It cannot turn a failed signature into a pass.

### 2. Envelope

Decode `S` as deterministic CBOR. A tagged `COSE_Sign1` (tag 18,
`0xd2 0x84`) contains `[protectedBytes, unprotectedMap, payload, signature]`.
Decode the protected map from the original byte string. Preserve those
bytes for signature verification. The statement parser also reads an
untagged array. A newer bundle version gives `unavailable(unsupported)`
for `envelope`. A malformed envelope fails.

### 3. Receipt, origin binding, inclusion and witness quorum

1. Compute `L = SHA-256(0x00 || leafBytes(S))`. For `leafBytes(S)`
   remove `394` and `-25900` from the unprotected header, preserve
   everything else and encode again with tag 18. For a batch this is
   the signed batch statement. Step 8 checks the separate capsule path.
2. Parse the attached receipt(s) in `unprotected[394]` as described in
   [the profile](PROFILE.md#log-receipts). Try candidates until one
   verifies. A missing receipt is `input_missing` because it can be
   removed without touching the issuer's signature. A supplied set
   with no verifying receipt against the supplied checkpoint fails
   `inclusion`.
3. Bind a format 2 receipt's `iss` to the checkpoint origin to prevent
   cross-log substitution. With v2 trust, `logKid`, the receipt's `kid`,
   MUST identify the exact key for that origin in `T.logs`, allowing
   inheritance from the shard's anchor. Legacy v1 uses its pinned log
   key map. A format 1 receipt need not name the origin in `iss`.
4. Follow RFC 9162 Section 2.1.3.2 from the zero-based leaf index.
   For an interior node use `SHA-256(0x01 || left || right)`.
   Require the path to end at the root for the stated tree size.
   Both receipt formats use Ed25519 over
   `CBOR(["Signature1", protectedBytes, h'', root])`. Match size and
   root to the checkpoint or verify a consistency proof from the
   receipt-time root to a later checkpoint (RFC 9162 Section 2.1.4.2).
   Reject an embedded receipt payload, in both formats.
5. For `checkpoint_signature` require a valid pinned log signature
   over the exact checkpoint body including its final LF. The signed
   note's signature field decodes to the four-byte key ID followed by
   the signature. The name MUST match the origin. For a shard checkpoint,
   use the regional anchor's Ed25519 public key with the shard origin
   as the note name. Recompute the note key ID under that name, even
   if the shard has its own entry in `T.logs`. The log key window in
   step 5 applies to the receipt's `logKid`.
6. Count witnesses on this checkpoint or, for a shard, on the newest
   verified anchor checkpoint in step 4. A witness signature field
   contains the key ID, an unsigned 8-byte big-endian timestamp `t`
   and an Ed25519 signature over the UTF-8 bytes
   `cosignature/v1\ntime <t>\n<checkpoint-body>`, with decimal Unix
   seconds. For `witness_quorum` require `witness_policy.quorum` distinct
   named valid cosigners from the pinned policy. A shortfall gives
   `unavailable(not_yet_witnessed)`. A witness can be late, and the
   log signature does not protect the cosignature lines from removal.
7. For `witness_independence` under v2, at least one valid witness
   must have `independent: true` and an operator different from the
   log's. No qualifying cosignature gives `not_yet_witnessed`, which
   becomes `skip` if optional. Distinct names alone cannot prove
   separate control of the keys.

The [text policy codec](../cli/src/core/checkpoint.ts) also reads
a `quorum <k>` line and one `witness <note-verifier-string>` per
witness. This form does not encode the operator metadata used in v2.

### 4. Public anchor log inclusion

For a private shard check `anchor_inclusion` in its regional anchor,
for example `receipts.hivemindax.com/log/<region>/<gen>`. Require the
correct parent origin and verify its checkpoint signature. The leaf
data MUST be the exact three lines `<origin>\n<size>\n<rootHash>\n`
of the signed shard checkpoint body, without BOM or signatures.
A key-event statement cannot replace those bytes.

Hash the body with prefix `0x00` and verify the RFC 9162 path at the
supplied index and size. For each newer anchor checkpoint verify the
origin, signature, both consistency proof sizes and the connection
between roots. Count cosignatures only after establishing that connection.
A missing anchor proof leaves inclusion unmeasured.

### 5. Registration time and key validity

Let `Q` be the policy quorum. Keep the latest valid timestamp per named
witness and sort the times `w_0 <= w_1 <= ... <= w_{m-1}`. With at
least `Q` witnesses take the Qth earliest, `q = w_{Q-1}`. When outside
witnessing is required and qualifying signatures exist, raise `q` to
at least the earliest such time. Using the earliest of all times for
`Q > 1` would let one witness backdate a quorum.

Let `i` be the log-signed `iat` of the receipt that verified. Registration
time `registered_at` is `min(i, q)` if quorum time exists, otherwise
`i`. It is null without a verified receipt time. The issuer's timestamp
cannot supply it.

- For `issuer_identity` resolve the statement `kid` in `T`. If the
  claimed v2 issuer lists every key (`complete = true`), an unknown
  key fails. An incomplete list (`complete = false`) or unknown issuer
  record with an unknown key gives `unavailable(trust_root_missing)`.
  V2 identifies the issuer by opaque ID and optional verified domain.
- Legacy v1 uses `cose_key` for the key. `revoked: true` fails
  `issuer_identity`. Its identity tiers are `T0` (self-declared), `T1` (domain control checked), `T2`
  (legal identity checked) and `T3` (qualified key in certified hardware
  under a verified legal identity). The display names the domain at
  T1 and the legal entity and legal entity identifier (LEI) at T2 and T3.
- For v2 `key_validity` check both issuer and verified receipt log
  key in `T.keys`. Without a verified receipt time the window cannot
  be checked. Require `registered_at >= valid_from`. Use `q` if
  available, otherwise `i`, for the upper bound. It MUST precede
  both `valid_until` and `revoked_at` where set. Equality fails.
  Without quorum time, this reduces to `registered_at < revoked_at`
  for a key with a revocation. Comparing only the earlier time to
  revocation in the quorum case would let a compromised
  log backdate its receipt despite a later witness quorum.

### 6. Statement signature and post-quantum countersignature

For `signature` match the protected algorithm to the pinned issuer key.
Verify `CBOR(["Signature1", protectedBytes, h'', payload])` with the
embedded or separately supplied payload. Operator keys require `EdDSA`
(Ed25519, -8). External issuer keys can also use `ES256` (P-256, -7),
`ES384` (P-384, -35), `ML-DSA-44` (-48), ML-DSA-65 (-49) or ML-DSA-87
(-50). ECDSA signatures use fixed-width `r || s`.

For `pq_countersignature`, read `unprotected[7]` as an array of
`[counterProtectedBytes, {}, signature]` tuples. Check the countersigner
ID and algorithm and verify
`CBOR(["CounterSignature", protectedBytes, counterProtectedBytes, h'', statementSignature])`.
In v2, ML-DSA keys assigned to neither a log nor an issuer serve as
countersigners. Legacy v1 can use a classical countersigner. The check
name alone does not establish a post-quantum signature.
With pinned countersigners, at least one matching countersignature must
verify. Missing or tampered evidence then fails if none verifies.
With no pinned countersigner the result is `trust_root_missing`,
normally a `skip`.

### 7. RFC 3161 timestamp token

For `timestamp` parse `timestampToken` as a DER RFC 3161 `TimeStampToken`
(CMS `SignedData` carrying ASN.1 `TSTInfo`). Match the message imprint
to SHA-256 of the anchor checkpoint body, otherwise the checkpoint body,
otherwise the statement leaf bytes. Without a trusted timestamp authority
(TSA) certificate a supplied token gives `trust_root_missing`.

Check signed attributes when present, signer identity and CMS signature, timestamping
extended key usage and the X.509 chain to a pinned certificate at
`genTime`. The [TypeScript validator](../cli/src/core/rfc3161.ts)
supports RSA PKCS#1 v1.5 and ECDSA, rejects SHA-1 and reports the verified
time in the check detail. A token alone establishes neither the action's
execution time nor a legal qualification of the TSA. The [Rust
validator](../verifier-rs/src/rfc3161.rs) checks the timestamping usage
without requiring the critical flag. It can verify the signature
directly on `TSTInfo` if signed attributes are absent.

### 8. Capsule, effect binding and selective disclosure

For `capsule` decode profile 1 or 2 and recompute `capsule_id` from
the canonical CBOR core without that field. Check the [profile rules](PROFILE.md#2-capsule-profiles-1-and-2).
For `batch_inclusion` check the inner capsule's RFC 9162 path over its
exact payload bytes against the signed batch root. Its tree size must
equal the batch count. A valid batch signature alone cannot establish
membership of a particular capsule.

For `effect_binding` a `confirmed` effect requires `executed` and a
`response_digest`. For `disclosure` match the capsule ID and check the
[commitments](PROFILE.md#commitments-and-selective-disclosure) over exact
canonical CBOR. In profile 1 check `SHA-256(salt) == salt_commitment`
before checking HMACs. In profile 2 each disclosed field has its own
salt. Verify its HMAC directly. The verifier has no master salt with
which to repeat the derivation. The [draft](draft-hypereum-scitt-agent-action-00.md)
requires a constant-time comparison for equal-length digests. Two
comparisons follow that rule in both verifiers: the profile 1 salt
commitment and each field commitment. Each compares the UTF-8 bytes of
the two digest strings, refuses unequal lengths first, and passes equal
lengths to `timingSafeEqual` from `node:crypto` in TypeScript and to
`subtle::ConstantTimeEq` in Rust. Nothing is claimed for the timing of a
WebAssembly engine, or for the HMAC and hexadecimal steps that produce
the digest before the comparison.

### 9. Confirmation, equivocation, policy and run ID

Use the [confirmation checks](../cli/src/core/bilateral.ts), ignoring
a self-asserted level. Read the resulting level alongside the verdict.

- `W0` means at most a self-assertion. It is also the fallback if
  signature or capsule checks did not pass.
- `W1` requires passed signature, capsule and effect binding checks and
  a signed request digest with a confirmed response digest. It can
  coexist with failures elsewhere.
- `W2` requires W1 evidence, no failed check and a valid counterparty
  signature over the capsule and effect digests (COSE or RFC 9421).
  A supplied invalid confirmation fails `bilateral_confirmation`.
- `W3` takes precedence. Signature and capsule must pass, no check may
  fail and either `timestamp` must pass or `anchor_inclusion`,
  `witness_quorum` and `witness_independence` must all pass. This does
  not require W1 observation or a W2 counterparty signature.

The separate [`verifyEquivocation`](../cli/src/core/equivocation.ts)
comparison requires valid log signatures on `(C1, C2)` for the same
origin. Missing trust gives `CANNOT_CHECK`. Malformed notes, different
origins and bad signatures give `INVALID_INPUT`. If `C1.treeSize == C2.treeSize`
and `C1.rootHash != C2.rootHash` the signatures prove a conflict
(`EQUIVOCATION_PROVEN`). Matching valid roots give `CONSISTENT`.

For `0 < C1.treeSize < C2.treeSize` a missing consistency proof gives
`CANNOT_CHECK`. A proof for other sizes gives `INVALID_INPUT`. A proof
for the two sizes is read under RFC 9162 Section 2.1.4.2. If its path
has the length the sizes require and its nodes rebuild both signed
roots, the result is `CONSISTENT`. If its nodes rebuild the root of
`C2` and give a root for `C1.treeSize` other than the root of `C1`,
the two signed checkpoints cover histories that cannot both be one
append-only log, and the result is `EQUIVOCATION_PROVEN`. Leaves and
nodes are hashed under different prefixes (RFC 9162 Section 2.1.1) and
the sizes fix the shape of the path, so nodes that rebuild the root of
`C2` are that tree's nodes unless SHA-256 collides. Any other proof
gives `INVALID_INPUT`: its nodes are not shown to belong to the tree of
`C2`, so it shows nothing about the log. When `C1.treeSize` is a power
of two, the computation starts from the root of `C1` itself, so a
standard proof cannot show a conflict: a fork between such checkpoints
appears only as a proof that does not verify (`INVALID_INPUT`).
An empty tree must have root `SHA-256(h'')`. A valid empty tree needs
no proof of extension. If supplied, the proof must have the two matching
sizes and an empty path. A malformed proof from an empty tree gives
`INVALID_INPUT`.

[Optional Rust policy checks](../verifier-rs/src/replay.rs) evaluate
Cedar or CEL separately from receipt verification. Missing build support
gives `unavailable(unsupported)`.

Compute the verification run identifier as

`run_id = "vrun_" + hex(sha256(verifier_build_id || sha256(statement) || sha256(checkpoint) || sha256(trust_roots)))`.

Use raw inner hashes, lowercase hexadecimal output and UTF-8 text.
For separate inputs use the exact statement bytes, trim the checkpoint
text and replace CRLF with LF for this digest alone. For a format 2
bundle use the exact bundle bytes and an empty checkpoint. Use the
trust file's canonical JSON including its signature. Separately pinned
root keys and optional external inputs are outside this formula.

The build ID can be the SHA-256 hex digest of the verifier artifact.
TypeScript falls back to the verifier source when no bundle is found
and to `unavailable` if it cannot read the artifact. Rust can bind
the running binary or WebAssembly bytes. Its default is a configured
source digest or a digest of the package name and version. Different
builds can give different IDs for the same evidence.

Require `vrun_` followed by 16 to 64 lowercase hex digits. Failure
records `unavailable(run_not_recorded)` on `run_id`. This check is
independent of `required_checks`. It checks syntax and does not
establish that a record of the run was saved.
