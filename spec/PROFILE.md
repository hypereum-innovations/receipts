# Agent Action Capsule profile on SCITT

The issuer signs a record of an action. A transparency log signs a Merkle
root. A SCITT Transparent Statement carries the signed record and a receipt
linking it to the root. The capsule profile describes that record. Receipt
format, bundle version and trust file version are separate choices.

Class-1 verification means deterministic offline checks of supplied evidence
and trust policy, without a model, a network call or a clock reading.
The [verification algorithm](VERIFY-ALGORITHM.md) defines the checks,
their results and how to reconstruct the signed bytes. In this profile
the capitalized requirement words MUST, MUST NOT, SHOULD and MAY have
their BCP 14 meanings (RFC 2119 and RFC 8174). In formulas `||` denotes
byte concatenation and `\n` one LF byte.

## 1. Envelope, receipt formats and `.hvr` bundle

### Signed statement

A statement uses `COSE_Sign1` (RFC 9052, CBOR tag 18). The issuer signs
deterministic CBOR (RFC 8949 Section 4.2, bytewise map key order per
Section 4.2.1). The JCS (RFC 8785) JSON view is for developers.

- Protected headers identify `alg` (`1`), `content-type` (`3`,
  `application/vnd.hivemind.agent-action-capsule+cbor`), the UTF-8 bytes
  of the key ID `kid` (`4`) and CWT claims (`15`, RFC 9597). Claims are
  `iss` (`1`, issuer), `sub` (`2`, subject) and `iat` (`6`, issuance time
  in whole Unix seconds). The subject is the `action_id` in the vectors.
  The local hook can use `capsule_id`. Neither identifies a signing key.
- The unprotected header can carry COSE receipts (`394`, RFC 9942) and
  countersignatures (`7`, legacy hybrid signature, see RFC 9338).
  Private label `-25900` is reserved for timestamp tokens. A verifier
  excludes that label and the receipts when reconstructing the log entry.
- For a detached statement payload the caller MUST supply the original
  bytes separately. Verify the signature and the content address
  `capsule_id`. For a known key and matching allowed algorithm,
  a missing detached payload gives `signature = unavailable(input_missing)`
  and prevents verification.
  Supplying both is a profile error, and the signature check fails.

### Log receipts

`unprotected[394]` holds an array of byte strings, one per receipt.
Both formats MUST use a detached payload (`null` on the wire). The
`Sig_structure` has `context = "Signature1"`, `body_protected = protected`
(the original protected bytes), `external_aad = b""` and a 32-byte
payload, the root recomputed from the individual inclusion proof
`(treeSize, leafIndex, hashes)`. The leaf hash is
`H(0x00 || statement-leaf-bytes)` with SHA-256 for `H`. See
RFC 9942 Section 5.2.1.

1. Format 1 reads receipts from the legacy public log. The protected
   header carries `alg` (`1`), content type `application/scitt-receipt+cose`
   (`3`), `kid` (`4`), `vds = 1` (`395`, `RFC9162_SHA256`) and CWT claims
   (`15`) with `iss` (`1`), `sub` (`2`) and `iat` (`6`). Missing or
   ill-typed issuer and time claims yield no value. A protected receipt
   content type or a protected proof header identifies this format.
   Read the first proof under `-1` in unprotected `vdp` (`396`), falling
   back to protected `396`. Older inline proofs
   `-1: [treeSize, leafIndex, hashes...]` are also accepted.
2. Format 2 allows one log signature per batch on a private shard.
   Tag 18 is required. The protected header MUST contain exactly `alg`
   (`1`), nonempty `kid` (`4`), `vds = 1` (`395`) and CWT claims (`15`)
   with only `iss` (`1`, nonempty shard origin) and `iat` (`6`,
   integration time in nonnegative whole Unix seconds). Omitting `sub`
   (`2`) lets the entries share the same header and signature.
   The unprotected header MUST contain only `vdp` (`396`), with only
   key `-1` and exactly one proof.

Each wrapped proof is a byte string encoding `[treeSize, leafIndex, hashes]`
in CBOR. The size is positive, `0 <= leafIndex < treeSize`, both
integers fit in 53 bits and the path is an array of 32-byte hashes
ordered from leaf to root. See the [codec cases](conformance/format2/codec.json).

### Verification bundles

A format 1 `.hvr` is the bare transparent statement. The verifier
needs a separate checkpoint. A format 2 `.hvr`
(`application/vnd.hivemind.receipt-bundle+cbor`) starts directly with
a deterministic CBOR map. Its required fields are `v` (integer 2)
and `statement` (nonempty `bstr`). The following additional fields are
optional in the codec. A missing proof can prevent verification even
when decoding succeeds. Unknown fields are rejected.

| Field | Encoding |
| --- | --- |
| `shard_checkpoint` | Signed shard checkpoint, nonempty `tstr` |
| `anchor_inclusion` | `[treeSize, leafIndex, hashes]` for the shard checkpoint body in the regional tree |
| `anchor_checkpoint` | Signed regional checkpoint with witness cosignatures, nonempty `tstr` |
| `anchor_consistency` | Nonempty array of `[checkpoint, [firstSize, secondSize, hashes]]` steps to newer anchor checkpoints |
| `timestamp_token` | RFC 3161 token, nonempty DER `bstr` |
| `counterparty_confirmation` | Nonempty `bstr` containing confirmation JSON |

The caller supplies trust material, disclosure, batch membership and
fetch failure details separately. A bundle cannot establish its own trust.
The TypeScript JSON view omits `counterparty_confirmation`. Keep the
original CBOR when exchanging this evidence.

## 2. Capsule profiles 1 and 2

The [capsule grammar](conformance/cddl/capsule.cddl) describes the
deterministic CBOR map. The [TypeScript definition](../cli/src/core/capsule.ts)
also describes optional links between records.

- `profile` identifies `urn:hivemind:receipts:capsule:1` (read only)
  or `urn:hivemind:receipts:capsule:2` (current builder).
- `capsule_id` is `sha256:<hex>`, the lowercase SHA-256 digest of the
  canonical CBOR payload map without `capsule_id`. Insert it before
  signing. The separate JSON digest uses the same omission.
- `action_id` is a ULID matching `[0-9A-HJKMNP-TV-Z]{26}`. A retry
  links to an earlier action via `retry_of`. Optional `session_id`
  and nonnegative `sequence_number` group and order records.
  `phase` can be `intent`, `outcome` or `confirmation`.
- `agent` and `principal` describe the actor and on whose behalf it
  acts. `operation` gives the kind, `method`, optional commitment to the
  target and `risk_tier`. The tiers are `read`, `write`, `destructive`,
  `financial` and `external_communication`.
- `disposition` can identify the authorization `authority` and carry
  decision and approval digests and a `break_glass` flag.
  `verdict_class` is one of `executed`, `blocked`, `denied`, `errored`,
  `engine_failure` and `timed_out`.
- Optional `effect` has a `status` of `confirmed`, `asserted` or `none`,
  with optional `response_digest` and `summary_commitment` subject to
  the confirmed effect rule below.
- `causality` can link parents, a mission root, traces, tasks
  (`causality.a2a_task_id`) and requests.
  `assurance` gives `ledger_mode` (`standalone | chained | anchored`)
  and `attestation_mode`. `privacy` gives the disclosure policy ID and
  salt commitment. `issued_at` is the issuer's clock reading.

### Commitments and selective disclosure

Generate a fresh 256-bit record salt `M`. Both profiles store its
SHA-256 digest as `privacy.salt_commitment`. For each field use its UTF-8
name `f` and the exact deterministic CBOR bytes `cbor_encode(v)` of the
value `v`. Do not normalize Unicode.

| Field name | Signed commitment |
| --- | --- |
| `principal.subject` | `principal.subject_commitment` |
| `operation.target` | `operation.target_commitment` |
| `request` | `request_digest` |
| `response` | `effect.response_digest` |
| `effect.summary` | `effect.summary_commitment` |

1. Profile 1 uses the same `salt_f = M` for every field. The off-log
   disclosure `{capsule_id, salt, fields}` reveals the record-wide
   `salt`, so a recipient can test guesses for other fields.
2. Profile 2 derives each field salt from the 32-byte master secret
   `M` (`master_salt`) using
   `salt_f = HMAC-SHA-256(M, "hivemind-receipts/capsule:2/field-salt" || 0x00 || f)`.
   The disclosure supplies `{capsule_id, salts: {f: salt_f}, fields: {f: v}}`.
   Disclosing one salt does not supply the salts needed to test other
   commitments. Reject a record-wide `salt`, an extra salt or a missing
   salt for a disclosed field.

In both profiles the commitment is
`HMAC-SHA-256(salt_f, f || 0x00 || cbor_encode(v))`, encoded like
`capsule_id`. A disclosed salt is 32 bytes encoded as unpadded base64url.

### Invariants

1. An issuer MUST emit a signed capsule for every verdict, including
   refusals and timeouts.
2. A confirmed effect (`effect.status == "confirmed"`) MUST have
   `verdict_class == "executed"` and carry `effect.response_digest`.
   Checking the digest's form alone cannot establish what the target did.
3. An issuer MUST claim `anchored` only with a verified SCITT receipt.
   A private shard also requires verified public anchor log inclusion.
   A relying party enforcing this rule MUST require the corresponding
   checks in its policy.
4. Class-1 verification MUST use no model, network or wall-clock heuristic.
5. Every check reports `pass`, `fail`, `skip` or `unavailable` with a
   [structured reason](VERIFY-ALGORITHM.md#2-check-statuses-unavailable-reasons-and-verdicts)
   for the last status. The overall verdict is `VERIFIED`, `FAILED`
   or `CANNOT_CHECK`.
6. For unlinkable presentations of selected attributes an issuer MAY
   separately use BBS signatures. The [fixtures](conformance/SOURCES.md)
   use `draft-irtf-cfrg-bbs-signatures-09`, `BLS12-381-SHA-256`, API ID
   `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_`.
   The command lines do not verify BBS presentations.

## 3. Private shards, public anchor log and version 2 trust file

A workspace writes to a private shard. Its opaque shard ID must not
identify the workspace. Each generation uses a new log key and origin.
A shard checkpoint in the regional log omits the statement bytes.
The shard origin appends `/shard/<id>` to `<host>/log/<region>/<generation>`.
The host is a lowercase DNS name with at least two labels. The region
matches `[a-z]{2}[a-z0-9]{0,14}`, the generation `[1-9][0-9]{0,8}`
and the shard ID `[a-z0-9]{16,64}`. A first generation regional log
has the form `receipts.hivemindax.com/log/<region>/1`. The
[anchor entry parser](../cli/src/core/shard.ts) distinguishes two kinds of entry.

1. A shard checkpoint anchor is the exact 3-line UTF-8 body
   `<shard-origin>\n<size>\n<base64(root)>\n` without signature lines
   or BOM. Its first three fields are `<iss>\n<treeSize>\n<base64(root)>`
   in receipt notation. Keep the final LF when hashing. Repeated entries
   can reveal changes in a shard's size.
2. A key event is a tagged `COSE_Sign1` (`0xd2`), EdDSA with an empty
   unprotected map and content type `application/vnd.hivemind.receipts.key-event+json`.
   Its canonical JSON payload has type `hivemind-receipts-key-event/v1`.
   The role is issuer, log or witness. `anchor_origin`, `kid` and
   `effective_at` match the CWT issuer, subject and time respectively.
   The region matches the anchor. An `activated` event needs `public_key`
   and `valid_from`. A `revoked` event needs a reason.

The profile's proposed trust file media type is
`application/vnd.hivemind.receipts-trust+json`. The [HTTP API](openapi-receipts.yaml)
uses `application/json`. Version 2 uses a JSON object with these fields.

- `version: 2` and `keys` with `kid`, `alg`, base64url `public_key`
  (a COSE_Key), `valid_from` and optional `valid_until`, `revoked_at`
  and end reason. Times are whole Unix seconds.
- `logs` containing `origin`, `kid` and `operator`. A shard can inherit
  its regional log's key and operator.
- `issuers` containing `id`, `keys[]` (key IDs), `complete: boolean`
  and optional `verified_domain`.
- `witness_policy` with `quorum` and `witnesses`. Each witness has a
  `name`, verifier `key`, `operator` and `independent` flag.
- `required_checks` and, for signed files, `signature` with `kid`, `alg`
  and `value`. Verify the Ed25519 signature against a separately pinned
  trust root (`--trust-root`). See [step 1](VERIFY-ALGORITHM.md#1-trust-file-and-root-signature).

## 4. Public action line

[`actionLine`](../cli/src/core/action-line.ts) uses only signed
structural fields. It covers all 30 combinations of the 5 risk tiers
and 6 verdict classes, plus the `with <method>` clause from
`operation.method`. It reads no salt or disclosure. An unknown tier
or verdict, missing method or method with a control character (Cc)
gives `no_line`. The HTML form escapes the method and isolates its
direction with `bdi`. For plain text, `actionLinePlainText` also removes
format controls and U+2028 and U+2029. See [the cases](conformance/action-lines.json).

The verdict classes have no word for a call that was allowed and is about
to be sent. A hosted MCP call signs that intention with `phase: intent`,
the extension `io.hivemind.outcome: pending`, the verdict `errored`, which
claims no effect, and one tab (U+0009) after the tool's name in
`operation.method`. The tab makes this function give `no_line`, so no
program prints the sentence of a verdict that does not apply. The name of
the tool is the method without that tab. The outcome has a receipt of its own.
The verdict of an intention has no meaning: leave intentions out of any
count of errors or of actions done.

A hosted MCP call to a tool whose risk tier nobody configured is treated
as a write: its signed `risk_tier` is `write`, which says how the call was
treated and not what the tool did. Its two receipts carry
`io.hivemind.risk_tier_basis: default` and the same tab after the tool's
name, so this function gives `no_line`; the pages of Hivemind Receipts say
"Called X through the proxy." With a tier that somebody configured the
extension is `configured` and the method has no tab in the second receipt.

The same two words stand in every receipt that the service signs from
`POST /v1/receipts`: `configured` when the caller sent a `risk_tier`,
`default` with the tab when he left it out. The gate for external agents
guesses the tier from the name of the tool, so its receipts say `default`.

A receipt without `io.hivemind.risk_tier_basis` does not say whose tier it
has. With the tier `write` from `POST /v1/receipts`, and with any tier from
the gate, the pages say "Called X." and that the tier was not stated: for
`write`, "Not stated. Treated as a write."

## 5. Batches, graphs and versioning

- Batch profile `urn:hivemind:receipts:capsule-batch:1` signs one
  RFC 9162 root over a nonempty ordered group of up to 4,096 capsule payloads.
  Each capsule has its own inclusion path. The [batch](../cli/src/core/batch.ts)
  records `profile`, `batch_root`, `count`, `first_action_id`,
  `last_action_id`, `window_start` and `window_end`.
- A mission causal graph root is SHA-256 over the canonical CBOR list
  of sorted capsule IDs. A capsule can carry it as `causality.mission_root`.
  The public verifier has no separate graph registration check.
- Breaking changes require a new profile URI. For a recognized future
  version the corresponding check reports `unavailable(unsupported)`,
  preventing a `VERIFIED` verdict when required.

## 6. Verification

The [TypeScript verifier](../cli/src/core/verify.ts) and [Rust verifier](../verifier-rs/src/verify.rs)
(native and browser WebAssembly) use the [conformance suite](conformance/vectors.json).
The Python, Go and Java SDKs are outside this repository. For examples see
[`vectors.json`](conformance/vectors.json),
[`format2/vectors.json`](conformance/format2/vectors.json),
[`format2/codec.json`](conformance/format2/codec.json),
[`strict-decoding.json`](conformance/strict-decoding.json),
[`cbor-gocose.json`](conformance/cbor-gocose.json),
[`action-lines.json`](conformance/action-lines.json)
and [`archive-v1/archive.json`](conformance/archive-v1/archive.json).
