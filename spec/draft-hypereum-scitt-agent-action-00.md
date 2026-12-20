---
title: "SCITT Agent Action Receipts and Transparent Capsule Profile"
abbrev: "SCITT Agent Action Receipts"
docname: draft-hypereum-scitt-agent-action-00
v: 3
stand_alone: true
category: std
ipr: trust200902
area: Security
stream: IETF
date: 2026-12-14

author:
 -
    ins: G. De Lillo
    name: Giovanni De Lillo
    organization: Hypereum Ltd
    street: 71-75 Shelton Street, Covent Garden
    city: London
    code: WC2H 9JQ
    country: United Kingdom
    email: security@hivemindax.com
    uri: https://receipts.hivemindax.com

normative:
  RFC2119:
    title: "Key words for use in RFCs to Indicate Requirement Levels"
    author:
      - ins: S. Bradner
    date: 1997-03
    seriesinfo:
      RFC: "2119"
      DOI: 10.17487/RFC2119
  RFC8174:
    title: "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"
    author:
      - ins: B. Leiba
    date: 2017-05
    seriesinfo:
      RFC: "8174"
      DOI: 10.17487/RFC8174
  RFC8610:
    title: "Concise Data Definition Language (CDDL): A Notational Convention to Express Concise Binary Object Representation (CBOR) and JSON Data Structures"
    author:
      - ins: H. Birkholz
      - ins: C. Vigano
      - ins: C. Bormann
    date: 2019-06
    seriesinfo:
      RFC: "8610"
      DOI: 10.17487/RFC8610
  RFC8949:
    title: "Concise Binary Object Representation (CBOR)"
    author:
      - ins: C. Bormann
      - ins: P. Hoffman
    date: 2020-12
    seriesinfo:
      RFC: "8949"
      DOI: 10.17487/RFC8949
  RFC9052:
    title: "CBOR Object Signing and Encryption (COSE): Structures and Process"
    author:
      - ins: J. Schaad
    date: 2022-08
    seriesinfo:
      RFC: "9052"
      DOI: 10.17487/RFC9052
  RFC9162:
    title: "Certificate Transparency Version 2.0"
    author:
      - ins: B. Laurie
      - ins: E. Messeri
      - ins: R. Stradling
    date: 2021-12
    seriesinfo:
      RFC: "9162"
      DOI: 10.17487/RFC9162
  RFC9597:
    title: "CBOR Web Token (CWT) Claims in COSE Headers"
    author:
      - ins: T. Looker
      - ins: M.B. Jones
    date: 2024-06
    seriesinfo:
      RFC: "9597"
      DOI: 10.17487/RFC9597
  RFC9679:
    title: "CBOR Object Signing and Encryption (COSE) Key Thumbprint"
    author:
      - ins: K. Isobe
      - ins: H. Tschofenig
      - ins: O. Steele
    date: 2024-12
    seriesinfo:
      RFC: "9679"
      DOI: 10.17487/RFC9679
  RFC9942:
    title: "CBOR Object Signing and Encryption (COSE) Receipts"
    author:
      - ins: O. Steele
      - ins: H. Birkholz
      - ins: A. Delignat-Lavaud
      - ins: C. Fournet
    date: 2026-06
    seriesinfo:
      RFC: "9942"
      DOI: 10.17487/RFC9942
  RFC9943:
    title: "An Architecture for Trustworthy and Transparent Digital Supply Chains"
    author:
      - ins: H. Birkholz
      - ins: A. Delignat-Lavaud
      - ins: C. Fournet
      - ins: Y. Deshpande
      - ins: S. Lasker
    date: 2026-06
    seriesinfo:
      RFC: "9943"
      DOI: 10.17487/RFC9943
  RFC9964:
    title: "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)"
    author:
      - ins: M. Prorock
      - ins: O. Steele
    date: 2026-05
    seriesinfo:
      RFC: "9964"
      DOI: 10.17487/RFC9964
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard
    author:
      org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: PUB 204
    target: https://doi.org/10.6028/NIST.FIPS.204

informative:
  RFC3161:
    title: "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)"
    author:
      - ins: C. Adams
      - ins: P. Cain
      - ins: D. Pinkas
      - ins: R. Zuccherato
    date: 2001-08
    seriesinfo:
      RFC: "3161"
      DOI: 10.17487/RFC3161
  RFC4998:
    title: "Evidence Record Syntax (ERS)"
    author:
      - ins: T. Gondrom
      - ins: R. Brandner
      - ins: U. Pordesch
    date: 2007-08
    seriesinfo:
      RFC: "4998"
      DOI: 10.17487/RFC4998
  RFC8785:
    title: "JSON Canonicalization Scheme (JCS)"
    author:
      - ins: A. Rundgren
      - ins: B. Jordan
      - ins: S. Erdtman
    date: 2020-06
    seriesinfo:
      RFC: "8785"
      DOI: 10.17487/RFC8785
  RFC9338:
    title: "CBOR Object Signing and Encryption (COSE): Countersignatures"
    author:
      - ins: J. Schaad
    date: 2022-12
    seriesinfo:
      RFC: "9338"
      DOI: 10.17487/RFC9338
  RFC9380:
    title: "Hashing to Elliptic Curves"
    author:
      - ins: A. Faz-Hernandez
      - ins: S. Scott
      - ins: N. Sullivan
      - ins: R. S. Wahby
      - ins: C. A. Wood
    date: 2023-08
    seriesinfo:
      RFC: "9380"
      DOI: 10.17487/RFC9380
  I-D.emirdag-scitt-ai-agent-execution:
    title: "AI Agent Execution Profile of SCITT"
    author:
      - ins: P. Emirdag
        name: Pinar Emirdag
      - ins: D. Feichtinger
        name: Daniel Feichtinger
    date: 2026-10-12
    seriesinfo:
      Internet-Draft: draft-emirdag-scitt-ai-agent-execution-01
    target: https://datatracker.ietf.org/doc/html/draft-emirdag-scitt-ai-agent-execution-01
  I-D.ietf-scitt-scrapi:
    title: "Supply Chain Integrity, Transparency, and Trust (SCITT) Reference APIs"
    author:
      - ins: H. Birkholz
        name: Henk Birkholz
      - ins: J. Geater
        name: Jon Geater
      - ins: A. Delignat-Lavaud
        name: Antoine Delignat-Lavaud
    date: 2026-06-26
    seriesinfo:
      Internet-Draft: draft-ietf-scitt-scrapi-11
    target: https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11
  I-D.irtf-cfrg-bbs-signatures:
    title: "The BBS Signature Scheme"
    author:
      - ins: T. Looker
        name: Tobias Looker
      - ins: V. Kalos
        name: Vasilis Kalos
      - ins: A. Whitehead
        name: Andrew Whitehead
      - ins: M. Lodder
        name: Mike Lodder
      - ins: G. M. Bernstein
        name: Greg M. Bernstein
    date: 2026-11-19
    seriesinfo:
      Internet-Draft: draft-irtf-cfrg-bbs-signatures-15
    target: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-15
  I-D.mih-scitt-agent-action-capsule:
    title: "An Agent Action Capsule Profile for SCITT"
    author:
      - ins: S. Mih
        name: Steven Mih
    date: 2026-11-25
    seriesinfo:
      Internet-Draft: draft-mih-scitt-agent-action-capsule-06
    target: https://datatracker.ietf.org/doc/html/draft-mih-scitt-agent-action-capsule-06

--- abstract

This document proposes an Agent Action Capsule profile for Supply Chain
Integrity, Transparency, and Trust (SCITT). A capsule records a decision
about one action and, when available, a commitment to the response.
The profile specifies how to identify a capsule, sign it, and check its
inclusion in a transparency log using evidence carried with the statement.

--- note_Note_to_Readers

This individual draft has not been submitted to the IETF. The SCITT
Working Group mailing list is scitt@ietf.org.

--- middle

# Introduction

An agent may invoke a tool, a Model Context Protocol (MCP) endpoint,
an Agent-to-Agent (A2A) task or an HTTP API on behalf of a person or
workload. Recording only successful calls omits authorization failures.
Logging arguments verbatim can expose personal data and prompts.

A tool call may be refused before dispatch. A dispatched call may time
out after changing the target system. A reader needs to distinguish an
issuer's account of a decision from evidence of an observed response.

This document proposes the profile `urn:hivemind:receipts:capsule:1`.
It applies the Signed Statement and Receipt model of {{RFC9943}} to one
action. The issuer signs the capsule. A transparency service can then
attach a receipt to that statement. A verifier uses local trust anchors
to check the evidence. A valid signature alone cannot establish that an
action took place or that every action was recorded.

The SCITT Reference APIs {{I-D.ietf-scitt-scrapi}} describe exchanges
with a transparency service. The offline checks here do not require
those exchanges at verification time.

# Conventions and terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
{{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals,
as shown here.

# Related individual submissions

{{I-D.mih-scitt-agent-action-capsule}} describes a capsule for one
action, including its disposition and a distinction between an attempt
and an observed result. This proposal builds on that distinction.
It specifies its own encoding and identifier.

{{I-D.emirdag-scitt-ai-agent-execution}} defines an AgentInteractionRecord
as the payload of a signed statement. Its registration policy addresses
ordering and sequence completeness. Neither citation implies wire
compatibility with the capsule defined here. A capsule can reference
runtime evidence in `runtime.attestation_ref` and identify the
attestation method in `assurance.attestation_mode`.

# Agent Action Capsule

## Recording and checking an action

1. An issuer MUST emit a signed capsule for each verdict, including
   refusals, errors and timeouts. The grammar below lists all six values.
2. If `effect.status` is `confirmed`, `verdict_class` MUST be `executed`
   and `effect.response_digest` MUST contain a commitment to the
   observed response.
3. For `assurance.ledger_mode == "anchored"`, the verifier MUST
   require an inclusion proof, a signed checkpoint and the witness
   signatures required by its trust policy. It MUST NOT accept the
   claim if any required check fails or cannot be performed.
4. Class-1 verification MUST be deterministic for the same evidence
   and trust policy. It MUST NOT consult the network, a language
   model or the verifier's current clock. Each verification run MUST bind its
   run identifier to the verifier build digest, statement bytes,
   checkpoint text and canonical trust roots.

For separate inputs, trim the checkpoint text and replace CRLF with
LF for this identifier only. Use UTF-8 for text, lowercase hexadecimal
for the build digest and result, and raw bytes for inner hashes.
The canonical trust input is the JSON trust file, including its
signature when present.
The identifier is the prefix `vrun_` followed by the hexadecimal
SHA-256 digest of the following concatenation.

~~~
build_digest || SHA-256(statement) || SHA-256(checkpoint)
             || SHA-256(canonical_trust_roots)
~~~

This identifier covers those inputs only. A verifier without a build
digest cannot make the same claim about the build.

## Scope of the model check

TLC checked the following invariants on a bounded TLA+ model with one
capsule identifier, four witnesses, three honest witnesses and a quorum
of three.

* `INV_NoUnsignedRegistered`
* `INV_AnchoredRequiresVerifiedReceipt`
* `INV_NoSplitViewWithWitnessQuorum`
* `INV_ConfirmedEffectHasObservedDigest`

This check covers the model within those bounds. It does not establish
implementation correctness, completeness of real-world recording or
offline determinism.

## Canonical digests

Remove the `capsule_id` entry from the capsule map to obtain the core.
The identifier (`capsuleCborDigest`) MUST have the form `sha256:<hex>`.
Here `<hex>` is the lowercase hexadecimal SHA-256 digest of the core
encoded as deterministic CBOR ({{Section 4.2 of RFC8949}}, using the
core rules in Section 4.2.1). The issuer inserts this identifier into
the map before signing it.

For input accepted by the JSON Canonicalization Scheme {{RFC8785}},
implementations SHOULD also compute `capsuleJsonDigest` (`JSON-DIGEST`)
as `sha256:<hex>` over the UTF-8 bytes of that serialization of the core.
This informational digest plays no role in the identifier, signature or
inclusion check.

# Signed statements and receipts

## Envelope

The signed statement is a tagged `COSE_Sign1` structure (tag 18,
{{RFC9052}}). The tag and four-element array start with `0xd2 0x84`.
The protected header of the statement has these fields.

* Parameter 1 (`alg`) identifies the algorithm. Operator-hosted
  issuers and log receipt signers MUST use EdDSA (-8) with Ed25519.
  The operator MUST also use Ed25519 for log checkpoints.
  External issuers MAY use Ed25519, ES256 (-7), ES384 (-35) or
  ML-DSA-44, ML-DSA-65 or ML-DSA-87 (-48, -49 or -50 respectively,
  {{RFC9964}}) as permitted by the verifier's trust policy.
* Parameter 3 (`content_type`) MUST identify the payload as
  `"application/vnd.hivemind.agent-action-capsule+cbor"`.
* Parameter 4 (`kid`) MUST identify the issuer key. A base64url-encoded
  COSE Key Thumbprint {{RFC9679}} is RECOMMENDED.
* Parameter 15 (`cwt_claims`, {{RFC9597}}) SHOULD carry the issuer
  (`iss`, 1), the action identifier as subject (`sub`, 2) and the
  issuance time (`iat`, 6).

{{RFC9943}} defines two media types.

* `"application/scitt-statement+cose"` identifies the statement.
* `"application/scitt-receipt+cose"` identifies a receipt.

A format 1 `.hvr` file contains the transparent statement. This document proposes
`"application/vnd.hivemind.receipt+cose"` for that file. A container
that wraps the statement with additional evidence uses a different
encoding.

An implementation can correlate an event with the capsule by recording
the identifier in a local OpenTelemetry span attribute named
`gen_ai.action.receipt.capsule_id`. That attribute is outside the
signed statement.

## Optional countersignature

A statement MAY carry an ML-DSA-65 countersignature ({{FIPS204}},
algorithm -49 in {{RFC9964}}). This profile uses the legacy
`CounterSignature` label 7 in the unprotected header. {{RFC9338}}
describes the transition to `CounterSignatureV2`. Verifiers that
require the additional signature MUST check it against a trusted key.
The unprotected header alone cannot establish such a requirement.
For certificate processing the ML-DSA-65 algorithm identifier is
`2.16.840.1.101.3.4.3.18` (`id-ml-dsa-65`). The COSE algorithm
number is distinct from this object identifier. Private label
`-25900` is reserved for timestamp tokens.

## Inclusion and witnesses

The statement carries receipts under unprotected header parameter 394
(`receipts`, {{RFC9942}}). A receipt identifies the SHA-256 Merkle tree
of {{RFC9162}} by setting protected parameter 395 (`vds`) to 1. The
unprotected parameter 396 (`vdp`) maps proof type -1 to an array of
byte strings. A single inclusion proof has the following form.

~~~
vdp = {-1: [bstr .cbor [tree_size, leaf_index, [* sha256_hash]]]}
~~~

Each hash is a 32-byte string. Remove unprotected parameters 394 and
-25900 from the statement and encode the tagged structure again.
Compute the leaf hash as `SHA-256(0x00 || statement_leaf_bytes)`.
The log signs the recomputed root as a detached `COSE_Sign1` payload
with empty external authenticated data.

The verifier MUST check inclusion against the signed root and verify
the log signature on a checkpoint for the same log, size and root.
The verifier MUST check the C2SP signed note with the log's Ed25519
key (type 0x01) and check the configured quorum of timestamped witness
cosignatures (type 0x04). It MUST count only distinct trusted witnesses.

Quorum size and independence depend on the relying party's policy.
For example, under a 3-of-5 independent witness policy, a verifier
MUST require at least three distinct independent `tlog-cosignature`
witnesses from the five named in the policy.

## Archival evidence (RFC 4998 + RFC 3161)

An archive MAY preserve checkpoint or batch Merkle roots through
algorithm transitions. Under the example 10-year evidence policy,
an archive MUST encapsulate batch roots in ASN.1 DER `EvidenceRecord`
structures {{RFC4998}} stamped with CMS `TimeStampToken` values
{{RFC3161}}. A timestamp for a root does not determine the instant
at which a tool executed or guarantee a preservation period.

# Commitments and selective disclosure

The issuer MUST keep the subject, target, request body, response body
and effect summary out of the logged capsule in cleartext. For this
profile, the issuer generates a fresh 32-byte random salt per record
and places its SHA-256 digest in `privacy.salt_commitment`.

For each committed value the issuer computes HMAC-SHA-256 keyed by
that salt. The input is the UTF-8 field name, one zero byte and the
deterministic CBOR encoding of the value, in order. The field names
are `principal.subject`, `operation.target`, `request`, `response`
and `effect.summary`. The output is encoded with the same prefix
and hexadecimal convention as the capsule identifier.

~~~
HMAC-SHA-256(salt_32, field_name || 0x00 || det_cbor(value))
privacy.salt_commitment = sha256(salt_32)
~~~

Here `salt_32` is the secret 32-byte record salt and `||` denotes
byte concatenation. A verifier MUST recompute both commitments when
checking a disclosure and compare equal-length digests in constant time.

For presentations of a subset of attributes to multiple verifiers,
an issuer MAY separately sign the attribute vector with BBS over
BLS12-381 {{I-D.irtf-cfrg-bbs-signatures}}. Unlinkable proofs cannot
hide links revealed by the disclosed attributes themselves.
{{RFC9380}} describes the underlying hash-to-curve techniques.
This document does not specify a BBS proof encoding.

# Capsule grammar

The following Concise Data Definition Language (CDDL) {{RFC8610}}
grammar specifies the capsule map for this profile.

~~~cddl
sha256-digest = tstr .regexp "^sha256:[0-9a-f]{64}$"
ulid-str      = tstr .regexp "^[0-9A-HJKMNP-TV-Z]{26}$"

verdict-class = "executed" / "blocked" / "denied"
              / "errored" / "engine_failure" / "timed_out"

risk-tier     = "read" / "write" / "destructive"
              / "financial" / "external_communication"

ledger-mode   = "standalone" / "chained" / "anchored"
attest-mode   = "none" / "nitro" / "sev-snp" / "tdx" / "gpu"

agent-action-capsule = {
  profile: "urn:hivemind:receipts:capsule:1",
  capsule_id: sha256-digest,
  action_id: ulid-str,
  ? retry_of: ulid-str,
  agent: {
    ? spiffe_id: tstr,
    ? agent_card_digest: sha256-digest,
    ? key_thumbprint: tstr,
  },
  principal: {
    subject_commitment: sha256-digest,
    ? delegation_chain_digest: sha256-digest,
    ? token_issuer: tstr,
    ? token_scopes: [* tstr],
  },
  operation: {
    kind: "mcp" / "a2a" / "http" / "tool" / "other",
    method: tstr,
    ? target_commitment: sha256-digest,
    ? tool_schema_digest: sha256-digest,
    risk_tier: risk-tier,
  },
  request_digest: sha256-digest,
  verdict_class: verdict-class,
  ? effect: {
    status: "confirmed" / "asserted" / "none",
    ? response_digest: sha256-digest,
    ? summary_commitment: sha256-digest,
  },
  disposition: {
    ? authority: tstr,
    ? decision_digest: sha256-digest,
    ? approval_digest: sha256-digest,
    ? break_glass: bool,
  },
  ? criteria_ref: sha256-digest,
  ? model: {
    ? provider: tstr,
    ? model_id: tstr,
    ? model_version: tstr,
    ? region: tstr,
    ? provider_request_id: tstr,
  },
  ? runtime: {
    ? image_digest: sha256-digest,
    ? attestation_ref: tstr,
  },
  causality: {
    ? parent_capsule_ids: [* sha256-digest],
    ? mission_root: sha256-digest,
    ? trace_id: tstr,
    ? span_id: tstr,
    ? a2a_task_id: tstr,
    ? mcp_request_id: tstr,
  },
  assurance: {
    ledger_mode: ledger-mode,
    attestation_mode: attest-mode,
  },
  privacy: {
    disclosure_policy_id: tstr,
    salt_commitment: sha256-digest,
  },
  issued_at: tstr,
  ? extensions: { * tstr => any },
}
~~~

# Security Considerations

Before evaluating signatures a verifier MUST reject non-deterministic
CBOR, including indefinite lengths, duplicate or unsorted map keys,
non-shortest encodings and invalid UTF-8. A key identifier only selects
a candidate key. The verifier MUST establish trust in that key
independently of the statement.

Separate issuer and transparency service signing keys and access
permissions. A compromise of one signing role should not confer the
other role's ability to sign. A hybrid signature protects against loss
of one algorithm only if the verifier requires both signatures.

Two quorums of size Q among N witnesses intersect in at least
2Q - N witnesses. Preventing conflicting roots at one size by this
argument requires that the intersection contain an honest witness
that refuses to sign conflicting checkpoints. For example, two groups
of three among five can intersect in just one dishonest witness
(`2*3 - 5 = 1`).

# Privacy Considerations

Public transparency logs MUST NOT record customer workspace identifiers,
user email addresses, agent names or tool arguments. A secret 256-bit
salt limits offline guessing of low-entropy values, but disclosing it
lets a recipient test guesses against every commitment in that record.
Even without a salt, identifiers and timestamps can correlate events.

An archive can encrypt the off-log salt under a per-subject or
per-workspace data encryption key wrapped by a key management service.
Destroying the key can make that copy inaccessible without modifying
the Merkle tree. It does not erase copies held by recipients.

# IANA Considerations

This document requests registration of two media types in the Media
Types registry.

* `application/vnd.hivemind.receipt+cose` for the format 1 transparent
  statement (file extension `.hvr`).
* `application/vnd.hivemind.agent-action-capsule+cbor` for the
  capsule payload.
