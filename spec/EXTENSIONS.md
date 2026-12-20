# Optional evidence

The [capsule profile](PROFILE.md) supports commitments to action data.
A disclosure lets the reader check a value against its commitment.
The verifier needs the field name, value and salt for that profile.

## Confirmations

A [confirmation](conformance/cddl/confirmation.cddl) names a capsule,
the source of an observation and the evidence for it. Inspect the
reported level before relying on the observation. A signed action alone
does not establish a counterparty's response.

## Policy and opinions

The [criteria](conformance/cddl/criteria.cddl) and
[verdict](conformance/cddl/verdict.cddl) schemas describe a program and
its evaluation. An [opinion](conformance/cddl/opinion.cddl) records a
judgement about a capsule. It cannot substitute for a confirmation.

## Signature test data

The BBS draft 09 fixtures are [conformance data](conformance/SOURCES.md).
Their presence does not imply BBS verification in either command line.
