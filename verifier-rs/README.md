# Hivemind Receipts verifier

This crate builds the `hivemind-receipts-verify` command and a Rust library.
The verifier checks a signed statement against a trust file, log proofs
and witness policy without contacting the service.

From the crate directory, build with Rust 1.93.1. Supply a format 2 bundle,
a signed trust file and a binary COSE root key authenticated independently.

```sh
cargo build --locked --release --bin hivemind-receipts-verify
./target/release/hivemind-receipts-verify verify receipt.hvr --trust trust.json --trust-root root.cose
```

Exit codes:

| Exit | `verify`, `verify-entry` | `equivocation` |
|---|---|---|
| 0 | `VERIFIED` | `CONSISTENT` |
| 1 | `FAILED` | `EQUIVOCATION_PROVEN` |
| 2 | a usage or input error | `INVALID_INPUT`, or a usage or input error |
| 3 | `CANNOT_CHECK` | `CANNOT_CHECK` |

The report distinguishes checks that failed from checks that could not run.
A valid receipt cannot tell you whether the action had its claimed effect.

The [source repository](https://github.com/hypereum-innovations/receipts)
contains the format specification, conformance data, integration tests
and reproducible WebAssembly build. Those files are outside the crate.
The default build excludes the optional Cedar, CEL and TUF engines.
Enable `full` for all three on a native target.

Apache-2.0. Report vulnerabilities privately to security@hivemindax.com.
