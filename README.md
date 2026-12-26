# Hivemind Receipts

A receipt is a signed record of an action and evidence that a log registered it.
You can check the signature and log evidence offline without an account.

## Check a test vector

Start in a clean checkout with Node.js 20.19.0 or later and Rust 1.93.1. Cargo needs access
to its dependencies for the build. Build the verifier from source.

```sh
cd verifier-rs && cargo build --locked --release --bin hivemind-receipts-verify && cd ..
```

This extracts the first valid test case. Run these commands from the root
of the checkout. They write receipt.hvr, trust.json and root.cose there.

```sh
node <<'JS'
const fs = require('node:fs')
const v = require('./spec/conformance/format2/vectors.json')
const sample = v.cases.find(c => c.name === 'valid-entry-0')
fs.writeFileSync('receipt.hvr', Buffer.from(sample.bundle, 'base64url'))
fs.writeFileSync('trust.json', JSON.stringify(v.trust))
fs.writeFileSync('root.cose', Buffer.from(v.trust_root, 'base64url'))
JS
```

```sh
./verifier-rs/target/release/hivemind-receipts-verify verify receipt.hvr --trust trust.json --trust-root root.cose
```

The report begins with this verdict.

```text
VERDICT: VERIFIED
```

The report also lists the checks that ran and the claims that remain
assertions. These are test keys and a test receipt. Anyone can reproduce
them. Never use these keys to check a real receipt.

## Releases

Tagged releases are published to npm as `@hypereumhq/receipts` (the `hvr`
command) and to crates.io as `hivemind-receipts-verify`. See the
[CLI build instructions](cli/README.md) to build the command from source.

Versions that end in `-rc.0` are uploaded by hand, once, to create the two
package names, and carry no provenance. Other versions are published by
the release workflow of this repository when a signed tag is
pushed. The tag names a version of each package. A version that is
published already is left out, and the run says so. The npm package then carries npm provenance: in a project that has
installed it, `npm audit signatures` checks it. For the crate, the release
run writes a provenance file signed with Sigstore. The `.crate`, its
`SHA256SUMS` and the provenance file with its Sigstore bundle are
attached to the GitHub release of the tag that published the crate.

## Check a receipt you received

For a format 2 file, use the same verification command with your file
in place of `receipt.hvr`. Supply the signed trust file as `trust.json`
and an independently authenticated binary COSE public key as `root.cose`.
The [public trust file](https://api.receipts.hivemindax.com/v1/keys)
lists the issuer and log keys. A root supplied by the sender alone cannot
establish trust. A format 1 statement also needs a separate checkpoint.

In a browser, open [Check a receipt](https://receipts.hivemindax.com/verify),
choose the file and select **Check the file**.

`FAILED` means a check found a contradiction. `CANNOT_CHECK` means required
evidence or support is missing. Even a verified record cannot establish
that a model answered correctly or that an external action succeeded.

## Compare the browser module

Install the `wasm32-unknown-unknown` target for Rust 1.93.1 and the
`wasm-bindgen-cli` executable at version 0.2.130, either from the
wasm-bindgen release archive or built from crates.io by Cargo with
`--locked` (as the release workflow does): both give the same module. From the repository
root, build into a fresh directory. Leave `RECEIPTS_ORIGIN` unset for
the public site. The last command prints nothing on a byte-for-byte match.

```sh
(
  set -e
  cd verifier-rs
  work=$(mktemp -d)
  node build-wasm.mjs --out "$work/built"
  curl -fsSL "${RECEIPTS_ORIGIN:-https://receipts.hivemindax.com}/wasm/hv_verify_bg.wasm" -o "$work/site.wasm"
  sha256sum "$work/built/hv_verify_bg.wasm" "$work/site.wasm"
  cmp "$work/built/hv_verify_bg.wasm" "$work/site.wasm"
)
```

A difference means the module at that URL does not match your build.
Check the revision and the pinned tools before relying on the result.

## Repository contents

| Directory | Contents | Terms |
|---|---|---|
| `spec/` | Profile, verification algorithm, Internet-Draft, bounded model and conformance vectors | See `spec/conformance/SOURCES.md` for third-party terms |
| `verifier-rs/` | Rust offline verifier (`hivemind-receipts-verify`) and reproducible browser WASM build (`build-wasm.mjs`) | Apache-2.0 |
| `cli/` | The `hvr` command line and its dependencies, including the Claude Code and Cursor hooks and their daemon | Apache-2.0 |

Read the [profile](spec/PROFILE.md) and [verification algorithm](spec/VERIFY-ALGORITHM.md).
The [draft](spec/draft-hypereum-scitt-agent-action-00.txt) is an individual
draft that has not been submitted to the IETF.
The [bounded model](spec/formal/HivemindReceipts.tla) uses a different
witness configuration from the public log.

## Public log on 14 December 2026

Our EU log checkpoint had one witness cosignature. The trust file named
Hypereum Ltd as both log and witness operator. Our log had no independent
witness. To inspect the current checkpoint and operator names, run

```sh
curl -fsSL https://receipts.hivemindax.com/log/eu/1/checkpoint
curl -fsSL https://api.receipts.hivemindax.com/v1/keys
```

## Local hooks

The hooks and the wrap command cannot register anything yet: they sign with a
key made on your computer, and the service refuses a statement signed with a
key that it does not know (HTTP 403, `unregistered_issuer_key`).

You need a workspace key to register an action. The
[developer page](https://receipts.hivemindax.com/developers) says how to get one.

The optional Claude Code and Cursor hooks compute commitments from tool
input, output and local random salts. They pass the commitments and
metadata to a signer over a Unix socket by default. An HTTP endpoint uses plain HTTP. Use a trusted
local endpoint. The installer adds its handlers after the ones already in
the settings file and leaves those unchanged.

[The daemon](cli/src/hooks/daemon.ts) posts signed statements with a
workspace write key to `https://api.receipts.hivemindax.com/v1/entries`
unless configured otherwise. The service sees issuer and key identifiers,
tool name, platform, risk, call ID, phase, mode, time, commitments and
outcome. It can also receive a session ID, intent reference and duration.
By default `~/.hivemind-receipts` holds salts, in-flight records, the
signing key and statements queued after transient failures in observe mode.
The standalone daemon does not replay the queue automatically.
Configure enforcement separately on the hook and daemon. A failed
outcome submission cannot undo a call.

The separate [wrap command](cli/src/cli/wrap-cmd.ts) passes plaintext and
the environment to the child process. This can include a write key. Signed
records can contain unsalted request and response hashes. Someone who
knows the possible inputs may be able to guess their values.

## Review

The TypeScript and Rust verifiers share conformance cases. The Rust tests
in `verifier-rs/tests` and three fuzz targets in `verifier-rs/fuzz` are in
this repository. The TypeScript tests, and the test that compares the reports
of the TypeScript verifier, the Rust command and the browser module, run
where the code is developed and are not published.

We also used AI coding tools to develop this repository. We made the
decisions and we are responsible for the contents.

It has not yet had an independent security audit; we intend to commission one.

Report vulnerabilities privately to security@hivemindax.com.
See the [Apache 2.0 licence](LICENSE) and [third-party sources](spec/conformance/SOURCES.md).
