# Contributing to Hivemind Receipts

For a change to the format or a verification rule, include a conformance
case that distinguishes the old result from the new one. Describe which
checks should pass, fail or remain unavailable.

## Sign your contribution

Every commit must include a `Signed-off-by` trailer (`git commit -s`)
certifying that you have the right to submit the contribution under the
Apache-2.0 licence (https://developercertificate.org/).

## Run the checks

From the repository root, run the Rust tests against the shipped vectors.

```sh
(cd verifier-rs && cargo test --all-targets --release --locked)
(cd verifier-rs && cargo test --all-targets --release --locked --features full)
```

Build the command line using the dependencies in `cli/package.json`
and the committed lockfile, then check its help.

```sh
(cd cli && npm ci --ignore-scripts && npm run build && node dist/cli.js --help)
```

Use the test receipt in [the README](README.md) to check verification.
