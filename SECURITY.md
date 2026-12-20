# Security policy

## Reporting a vulnerability

Report vulnerabilities privately to security@hivemindax.com.
Include the affected version, what you expected and a minimal example
using test data. Omit real receipts, access tokens and private keys.

We agree on a disclosure timeline with the reporter before publishing an advisory.
Keep details of unpatched signature or verification issues out of public issues.

## Trust roots

Authenticate the trust root through a separate channel before checking
a receipt. A key supplied alongside the receipt cannot establish trust on
its own. This applies to both the Rust verifier and the TypeScript CLI.
