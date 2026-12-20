# Hivemind Receipts command line

The executable in `@hypereumhq/receipts` is `hvr`. It reads signed receipt
bundles and checks the signatures, log proofs and witness policy offline.
From the [source repository](https://github.com/hypereum-innovations/receipts),
build in the `cli` directory with Node.js 20.19.0 or later.

```sh
npm ci --ignore-scripts
npm run build
node dist/cli.js --help
```

With the executable on your path, check a format 2 receipt against a
signed trust file and an independently authenticated COSE root key.

```sh
hvr verify receipt.hvr --trust trust.json --trust-root root.cose
```

Exit codes:

| Exit | `hvr verify` | `hvr equivocation` |
|---|---|---|
| 0 | `VERIFIED` | `CONSISTENT` |
| 1 | `FAILED` | `EQUIVOCATION_PROVEN` |
| 2 | a usage or input error | `INVALID_INPUT`, or a usage or input error |
| 3 | `CANNOT_CHECK` | `CANNOT_CHECK` |

A successful check covers the evidence in the receipt. It cannot show
that a recorded action succeeded. The optional hooks, signer and wrapper
can contact other processes and services. Read the
[data flow and storage notes](https://github.com/hypereum-innovations/receipts#local-hooks)
before using them. The wrapper passes its environment to its child.

Apache-2.0. Report vulnerabilities privately to security@hivemindax.com.
