---
title: WEBCAT
description: Make the static UI verifiable and bind it to the canary.
weight: 50
---
WEBCAT verifies that the static HTML/JS/CSS a reader runs matches a signed manifest. Serinus commits the manifest hash inside the canary's `ui` block.

## Rules

- Static SPA only; server-rendered HTML is outside the manifest.
- External JS/CSS from the same origin; inline scripts, `eval`, and nonces are excluded.
- Strict CSP with `unsafe-inline` absent.
- Every servable HTML/JS/CSS file is listed by SHA-256.
- The browser verifier is rebuilt from source before signing.

## Pipeline

```sh
cd web
npm ci --ignore-scripts
npm run build:verify
WEBCAT_CLI_VERSION=… WEBCAT_POLICY=… WEBCAT_SIGNER=… \
  ./scripts/gen_manifest.sh
```

Publish `/.well-known/webcat/` and enroll at <https://enroll.webcat.tech>. Re-sign at least monthly and on every release. Use a dedicated WEBCAT key, separate from the Serinus root.

## Canary binding

After enrollment, the next statement's `ui` block contains the manifest hash, version, enrollment hash, dist hash, and CID. That ties "the code I am running" to "the canary I am reading".
