---
title: Verify a canary
description: Check a statement yourself with the CLI or in the browser.
weight: 20
---
You can verify a canary in a browser or with the CLI. Both checks the same properties: signature, certificate, chain, receipt, freshness challenge, and pinned keys.

## In the browser

1. Open the organisation's Serinus page.
2. Copy the organisation's **root fingerprint** from an independent channel. Release notes, DNS, or a second device are fine; use the same page you are checking as the only source.
3. Click **Verify latest statement in this browser**.
4. Read the checks. A green result means the statement, certificate, signatures, freshness challenge, inclusion proof, checkpoint, and pinned log key all passed.

The browser refuses to verify an organisation unless its root is pinned in the site's `trust.json`. A self-contained attacker bundle cannot certify itself.

## With the CLI

```sh
serinus verify \
  --bundle bundle.json \
  --root-pub org-root.pub.json \
  --log-pub log.pub.json
```

Expected output starts with `VALID`. To check signatures before a log receipt exists, add `--allow-unlogged`; the CLI will say that log inclusion was not checked.

## Get the bundle from multiple sources

Fetch the same statement from at least two of:

- the organisation's `/.well-known/serinus/` bundle,
- the transparency log (`GET /v1/statements/{hash}`),
- a mirror,
- the onion mirror,
- an independent monitor's cache.

Compare the statement hash and the log checkpoint. A disagreement is a split-view or rollback attempt.

## Status meanings

| Status | Meaning |
|---|---|
| `valid` | Signatures, key chain, receipt, freshness, and cadence all pass. |
| `due_soon` | At least 80% of the signed period has elapsed. |
| `overdue` | The signed deadline plus grace period has passed. |
| `duress` | The signer declared coercion. Treat with care. |
| `degraded` | The signer published while an anchor was unavailable. |
| `domain_unverified` | The domain proof is absent or mismatched. |
| `chain_broken` | A previous hash or sequence is missing/mismatched. |
| `fork` | Two statements for the same key/sequence differ. |
| `invalid` | Stored data could not be parsed or verified. |

## What to do with a failure

- **Missing canary:** check multiple sources first; the log may be unreachable.
- **Overdue:** wait for the grace period, then treat the canary as lapsed.
- **Fork or chain break:** preserve the bundles, checkpoints, and timestamps; this is the evidence you want.
- **Duress:** follow the organisation's published coercion policy and contact the named trustees.
