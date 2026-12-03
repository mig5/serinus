---
title: Verify a canary in five minutes
description: A short, concrete walkthrough with the CLI and browser.
weight: 10
---
## Get the statement

```sh
curl -fsS https://canary.example.org/v1/statements/<statement-hash> -o bundle.json
```

You can also download the bundle from the organisation's `/.well-known/serinus/` path or a mirror.

## Get the pins

You need the organisation's root public key and the log public key from an independent source. If you run the service, these are `root.pub.json` and `log.pub.json`.

## Verify

```sh
serinus verify --bundle bundle.json \
  --root-pub org-root.pub.json \
  --log-pub log.pub.json
```

A valid result looks like:

```text
VALID
org example.org
sequence 48
statement sha256:…
state normal
```

If the command says `SIGNATURES VALID (log inclusion not checked)`, you used `--allow-unlogged`. That checks signatures and leaves the log check to the next step.

## In the browser

Open the organisation page, pin the root fingerprint from an independent channel, and click **Verify latest statement in this browser**. The browser requires the organisation root to be present in its pinned `trust.json`.

## If it fails

- `overdue` — the signed deadline and grace period passed.
- `duress` — the signer declared coercion; follow the published trustee policy.
- `fork` or `chain_broken` — preserve the bundle, statement, checkpoint, and timestamp; this is evidence.
- `domain_unverified` — the domain proof is absent or mismatched.
