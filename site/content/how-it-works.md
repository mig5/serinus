---
title: How Serinus works
description: Statements, keys, chains, freshness, and transparency receipts.
weight: 10
---
A Serinus canary is a signed JSON statement. The statement is published to a log, copied to mirrors, and verified by readers.

## The pieces

1. **Organisation root key** — offline; identifies the organisation.
2. **Epoch key** — used for day-to-day statements; certified by the root with a validity window.
3. **Statement** — canonical JSON with a sequence number, previous hash, cadence, assertions, freshness anchors, and optional coercion/UI commitments.
4. **Signatures** — Ed25519 and ML-DSA signatures both verify.
5. **Transparency log** — Tessera/C2SP log with a signed checkpoint and an inclusion proof.
6. **Verifier** — the CLI, Python indexer, and browser check the statement, key chain, receipt, and freshness challenge.

## The chain

Each statement commits to the previous one:

```json
{
  "sequence": 48,
  "previous": "sha256:…",
  "issued_at": "2026-09-09T06:09:30.000Z",
  "cadence": {
    "period_seconds": 2592000,
    "deadline": "2026-10-09T06:09:30.000Z",
    "grace_seconds": 259200
  }
}
```

A gap, a regression, or two statements with the same key/sequence appears as a **fork** or **chain break**. The signed deadline is absolute; an organisation can only extend it on the next statement.

## The freshness anchor

A canary binds to a public point in time. Serinus uses a drand beacon round and, optionally, a Bitcoin block. The statement includes a deterministic challenge:

```
challenge = SHA-256("serinus/v1/challenge\0" || previous ||
                    drand.randomness || bitcoin[0].hash || issued_at)
```

Verifiers recompute it. A stale or fabricated statement cannot be replayed as today's canary.

## The log receipt

The log returns an RFC 6962 inclusion proof and a signed checkpoint. Serinus also wraps the Tessera checkpoint in a hybrid Ed25519 + ML-DSA signature. A valid receipt binds:

- the statement hash,
- the log origin,
- the tree size and root,
- the C2SP checkpoint note hash.

A checkpoint from another tree, a mismatching note, or a receipt with a missing log key is rejected.

## Limits

Coercion handling is a social and legal problem as well as a technical one. Serinus provides the evidence layer: cadence monitoring, duress state, trustee SOS channels, independent witnesses, and pinned verification. Read the [security model](/docs/security/) before relying on a canary.
