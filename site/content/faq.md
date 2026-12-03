---
title: FAQ
description: Common questions about Serinus deployments, trust, and evidence.
weight: 50
---
## Is Serinus single-organisation or multi-organisation?

The data model is multi-organisation: statements are keyed by root fingerprint and one log/index can hold many organisations. The operational model is single-operator: one deployment has one log key, one index database, one mirror key, and one trust-pin set. A shared community log can serve many organisations; a sovereignty-focused organisation can run its own log and frontend. Multi-tenant administration and automatic federation between logs remain future work.

If two organisations share a log, they still run separate root/epoch key ceremonies. Readers pin each organisation's root fingerprint independently. A sovereignty-focused organisation can also run its own log, or use several logs and witnesses.

## Do we need Bitcoin if drand is already distributed?

Bitcoin is optional. Drand's League of Entropy is already a threshold beacon run by independent organisations. Checking two drand gateways only proves that two gateways returned the same value; it does not add a second trust base. What matters is verifying the beacon's BLS signature against the pinned quicknet chain key.

Bitcoin can add an orthogonal timestamp outside drand, but only when you verify headers/PoW or use a trust-minimised client. Calling two block-explorer APIs is an attestation rather than SPV. A minimal defensible design verifies drand and makes Bitcoin optional.

## What stops a malicious log from hiding my canary?

A pinned log key plus the signed checkpoint and inclusion proof. Independent monitors and witnesses that gossip checkpoints make equivocation detectable. A single log can still withhold service; that is why the onion mirror and multi-source verification exist.

## Can a canary prove I am not being coerced?

A coercer who controls the signer can produce a normal-looking statement. Serinus makes coercion **expensive and visible** through cadence, duress state, trustee SOS, independent custodians, dead-man disclosure, and witness gossip. The proof burden remains on the reader; the system supplies evidence rather than a guarantee of free will.

## Is the browser verifier enough?

It is a strong local check, and it depends on `trust.json` being authentic. That file is part of the WEBCAT-signed static app. For high-stakes checks, use two independent sources and the CLI.
