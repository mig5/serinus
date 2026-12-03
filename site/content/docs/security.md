---
title: Security model
description: Guarantees, evidence, and operational rules.
weight: 20
---
## Guarantees

- A valid bundle proves the statement was signed by an epoch key certified by the pinned root.
- The receipt binds the statement to a signed log checkpoint.
- A missing sequence, wrong previous hash, or conflicting statement is detectable.
- A UI whose bytes differ from the WEBCAT manifest is detectable by a WEBCAT client.
- A late or missing canary is detectable from the signed deadline.

## Evidence for coercion

The protocol records a signed coercion policy hash, a duress key fingerprint, trustee HPKE keys, per-trustee SOS ciphertexts, and a `duress` state. The SOS info is bound to `root_fp:sequence`. This is a panic channel. Realistic defences include k-of-n independent custodians, a private trustee check-in, dead-man disclosure, witness gossip, and external consistency.

## Limits

- Coercion handling remains partly social and legal.
- The current Bitcoin anchor trusts APIs; it is labelled `attested`.
- A single log without witnesses can withhold service.
- An onion mirror can be stale; check `mirror.json` age.
- WEBCAT covers the clearnet app in v0.

## Operational rules

- Keep the root key offline; use a short-lived epoch key.
- Sign statements on the signer machine.
- Keep the WEBCAT signing key separate from the Serinus root.
- Publish the same bundle to the log, site, mirrors, and onion host.
- Monitor your own canary with a separate identity.
- Use two independent sources before concluding anything from a missing canary.
