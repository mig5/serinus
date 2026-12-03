# Threat model

## Assets

- The meaning of "no secret order / no key disclosure / no backdoor" at time T.
- The organisation's root and epoch keys.
- The continuity of the canary chain and its cadence.
- The integrity of the web UI users run.
- Trustee identities and private duress messages.

## Adversaries

1. **Network attacker / censorship**: blocks a domain, log, IPFS gateway, onion
   service, or DNS. Mitigation: multiple channels, signed bundles, onion mirror,
   offline verification.
2. **Compromised web server**: serves altered JS/HTML. Mitigation: WEBCAT signed
   manifest, static app, strict CSP, canary `ui` commitment.
3. **Malicious or coerced log**: equivocation, rollback, hiding entries.
   Mitigation: signed checkpoints, inclusion proofs, multiple logs, witnesses,
   peer gossip, cached mirrors.
4. **Compromised signer**: forges a normal canary. Mitigation: offline root,
   epoch rotation, HSM/external signer, dual signatures, monitoring.
5. **State coercion of the signer**: forces a normal canary or silence.
   Mitigation: k-of-n custodians, private trustee check-in, duress key, SOS,
   dead-man disclosure, cross-organisation gossip. **No cryptographic proof of
   free will exists against an adversary who controls the signer.**
6. **Future quantum adversary**: forges classical signatures or decrypts recorded
   traffic. Mitigation: Ed25519 + ML-DSA dual signatures; MLKEM768-X25519 HPKE;
   SHA-256 remains acceptable (Grover gives ~128-bit preimage security).
7. **Spam / resource exhaustion**: floods a public log. Mitigation: PoW, rate
   limits, allowlists on hosted instances, small entry limit.

## Guarantees

- A valid bundle proves the statement was signed by the epoch key certified by
  the pinned root, was included in the log checkpoint, and satisfies the
  freshness challenge.
- A chain with a missing sequence or wrong `previous` hash is detectable.
- A UI whose served bytes differ from the WEBCAT manifest is detectable by a
  WEBCAT client.
- A canary published late or not at all is detectable from the signed deadline.

## Non-guarantees

- Serinus cannot prove the signer was not coerced.
- A compromised root key invalidates the identity; pinning and out-of-band
  fingerprint comparison are essential.
- The v0 Bitcoin anchor trusts two APIs; it is not SPV.
- A single log without witnesses can equivocate.
- An onion mirror can be stale; check `mirror.json` age.
- WEBCAT does not cover the onion service in v0.

## Operational rules

- Root key offline; epoch key online with a bounded lifetime; revoke via a signed
  statement.
- Sign statements on a machine that does not serve the website.
- Keep the WEBCAT signing key separate from the Serinus root.
- Publish the same bundle to the log, the website, mirrors, and the onion host.
- Monitor your own canary with a separate identity and alert on your own misses.
