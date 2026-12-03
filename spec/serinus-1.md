# Serinus v1 (draft 0.1)

Status: draft. This document defines the wire format and verification rules for
Serinus canary statements. The key words MUST, MUST NOT, SHOULD and MAY are used
as in RFC 2119.

## 1. Design goals

1. A canary is a signed statement, not a web page.
2. A normal canary requires both an Ed25519 and an ML-DSA signature.
3. Statements form a per-organisation hash chain with an explicit cadence.
4. Freshness is anchored in public randomness and a public block chain, so a
   statement cannot be pre-generated and backdated.
5. The statement is recorded in at least one append-only transparency log; the
   browser and CLI verify receipts offline.
6. Coercion is made expensive and visible through policy, duress state, trustee
   channels, and independent quorum; it is never claimed to be cryptographically
   impossible.
7. The web UI is a static, WEBCAT-verifiable application whose manifest hash is
   committed inside the canary statement.

## 2. Canonical form

Statements, bundles, key certificates, checkpoints and mirror manifests use
RFC 8785 JSON Canonicalization Scheme with this profile:

- integers only, within ±(2^53 − 1);
- unique member names;
- no lone surrogates; valid UTF-8;
- nesting at most 32 levels;
- the bytes stored are the bytes signed.

A receiver MUST reject a document that is not already in canonical form, or
whose received bytes differ from the canonical form of its parsed value.

## 3. Identity and keys

A Serinus identity is a hybrid key:

```
{ role, epoch, ed25519_pub, ml_dsa_pub, ml_dsa_params }
```

`key_id = "sha256:" + hex(SHA-256(JCS(key)))`.

The root key is offline. An epoch key is used for statements and is certified by
the root:

```
KeyCert {
  schema: "serinus/key-cert/1",
  root_fp, key_id, role: "epoch", epoch,
  ed25519_pub, ml_dsa_pub, ml_dsa_params,
  not_before, not_after,
  signatures: [Ed25519, ML-DSA]
}
```

The certificate payload excludes `signatures`. Both signatures are over
`"serinus/v1/key-cert\0" || JCS(payload)` for Ed25519 and over `JCS(payload)` with
ML-DSA context `serinus/v1/key-cert`.

Parameter sets:

| Role | ML-DSA |
|---|---|
| Root | ML-DSA-87 |
| Statement epoch | ML-DSA-65 |
| Log checkpoint | ML-DSA-44 (C2SP `0x06` constraint) |

Both signatures MUST verify. A verifier MUST NOT accept a bundle with only one
component, and MUST reject unknown `ml_dsa_params` values.

## 4. Statement

```
Statement {
  schema: "serinus/statement/1",
  hash_algorithm: "sha-256",
  org: { id, name, domain, jurisdiction?, root_fp },
  key: { id, role: "epoch", epoch, prev? },
  sequence, previous, issued_at,
  cadence: { period_seconds, deadline, grace_seconds },
  state: "normal" | "degraded" | "duress" | "retired",
  assertions: { no_secret_order, no_key_disclosure, no_backdoor, ... },
  notes?,
  freshness: { drand, bitcoin?, news?, challenge },
  coercion: { policy_hash?, duress_key?, trustees?, sos? },
  ui?: { webcat_manifest_hash?, webcat_version?, webcat_enrollment_hash?, dist_hash?, dist_cid? }
}
```

Rules:

- `sequence` starts at 1. `previous` is `null` only at sequence 1; otherwise it
  is the previous statement hash.
- `issued_at` and `cadence.deadline` are RFC 3339 UTC timestamps; the deadline is
  signed and absolute. A policy change takes effect on the next statement and
  never excuses a missed deadline retroactively.
- Core assertions are booleans. Extension assertions MUST be namespaced with a
  `.` or `:` and are signed but not interpreted by this version.
- `duress` state requires `coercion.duress_key`.
- `sos` is a list of HPKE ciphertexts, one per trustee, sealed with
  MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM and `info` bound to the statement.

`statement_hash = "sha256:" + hex(SHA-256(JCS(statement)))`.

## 5. Freshness

`challenge = hex(SHA-256("serinus/v1/challenge\0" || previous || drand.randomness || bitcoin[0].hash || issued_at))`.

- `previous` is the empty string at sequence 1.
- drand is REQUIRED. v0 uses quicknet
  `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`.
- If Bitcoin is present, at least two independent sources MUST agree. v0 labels
  this `attested`, not SPV.
- News is optional and human-auditable; it never replaces drand/Bitcoin.
- A verifier recomputes the challenge and rejects a mismatch.

## 6. Bundle and receipt

```
Bundle {
  schema: "serinus/bundle/1",
  statement, root?, key_chain[], signatures[],
  receipt?, log?, pow?
}
```

The bundle is transport. The statement has no `signatures` member. A receipt
contains the log origin, index, size, statement hash, RFC 6962 inclusion proof,
and a hybrid-signed checkpoint. `log` MAY carry the log public key so a browser
can verify the checkpoint without a separate fetch; production clients SHOULD
pin the log key out of band.

## 7. Log

Tessera POSIX is the default log, with C2SP tlog-tiles and checkpoints. The
compact reference log remains available for tests. In both backends:

- leaf preimage = the ASCII statement hash (`sha256:<hex>`);
- leaf hash = SHA-256(0x00 || preimage);
- internal node = SHA-256(0x01 || left || right);
- inclusion proofs follow RFC 6962;
- checkpoint is JCS `serinus/checkpoint/1` signed with the log's Ed25519 +
  ML-DSA-44 key over `serinus/v1/log-checkpoint`.

A Tessera receipt also carries the C2SP checkpoint note (`note`) and its
verifier keys (`note_keys`). Serinus signs a hybrid checkpoint envelope over the
Tessera checkpoint root and the SHA-256 of that note. A verifier MUST check the
Tessera note (when present), the RFC 6962 inclusion proof, and the hybrid
envelope. Witness policy is configured with Tessera's `WithWitnesses`.

## 8. Proof of work

`serinus-pow-v1`:

```
digest = SHA-256("serinus/pow/v1\0" || statement_hash || nonce_be64)
valid iff digest has at least `bits` leading zero bits
```

PoW is anti-abuse, not authentication. Hosted logs SHOULD require it; self-hosted
logs MAY disable it.

## 9. Verification status

Per organisation, from the latest statement:

| Status | Meaning |
|---|---|
| `valid` | signature, key chain, chain, receipt, freshness, cadence pass |
| `due_soon` | now ≥ 80% of the signed period |
| `overdue` | now > deadline + grace |
| `degraded` | signer declared degraded anchors |
| `duress` | signer declared duress |
| `chain_broken` | previous hash or sequence mismatch |
| `fork` | same key/sequence with different hashes, or inconsistent checkpoints |
| `key_anomaly` | uncertified, expired, revoked, or unexpected key |
| `log_anomaly` | missing/invalid receipt, checkpoint, or witness quorum |
| `anchor_anomaly` | freshness challenge or anchor invalid |
| `policy_change` | cadence/key/trustee policy changed |
| `domain_unverified` | domain has not proven the root fingerprint |
| `mirror_stale` | mirror manifest older than its declared cadence |

Severities: `info` (due_soon, policy_change), `warn` (degraded,
domain_unverified, mirror_stale), `critical` (overdue, chain_broken, fork,
key_anomaly, log_anomaly, anchor_anomaly, duress).

## 10. Domain proof

An organisation proves control at:

```
https://<domain>/.well-known/serinus.json  ->  { "schema": "serinus/identity/1", "root_fp": "sha256:...", "domain": "..." }
```

and MAY also publish `_serinus.<domain>` TXT with the same root fingerprint.
Search aliases (name, domain) are index metadata; `root_fp` is the trust anchor.

## 11. Coercion

The protocol defines:

- a signed coercion policy hash;
- a distinct duress key fingerprint;
- trustee HPKE public keys;
- per-trustee SOS ciphertexts;
- the `duress` state.

A coercer who controls the signer can produce a normal-looking statement. Serinus
therefore recommends k-of-n independent custodians, a private trustee check-in
separate from the public canary, a dead-man disclosure, and witness/gossip
monitoring. These are policy layers, not cryptographic guarantees.

## 12. WEBCAT binding

A statement's `ui` block commits to:

- `webcat_manifest_hash` = SHA-256 of the RFC 8785 canonical WEBCAT `manifest`
  object (the same value WEBCAT records);
- `webcat_version`;
- `webcat_enrollment_hash`;
- `dist_hash` / `dist_cid`.

This lets a canary attest to the exact UI code the organisation intended users
to run. The UI is a static SPA; server-rendered HTML is not permitted.

## 13. Test vectors

`spec/vectors/` contains a statement, a bundle with receipt, and the root/log
public keys. Implementations MUST reproduce the canonical statement hash
`sha256:c226cc33b1c57f61fa82a850f98613c7cf21d7da78a6d6c4237c84f5e7591766`
for `statement-001.json` and verify `bundle-001.json` against the pinned keys.
