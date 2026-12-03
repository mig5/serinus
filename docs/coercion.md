# Coercion: what Serinus can and cannot do

A canary cannot cryptographically prove "I am not being coerced" to an adversary
who controls the signer. If the adversary can compel any signature, they can
compel a normal-looking one. Serinus therefore aims to make coercion **expensive,
observable, and attributable**, not impossible.

## V0 implements

- A signed **coercion policy hash** and **duress key fingerprint** in each statement.
- A distinct `duress` state. A canary signed with the duress key is valid but
  alerts verifiers and trustees.
- **HPKE-sealed trustee messages**: MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM,
  one ciphertext per trustee, bound to `serinus/duress/v1`.
- A `ui` commitment so a coerced canary can be tied to a specific WEBCAT manifest.

```sh
# trustee
serinus trustee keygen --id lawyer --out lawyer.key --pub lawyer.pub.json
PUB=$(jq -r .hpke_pub lawyer.pub.json)

# prepare a private SOS (not published unless you choose)
serinus coercion sos --binding "<root_fp>:42" \
  --trustee "lawyer:$PUB" --message "..." --out sos.json

# include it in a statement (state=duress also requires --duress-key)
serinus statement build --dir .serinus --seq 2 --previous <hash> \
  --sos sos.json --duress-key <fp> --policy-hash <fp> --state duress --out s2.json

# trustee reads it
serinus coercion open --id lawyer --key lawyer.key --binding "<root_fp>:42" --sos sos.json
```

The SOS is only as useful as the trustee's independence. A coercer who knows the
trustee and controls the signer can suppress it. Treat it as a panic channel, not
a proof.

## Layers that make coercion expensive

1. **k-of-n independent custodians** in different jurisdictions. A normal canary
   needs k signatures; coercing one organisation does not produce them. Each
   custodian publishes their own canary, so silence is visible.
2. **Private check-in separate from the public canary.** The operator checks in
   with trustees on a schedule the coercer may not know about. Missing check-ins
   cause trustees to release a pre-agreed statement. This is the most practical
   duress path.
3. **Dead-man / timelock disclosure.** Threshold-encrypt a statement to a future
   drand round; renewal requires k parties. Forced renewal then requires
   continuously controlling k parties.
4. **Witness and gossip mesh.** Independent monitors cosign checkpoints and
   each other's heads. A coercer who controls one log or one site cannot rewrite
   what monitors already saw.
5. **External consistency.** Commit to court dockets, key-transparency logs,
   reproducible-build attestations, and WEBCAT manifests. A forced lie becomes a
   contradiction with independent evidence.
6. **Post-hoc evidence.** Signed statements, receipts, witness cosignatures,
   timestamps, and trustee logs are what a journalist or court can evaluate.

## Detection rules

- `duress` state or a valid SOS → critical.
- A missed private check-in → critical (trustee-side monitor).
- A normal-looking canary whose `ui` manifest hash differs from the published
  WEBCAT manifest → critical UI split-view.
- A signer/key/location that differs from the enrolled custody policy → warn or
  critical, depending on policy.
- A cadence that changes without a signed policy update → critical.

## Non-negotiable honesty

Do not advertise "coercion-proof". Advertise "coercion-evident, coercion-expensive,
and independently auditable". Qubes' own disclaimer is the right model: signatures
make arbitrary declarations hard, not force, blackmail, or a compromised laptop.
