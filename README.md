# Serinus

**Serinus** is a warrant-canary protocol and reference implementation: signed,
chained canary statements recorded in append-only transparency logs, with a
searchable verifier, cadence monitoring, WEBCAT-verifiable UI, and a separate
read-only onion mirror.

The name is the genus of the Atlantic canary, *Serinus canaria*.

## What works today (v0)

- Strict RFC 8785 JCS canonicalisation with duplicate-key/lone-surrogate/float rejection.
- Hybrid **Ed25519 + ML-DSA** signatures (ML-DSA-65 statements, ML-DSA-87 roots, ML-DSA-44 log checkpoints).
- Root → epoch key certificates and key rotation fields.
- Signed statements with cadence, assertions, freshness anchors, coercion policy, and a UI commitment.
- drand quicknet + two-source Bitcoin freshness anchor (`attested`, not SPV).
- `serinus-pow-v1` anti-abuse proof of work.
- **Tessera POSIX tlog** (C2SP tlog-tiles/checkpoints) with RFC 6962 inclusion proofs and a hybrid-signed checkpoint envelope; a compact reference log remains for tests (`--backend reference`).
- `verify` requires a pinned log key and receipt by default (`--allow-unlogged` is explicit); `mirror build` requires `--root-pub` unless `--allow-unverified` is explicit.
- `serinus` CLI: init, keys, build/sign/verify statements, log serve, PoW, mirror build.
- FastAPI index/search API, static SPA, local browser verifier (`@noble` Ed25519 + ML-DSA + JCS + inclusion proof).
- WEBCAT manifest/CSP config and signing script.
- Separate onion mirror layout; no automation for rsync by design.
- Go and Python tests; conformance vectors in `spec/vectors/`.

The default ledger is **Tessera POSIX + C2SP tiles/checkpoints**. Serinus adds a PQ-hybrid signed envelope over each Tessera checkpoint, so browsers can verify the checkpoint with Ed25519 + ML-DSA. Witness policy wiring is supported by Tessera and is the next operational step.

## Quickstart

```sh
export SERINUS_PASSPHRASE='correct horse battery staple'
go build -o serinus ./core/cmd/serinus

./serinus init --dir .serinus --org example --name "Example Org" --domain example.org
./serinus statement build --dir .serinus --out statement.json
./serinus statement sign  --dir .serinus --statement statement.json --out bundle.json
./serinus verify --bundle bundle.json --root-pub .serinus/root.pub.json --allow-unlogged
./serinus identity --dir .serinus --out web/static/.well-known/serinus.json

# log
./serinus log keygen --out log.key --origin serinus.example/log
./serinus key generate --role mirror --out mirror.key
./serinus key pub --key mirror.key --out mirror.pub.json
./serinus key pub --key log.key --out log.pub.json
./serinus log serve --dir data/log --bundles data/bundles --key log.key --addr :8080

# submit
curl -X POST --data-binary @bundle.json -H 'content-type: application/json' \
  http://127.0.0.1:8080/v1/statements -o submitted.json
./serinus verify --bundle submitted.json --root-pub .serinus/root.pub.json --log-pub log.pub.json

# trust pins for the indexer and browser, then index + UI
./serinus trust --root-pub .serinus/root.pub.json --log-pub log.pub.json \
  --mirror-pub mirror.pub.json --out trusted_roots.json --browser-out web/static/trust.json
cd web && poetry install --with dev
cd ..
SERINUS_DB=$PWD/serinus.sqlite3 PYTHONPATH=web poetry -C web run python -m serinus_web.indexer \
  --log-url http://127.0.0.1:8080 --root-pins trusted_roots.json
PYTHONPATH=web SERINUS_DB=$PWD/serinus.sqlite3 poetry -C web run python -m serinus_web
```

Open `http://127.0.0.1:8000`.

## Coercion

V0 implements a duress state, a separate duress key, and HPKE-sealed trustee
messages. See `docs/coercion.md` for the threat model, the `trustee`/`coercion`
commands, and the layers that make coercion expensive (k-of-n custodians, private
check-ins, timelock disclosure, witness gossip).

## Docs site

The Hugo site is in `site/`. Build it with:

```sh
hugo --minify -s site --destination site/public   --baseURL https://your.domain/
```

It includes the protocol, architecture, security model, self-hosting, onion, and WEBCAT pages.

## Repository layout

```
spec/        protocol draft and conformance vectors
core/        Go: JCS, hybrid PQ crypto, statements, log, API, CLI, mirror
web/         Python/FastAPI index + static WEBCAT-compliant SPA + JS verifier
deploy/      Compose, Dockerfiles, Caddy, and a generic nginx example
onion/       read-only onion mirror config and operator notes
site/        Hugo documentation site
docs/        threat model, WEBCAT guide, onion guide
```

## Status and limits

- Coercion cannot be *proven* away. Serinus records policy, a duress state, and
  HPKE-sealed trustee messages; it makes coercion expensive and visible, not impossible.
- The v0 Bitcoin anchor trusts two independent APIs. It is labelled `attested`.
  Local header/PoW verification via Bitcoin Core is a later mode.
- The hosted index is a cache/UX layer. Trust is in the statement, key chain,
  log receipt, and browser/CLI verification.
- WEBCAT enrollment is clearnet-only in v0; the ZK onion enrollment PoC is v1.
- Apache-2.0.
