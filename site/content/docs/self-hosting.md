---
title: Self-hosting
description: Run the log, index, web UI, and mirrors on your own infrastructure.
weight: 30
---
## Topology

```text
signer machine ── bundle ──> log host ──> index/web ──> nginx ──> readers
      │                         │
      └── keys stay here        └── onion mirror (separate host)
```

Keep signing keys off the public web host. The web host holds the log key and the index; the onion host holds the mirror output.

## Compose

The repository ships `deploy/docker-compose.yml` for a Caddy-fronted deployment and `deploy/docker-compose.nginx.yml` for a host nginx reverse proxy. See `deploy/nginx.example.conf`.

When using nginx, pass the proxy network CIDR to core with `--trusted-proxy` so the submit limiter sees client IPs.

## Key creation

```sh
export SERINUS_PASSPHRASE='…'
serinus init --dir .serinus --org example --name "Example" --domain example.org
serinus log keygen --out data/log.key --origin example.org/log \
  --note-key data/tessera-note.key --note-pub data/tessera-note.pub.json
serinus key pub --key data/log.key --out data/log.pub.json
serinus key generate --role mirror --out data/mirror.key
serinus key pub --key data/mirror.key --out data/mirror.pub.json
serinus identity --dir .serinus --out web/static/.well-known/serinus.json
serinus trust --root-pub .serinus/root.pub.json \
  --log-pub data/log.pub.json --mirror-pub data/mirror.pub.json \
  --out data/trusted_roots.json --browser-out web/static/trust.json
```

## Submit and index

```sh
curl --fail --data-binary @bundle.json \
  -H 'content-type: application/json' \
  https://example.org/v1/statements -o submitted.json

PYTHONPATH=web python -m serinus_web.indexer \
  --log-url http://core:8080 --root-pins data/trusted_roots.json
```

## Domain verification

The indexer accepts two proofs:

**HTTPS well-known**

```text
https://<domain>/.well-known/serinus.json -> {schema, domain, root_fp}
```

**DNS TXT**

```dns
_serinus.<domain>. 300 IN TXT "serinus-root=sha256:..."
```

The indexer tries HTTPS first, then TXT. HTTPS requires a direct 200 response, public IP addresses, and a body under 64 KiB.

## Backups

Back up `data/log`, `data/bundles`, `data/serinus.sqlite3`, and `data/trusted_roots.json`. Test a restore. Keep the passphrase separate from the keys.

## Onion

Build a keyless mirror:

```sh
serinus mirror build --bundles data/bundles --out mirror \
  --mirror-key data/mirror.key \
  --root-pub .serinus/root.pub.json \
  --log-pub data/log.pub.json \
  --static web/static
cp -a mirror/app/. mirror/
```

Rsync `mirror/` to the onion host. There is intentionally no automation for that step. See the [onion guide](/guides/onion-mirror/).
