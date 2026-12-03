# Deploying Serinus

## Prerequisites

- Go 1.27 for `core/` (the `go` toolchain auto-downloads it if needed).
- Python 3.13 for `web/`.
- Docker Compose for the packaged deployment.
- A passphrase in `SERINUS_PASSPHRASE` for age-encrypted keys.

## First run

```sh
cp -r deploy /srv/serinus
cd /srv/serinus
# Generate keys and config on a trusted machine, then copy only the needed
# public/log files to the service host.
serinus init --dir .serinus --org example --name "Example" --domain example.org
serinus log keygen --out data/log.key --note-key data/tessera-note.key \
  --note-pub data/tessera-note.pub.json --origin serinus.local/log
serinus key pub --key data/log.key --out data/log.pub.json
serinus key generate --role mirror --out data/mirror.key
serinus key pub --key data/mirror.key --out data/mirror.pub.json
serinus identity --dir .serinus --out web/static/.well-known/serinus.json
serinus trust --root-pub .serinus/root.pub.json --log-pub data/log.pub.json \
  --mirror-pub data/mirror.pub.json --out data/trusted_roots.json --browser-out web/static/trust.json
docker compose -f deploy/docker-compose.yml up -d --build
```

The core command expects `/data/log.key`, `/data/tessera-note.key`, and
`/data/tessera-note.key.vkey`; place them there or change the command. Keep the
private keys off the web host. The web container needs the index seeded:

```sh
docker compose -f deploy/docker-compose.yml exec web \
  python -m serinus_web.indexer --log-url http://core:8080 --root-pins /data/trusted_roots.json
```

## Clearnet vs onion

- `deploy/docker-compose.yml` is the Caddy-fronted stack.
- `deploy/docker-compose.nginx.yml` is the host-nginx stack; pair it with
  `deploy/nginx.example.conf`. When behind nginx, pass the proxy network CIDR
  with `--trusted-proxy` so the submit limiter sees client IPs.
- `onion/` is a separate, keyless static mirror. Build it with
  `serinus mirror build`, then rsync it to the onion host. Serinus intentionally
  does not automate that copy.

## WEBCAT

See `docs/webcat.md`. The proxy must not add a second `Content-Security-Policy`
header; the FastAPI app sets exactly one. Run `web/scripts/gen_manifest.sh` with
a Sigsum key and policy, publish the `.well-known/webcat/` files, then enroll at
<https://enroll.webcat.tech>.
