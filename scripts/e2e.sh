#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; fuser -k "${PORT:-18081}/tcp" 2>/dev/null || true' EXIT
export SERINUS_PASSPHRASE="${SERINUS_PASSPHRASE:-test-passphrase}"
GO="${GO:-go}"
CGO_ENABLED=0 "$GO" build -o "$TMP/serinus" ./core/cmd/serinus

cd "$TMP"
./serinus init --dir .serinus --org example --name "Example Org" --domain example.org >/dev/null
./serinus statement build --dir .serinus --out statement.json \
  --drand-round 123 --drand-randomness AAAA --drand-signature AAAA \
  --bitcoin-height 800000 --bitcoin-hash 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null
./serinus statement sign --dir .serinus --statement statement.json --out bundle.json >/dev/null
./serinus log keygen --out log.key --origin e2e/log >/dev/null
./serinus key pub --key log.key --out log.pub.json >/dev/null
./serinus verify --bundle bundle.json --root-pub .serinus/root.pub.json --allow-unlogged >/dev/null
PORT="${PORT:-18081}"
./serinus log serve --dir data/log --bundles data/bundles --origin e2e/log --key log.key --addr "127.0.0.1:$PORT" >/tmp/serinus-e2e.log 2>&1 &
SERVER=$!
for _ in $(seq 1 30); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep .2; done
curl -fsS -X POST --data-binary @bundle.json -H 'content-type: application/json' \
  "http://127.0.0.1:$PORT/v1/statements" -o submitted.json >/dev/null
./serinus key pub --key log.key --out log.pub.json >/dev/null
./serinus verify --bundle submitted.json --root-pub .serinus/root.pub.json --log-pub log.pub.json
kill "$SERVER"
echo "e2e ok"
