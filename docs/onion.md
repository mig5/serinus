# Onion mirror

## Topology

```
signer/website host ── rsync/git/IPFS ──> separate onion host ──> Tor
        (keys)                              (no keys, no DB)
```

The onion host is intentionally separate so that seizing or shutting down the
clearnet webapp does not remove the read-only mirror, and so that a compromise of
the onion host cannot reach signing keys.

## Build

```sh
serinus mirror build \
  --bundles data/bundles \
  --out mirror \
  --mirror-key mirror.key \
  --root-pub org-root.pub.json \
  --log-pub log.pub.json \
  --static web/static
```

Output:

- `mirror/app/` — static SPA;
- `mirror/bundles/` — signed bundles;
- `mirror/index/<xx>.json` — sharded search index;
- `mirror/.well-known/serinus/mirror.json` — signed mirror manifest.

## Sync

The infrastructure operator copies `mirror/` to the onion host's
`/srv/serinus-onion`. Serinus does not automate this. Use a signed git mirror,
IPFS, or rsync-over-SSH; all content is self-verifying.

## Serve

`onion/Caddyfile` binds `:8080`; Tor forwards the hidden service's port 80 to it.
The mirror sets the same strict CSP and no `Server` header. It holds no keys.

## Staleness

`mirror.json` contains `generated_at` and the last log checkpoint. The UI must
show the mirror age, and monitors should alert when it exceeds the mirror's
declared cadence. A stale mirror is a warning, not a substitution for a fresh
signed statement.
