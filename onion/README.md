# Onion mirror

The onion host is deliberately separate from the webapp host and holds **no keys
and no database**. It serves:

- `app/` — the same static SPA that WEBCAT verifies on the clearnet domain;
- `bundles/` — signed Serinus bundles and receipts;
- `index/` — sharded JSON indexes for client-side search;
- `.well-known/serinus/mirror.json` — a signed mirror manifest.

Build the mirror with `serinus mirror build --bundles data/bundles --out mirror --mirror-key mirror.key --static web/static`.
The infrastructure operator rsyncs `mirror/` to the onion host's
`/srv/serinus-onion`. There is intentionally no automation for this step.

Serve it with Caddy behind Tor:

```
HiddenServiceDir /var/lib/tor/serinus/
HiddenServicePort 80 127.0.0.1:8080
```

WEBCAT enrollment is clearnet-only in v0. The ZK onion enrollment PoC is tracked
for v1; do not claim WEBCAT coverage for the onion until then.
