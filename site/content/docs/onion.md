---
title: Onion mirror
description: A keyless, read-only mirror for hard-to-shut-down availability.
weight: 40
---
The onion host is deliberately separate from the webapp host. It holds no signing keys and no database.

- `app/` — the same static SPA;
- `bundles/` — signed bundles and receipts;
- `index/` — sharded client-side search;
- `.well-known/serinus/mirror.json` — signed mirror manifest.

Build with `serinus mirror build`, then rsync `mirror/` to `/srv/serinus-onion`. Tor forwards the hidden service to Caddy on `127.0.0.1:8080`.

WEBCAT enrollment is clearnet-only in v0. The onion site should display that clearly. Track the zero-knowledge onion enrollment PoC before claiming WEBCAT coverage.
