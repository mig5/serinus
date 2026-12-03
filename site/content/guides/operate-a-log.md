---
title: Operate a log and index
description: Run the Tessera log, index, web UI, and monitors.
weight: 30
---
## Log keys

```sh
serinus log keygen --out data/log.key --origin example.org/log \
  --note-key data/tessera-note.key --note-pub data/tessera-note.pub.json
serinus key pub --key data/log.key --out data/log.pub.json
```

`log keygen` creates both the hybrid log key used for the Serinus checkpoint envelope and the Tessera C2SP note key. The origin must match between `keygen` and `serve`.

## Serve

```sh
serinus log serve --dir data/log --bundles data/bundles \
  --origin example.org/log --key data/log.key \
  --note-key data/tessera-note.key --backend tessera \
  --addr :8080 --hosted
```

`--hosted` enables proof-of-work admission. The submit limiter is keyed on the request source; if you put core behind a proxy, pass the proxy network CIDR with `--trusted-proxy`.

## Index

```sh
PYTHONPATH=web python -m serinus_web.indexer \
  --log-url http://127.0.0.1:8080 --root-pins data/trusted_roots.json
```

The indexer verifies every bundle against the pinned roots and log key. It refuses unpinned roots and receiptless bundles when a log key is pinned.

## Alerts

The index computes cadence, chain, fork, key, log, anchor, duress, and domain status. Run it on a schedule and deliver alerts through your own monitoring. RSS/webhook/email delivery is an operator choice.

## Backups and restore

Back up `data/log`, `data/bundles`, `data/serinus.sqlite3`, and `data/trusted_roots.json`. Test a restore. Keep the passphrase separate from the keys.
