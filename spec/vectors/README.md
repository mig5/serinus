# Conformance vectors

`statement-001.json` is an unsigned canonical Serinus statement.
`bundle-001.json` is the same statement signed by the epoch key, certified by the
root, and included in a Tessera POSIX log with a C2SP checkpoint note.

Pinned values:

- statement hash: `sha256:c226cc33b1c57f61fa82a850f98613c7cf21d7da78a6d6c4237c84f5e7591766`
- root fingerprint: see `root-001.pub.json` / `bundle-001.json`
- log public key: `log-001.pub.json`

Verify with the reference CLI:

```sh
serinus verify --bundle bundle-001.json --root-pub root-001.pub.json --log-pub log-001.pub.json
```

Expected: `VALID`.

Implementations in other languages must reproduce the canonical statement hash
and verify both hybrid signatures, the key certificate, the freshness challenge,
the RFC 6962 inclusion proof, and the hybrid-signed checkpoint.
