# WEBCAT plan for Serinus

Serinus uses [WEBCAT](https://webcat.tech) so users can verify the UI code they
run. The UI is a static SPA; the Python service is an API/indexer, never an HTML
templating engine.

## App shape

- `web/static/index.html` and `error.html` are the only HTML entry points.
- All scripts and styles are external files served from the same origin.
- No `eval`, no nonces, no inline scripts, no third-party script origins.
- The same origin serves `/api/*` as JSON data; that data is not part of the
  signed app and is not executed.
- The browser verifier is `web/static/verify.bundle.js`, built from
  `web/verify-entry.js` with `@noble/curves` and `@noble/post-quantum`.
- `web/static/trust.json` pins the log and mirror keys used by the browser.
  Generate it with `serinus trust --browser-out web/static/trust.json` and include
  it in the WEBCAT manifest.

## CSP

`web/webcat.config.json` and the FastAPI middleware use:

```
default-src 'none';
script-src 'self';
style-src 'self';
img-src 'self' data:;
font-src 'self';
connect-src 'self';
object-src 'none';
worker-src 'self';
frame-src 'none';
form-action 'self';
manifest-src 'self';
frame-ancestors 'none'
```

There is no `unsafe-inline` and no `wasm-unsafe-eval`. CSS is built and served as
a static file, so `style-src 'self'` is enough.

## Manifest and enrollment

1. Rebuild the verifier artifact (`npm run build:verify`), then build the static directory (`web/static`).
2. Generate and sign the manifest with `web/scripts/gen_manifest.sh`:
   - `npx webcat manifest generate`
   - `npx webcat manifest sign` with a Sigsum key
   - `npx webcat bundle create` with `enrollment.json`
3. Publish:
   - `/.well-known/webcat/enrollment.json`
   - `/.well-known/webcat/bundle.json`
   - `/.well-known/webcat/bundle-prev.json` during policy changes
   - `/.well-known/webcat/enrollment.<hash>.json`
   - `/.well-known/webcat/manifest.sigsum.<checksum>.json`
   - `/.well-known/webcat/hashes/<hash>` for fallback pages
4. Submit the domain at <https://enroll.webcat.tech>. Keep `enrollment.json`
   unchanged during the observation/cooldown period.

Use a dedicated WEBCAT manifest key, separate from the Serinus root. Rotate it via
a signed Serinus policy statement. Set `max_age` to 90 days and re-sign at least
monthly and on every release.

## Canary binding

After enrollment, put the values in the next canary statement's `ui` block:

```json
"ui": {
  "webcat_manifest_hash": "sha256:...",
  "webcat_version": "0.1.0",
  "webcat_enrollment_hash": "sha256:...",
  "dist_hash": "sha256:...",
  "dist_cid": "bafy..."
}
```

This binds "the code users run" to "the canary we signed."

## Onion

WEBCAT domain enrollment observes `https://<domain>`; it does not cover the onion
service in v0. The onion mirror serves the same static files and signed bundles
with its own strict CSP and a visible "clearnet WEBCAT only" note. Track the
WEBCAT ZK onion enrollment PoC for v1.

## Headers the server must not emit

WEBCAT rejects `Refresh` and `Link`, and only allows same-origin `Location` on
navigations. Caddy/uvicorn must not add them. The app sends exactly one CSP
header; do not add a second one at the proxy.
