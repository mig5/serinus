---
title: Run an onion mirror
description: A keyless, read-only mirror for hard-to-shut-down availability.
weight: 40
---
The onion host is deliberately separate from the webapp host. It holds no signing keys and no database.

## Build the mirror

```sh
./serinus mirror build \
  --bundles data/bundles \
  --out mirror \
  --mirror-key data/mirror.key \
  --root-pub .serinus/root.pub.json \
  --log-pub data/log.pub.json \
  --static web/static

cp -a mirror/app/. mirror/
rsync -a --delete mirror/ root@onion-host:/srv/serinus-onion/
```

The mirror should contain:

```text
mirror/index.html
mirror/app.js
mirror/style.css
mirror/verify.bundle.js
mirror/trust.json
mirror/bundles/
mirror/index/
mirror/.well-known/serinus/mirror.json
```

## Serve with nginx on loopback

Create `/etc/nginx/sites-available/serinus-onion`:

```nginx
server {
    listen 127.0.0.1:8080;
    server_name _;
    root /srv/serinus-onion;
    index index.html;
    server_tokens off;
    charset utf-8;

    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; worker-src 'self'; frame-src 'none'; form-action 'self'; manifest-src 'self'; frame-ancestors 'none'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location = /index.html {
        add_header Cache-Control "no-cache" always;
    }
}
```

Enable it and set up Tor:

```sh
sudo ln -s /etc/nginx/sites-available/serinus-onion /etc/nginx/sites-enabled/serinus-onion
sudo nginx -t && sudo systemctl reload nginx

sudo mkdir -p /var/lib/tor/serinus
sudo chown debian-tor:debian-tor /var/lib/tor/serinus
sudo chmod 700 /var/lib/tor/serinus

# /etc/tor/torrc
HiddenServiceDir /var/lib/tor/serinus/
HiddenServicePort 80 127.0.0.1:8080
HiddenServiceVersion 3

sudo systemctl restart tor
sudo cat /var/lib/tor/serinus/hostname
```

## Verify the mirror

```sh
curl --socks5-hostname 127.0.0.1:9050 \
  http://<onion-address>/.well-known/serinus/mirror.json | jq .generated_at
```

The onion site uses the same static verifier, pinned to the organisation roots and mirror key in `trust.json`.

## Refresh

On the signer/mirror builder:

```sh
rsync -a --delete root@service:/srv/serinus/data/bundles/ data/bundles/
./serinus mirror build \
  --bundles data/bundles --out mirror \
  --mirror-key data/mirror.key \
  --root-pub .serinus/root.pub.json \
  --log-pub data/log.pub.json \
  --static web/static
cp -a mirror/app/. mirror/
rsync -a --delete mirror/ root@onion-host:/srv/serinus-onion/
```

The mirror build produces the index and signed manifest; the Python indexer is only for the clearnet app.
