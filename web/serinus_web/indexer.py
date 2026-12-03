import argparse
import ipaddress
import json
import re
import socket
import sqlite3
import urllib.request

import httpx
import dns.exception
import dns.resolver

from . import db, verify


def fetch_json(url):
    with urllib.request.urlopen(url, timeout=20) as r:
        return json.load(r)


def index_bundle(bundle, roots=None, log_pub=None, allow_unverified=False, verified_domain=False):
    """Verify a bundle before mutating index state.

    Unverified bundles are rejected unless allow_unverified is explicitly set
    (for local demos only). The root fingerprint must be pinned in roots.
    """
    ok, detail = verify.verify_bundle(bundle, roots or {}, log_pub)
    if not ok and not allow_unverified:
        raise ValueError("bundle rejected: " + detail)
    db.init()
    with db.connect() as conn:
        st = bundle["statement"]
        if not ok:
            return None
        chain_ok = True
        if st["sequence"] > 1:
            prev = st.get("previous")
            row = conn.execute(
                "SELECT seq, root_fp, key_id FROM statements WHERE hash=?", (prev,)
            ).fetchone()
            if (row is None or row["root_fp"] != st["org"]["root_fp"]
                    or row["key_id"] != st["key"]["id"]
                    or row["seq"] != st["sequence"] - 1):
                chain_ok = False
                db.set_alert(conn, st["org"]["root_fp"], "chain_broken", "critical",
                             "missing or mismatched predecessor " + str(prev))
        if chain_ok:
            alert = conn.execute(
                "SELECT detail FROM alerts WHERE root_fp=? AND kind='chain_broken' AND resolved_at IS NULL",
                (st["org"]["root_fp"],),
            ).fetchone()
            if alert:
                missing = str(alert["detail"]).split()[-1]
                still_missing = conn.execute(
                    "SELECT 1 FROM statements WHERE hash=?", (missing,)
                ).fetchone() is None
                if still_missing:
                    chain_ok = False
        db.upsert_org(conn, st["org"], verified=verified_domain)
        try:
            h = db.upsert_statement(conn, bundle)
        except sqlite3.IntegrityError:
            db.set_alert(conn, st["org"]["root_fp"], "fork", "critical",
                         "fork: same key/sequence with different hash " + str(st.get("previous")))
            return None
        if st["state"] == "duress":
            db.set_alert(conn, st["org"]["root_fp"], "duress", "critical", "statement declares duress")
        elif st["state"] == "degraded":
            db.set_alert(conn, st["org"]["root_fp"], "degraded", "warn", "statement published degraded")
        elif chain_ok:
            db.clear_alert(conn, st["org"]["root_fp"], "duress")
            db.clear_alert(conn, st["org"]["root_fp"], "degraded")
            db.clear_alert(conn, st["org"]["root_fp"], "chain_broken")
        return h


def sync(log_url, roots, log_pub, allow_unverified=False, verify_domains=True):
    since = 0
    domain_cache = {}
    while True:
        data = fetch_json(log_url.rstrip("/") + f"/v1/log/entries?since={since}&limit=1000")
        entries = data.get("entries", [])
        for e in entries:
            h = e["statement_hash"]
            try:
                bundle = fetch_json(log_url.rstrip("/") + "/v1/statements/" + h)
                st = bundle["statement"]
                root_fp = st["org"]["root_fp"]
                domain = st["org"]["domain"]
                verified_domain = False
                if verify_domains:
                    if root_fp not in domain_cache:
                        domain_cache[root_fp] = verify_domain(domain, root_fp)
                    verified_domain = domain_cache[root_fp]
                index_bundle(bundle, roots, log_pub, allow_unverified, verified_domain)
                print("indexed", h, "domain_verified=" + str(verified_domain))
            except Exception as exc:  # one bad bundle must not stop the run
                print("skip", h, exc)
        nxt = int(data.get("next") or 0)
        if not entries or nxt == 0:
            break
        since = nxt


def load_pins(path):
    if not path:
        return {}, None
    doc = json.load(open(path, encoding="utf-8"))
    roots = doc.get("roots", doc)
    log_pub = doc.get("log")
    return roots, log_pub


HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def public_https_host(domain):
    if not domain or domain != domain.lower() or not HOST_RE.fullmatch(domain):
        return False
    try:
        infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True


def normalize_root(value):
    value = value.strip().lower()
    if value.startswith("serinus-root="):
        value = value.split("=", 1)[1].strip()
    if not value.startswith("sha256:"):
        value = "sha256:" + value
    return value


def verify_domain_txt(domain, root_fp):
    """Check _serinus.<domain> TXT for the root fingerprint.

    Accepted forms:
      _serinus.example.org. TXT "sha256:..."
      _serinus.example.org. TXT "serinus-root=sha256:..."
    """
    if not domain or domain != domain.lower() or not HOST_RE.fullmatch(domain):
        return False
    want = normalize_root(root_fp)
    try:
        answers = dns.resolver.resolve(f"_serinus.{domain}", "TXT", lifetime=5.0)
        for rdata in answers:
            try:
                text = b"".join(rdata.strings).decode("utf-8")
            except Exception:
                text = rdata.to_text().strip('"')
            if normalize_root(text) == want:
                return True
    except (dns.exception.DNSException, OSError):
        return False
    return False


def verify_domain_https(domain, root_fp):
    """Fetch https://<domain>/.well-known/serinus.json with SSRF guards.

    Only a public-domain HTTPS host is allowed, redirects are refused, and the
    body is bounded. DNS rebinding is not fully solved here; run the indexer in
    an environment with restricted egress if that is in your threat model.
    """
    if not public_https_host(domain):
        return False
    url = f"https://{domain}/.well-known/serinus.json"
    try:
        with httpx.Client(follow_redirects=False, timeout=10.0,
                          headers={"accept": "application/json"}) as client:
            r = client.get(url)
            if r.status_code != 200 or len(r.content) > 65536:
                return False
            doc = r.json()
            return (doc.get("schema") == "serinus/identity/1"
                    and doc.get("domain") == domain
                    and doc.get("root_fp") == root_fp)
    except Exception:
        return False


def verify_domain(domain, root_fp):
    return verify_domain_https(domain, root_fp) or verify_domain_txt(domain, root_fp)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-url", required=True)
    ap.add_argument("--root-pins", required=True, help="JSON file: {roots:{root_fp:public}, log:public}")
    ap.add_argument("--allow-unverified", action="store_true", help="demo only: index without verification")
    ap.add_argument("--no-verify-domains", action="store_true", help="do not fetch /.well-known/serinus.json for domain proof")
    args = ap.parse_args()
    roots, log_pub = load_pins(args.root_pins)
    if not roots and not args.allow_unverified:
        raise SystemExit("no root pins: pass --root-pins (or --allow-unverified for a demo)")
    sync(args.log_url, roots, log_pub, args.allow_unverified, not args.no_verify_domains)


if __name__ == "__main__":
    main()
