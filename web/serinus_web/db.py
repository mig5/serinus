import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = os.environ.get("SERINUS_DB", "serinus.sqlite3")

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
  root_fp TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  name TEXT NOT NULL,
  jurisdiction TEXT,
  first_seen TEXT NOT NULL,
  verified_at TEXT
);
CREATE TABLE IF NOT EXISTS statements (
  hash TEXT PRIMARY KEY,
  root_fp TEXT NOT NULL,
  key_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  previous TEXT,
  issued_at TEXT NOT NULL,
  deadline TEXT NOT NULL,
  state TEXT NOT NULL,
  bundle_json TEXT NOT NULL,
  received_at TEXT NOT NULL,
  UNIQUE(root_fp, key_id, seq)
);
CREATE TABLE IF NOT EXISTS alerts (
  root_fp TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  detail TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  resolved_at TEXT,
  PRIMARY KEY(root_fp, kind)
);
CREATE INDEX IF NOT EXISTS idx_statements_org ON statements(root_fp, seq);
"""


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@contextmanager
def connect(path=None):
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init(path=None):
    with connect(path) as db:
        db.executescript(SCHEMA)


def upsert_org(db, org, verified=False):
    ts = now()
    db.execute(
        """INSERT INTO orgs(root_fp, org_id, domain, name, jurisdiction, first_seen, verified_at)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(root_fp) DO UPDATE SET
             org_id=excluded.org_id, domain=excluded.domain, name=excluded.name,
             jurisdiction=excluded.jurisdiction,
             verified_at=excluded.verified_at""",
        (org["root_fp"], org["id"], org["domain"], org["name"], org.get("jurisdiction"),
         ts, ts if verified else None),
    )


def upsert_statement(db, bundle):
    st = bundle["statement"]
    receipt = bundle.get("receipt") or {}
    h = receipt.get("statement_hash") or st.get("_hash")
    if not h:
        raise ValueError("bundle has no receipt statement_hash")
    root_fp = st["org"]["root_fp"]
    db.execute(
        """INSERT INTO statements(hash, root_fp, key_id, seq, previous, issued_at, deadline, state, bundle_json, received_at)
           VALUES(?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(hash) DO UPDATE SET bundle_json=excluded.bundle_json""",
        (h, root_fp, st["key"]["id"], st["sequence"], st.get("previous"),
         st["issued_at"], st["cadence"]["deadline"], st["state"],
         json.dumps(bundle, sort_keys=True, separators=(",", ":")), now()),
    )
    return h


def latest(db, root_fp):
    return db.execute(
        "SELECT * FROM statements WHERE root_fp=? ORDER BY seq DESC LIMIT 1", (root_fp,)
    ).fetchone()


def set_alert(db, root_fp, kind, severity, detail):
    ts = now()
    db.execute(
        """INSERT INTO alerts(root_fp, kind, severity, detail, first_seen, last_seen)
           VALUES(?,?,?,?,?,?)
           ON CONFLICT(root_fp, kind) DO UPDATE SET
             severity=excluded.severity, detail=excluded.detail, last_seen=excluded.last_seen,
             resolved_at=NULL""",
        (root_fp, kind, severity, detail, ts, ts),
    )


def clear_alert(db, root_fp, kind):
    db.execute("UPDATE alerts SET resolved_at=? WHERE root_fp=? AND kind=? AND resolved_at IS NULL",
               (now(), root_fp, kind))
