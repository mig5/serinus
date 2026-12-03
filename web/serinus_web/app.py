import json
import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import db

STATIC = Path(os.environ.get("SERINUS_STATIC", Path(__file__).parent.parent / "static"))

CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "worker-src 'self'; "
    "frame-src 'none'; "
    "form-action 'self'; "
    "manifest-src 'self'; "
    "frame-ancestors 'none'"
)

app = FastAPI(title="Serinus", docs_url=None, redoc_url=None)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Origin-Agent-Cluster"] = "?1"
    return response


def parse(ts):
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def status_for(row, org):
    try:
        st = json.loads(row["bundle_json"])["statement"]
        now = datetime.now(timezone.utc)
        deadline = parse(st["cadence"]["deadline"])
        issued = parse(st["issued_at"])
        period = int(st["cadence"]["period_seconds"])
        grace = int(st["cadence"]["grace_seconds"])
        status = "valid"
        deadline = deadline if deadline.tzinfo else deadline.replace(tzinfo=timezone.utc)
        issued = issued if issued.tzinfo else issued.replace(tzinfo=timezone.utc)
        if now > deadline:
            status = "overdue" if (now - deadline).total_seconds() > grace else "due_soon"
        elif (now - issued).total_seconds() >= period * 0.8:
            status = "due_soon"
        if st["state"] == "duress":
            status = "duress"
        elif st["state"] == "degraded" and status == "valid":
            status = "degraded"
        if org["verified_at"] is None and status in ("valid", "due_soon", "degraded"):
            status = "domain_unverified"
        return status
    except Exception:
        return "invalid"


@app.get("/api/v1/health")
def health():
    return {"ok": True}


@app.get("/api/v1/search")
def search(q: str = Query("", max_length=200)):
    db.init()
    like = f"%{q}%"
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT o.*, s.seq, s.hash, s.issued_at, s.deadline, s.state, s.bundle_json
               FROM orgs o JOIN statements s ON s.root_fp=o.root_fp
               WHERE s.hash IN (SELECT hash FROM statements x WHERE x.root_fp=o.root_fp
                                ORDER BY x.seq DESC LIMIT 1)
                 AND (o.domain LIKE ? OR o.org_id LIKE ? OR o.root_fp LIKE ? OR o.name LIKE ?)
               ORDER BY o.name""",
            (like, like, like, like),
        ).fetchall()
        out = []
        for r in rows:
            out.append({
                "root_fp": r["root_fp"], "org_id": r["org_id"], "domain": r["domain"],
                "name": r["name"], "sequence": r["seq"], "statement_hash": r["hash"],
                "issued_at": r["issued_at"], "deadline": r["deadline"],
                "state": r["state"], "status": status_for(r, r),
            })
        return {"results": out}


@app.get("/api/v1/orgs/{root_fp}")
def org(root_fp: str):
    db.init()
    with db.connect() as conn:
        o = conn.execute("SELECT * FROM orgs WHERE root_fp=?", (root_fp,)).fetchone()
        if not o:
            raise HTTPException(404)
        stmts = conn.execute(
            "SELECT hash, seq, issued_at, deadline, state FROM statements WHERE root_fp=? ORDER BY seq DESC",
            (root_fp,),
        ).fetchall()
        latest = db.latest(conn, root_fp)
        return {
            "org": dict(o), "status": status_for(latest, o),
            "statements": [dict(s) for s in stmts],
        }


@app.get("/api/v1/orgs/{root_fp}/statements/{seq}")
def statement(root_fp: str, seq: int):
    db.init()
    with db.connect() as conn:
        r = conn.execute(
            "SELECT bundle_json FROM statements WHERE root_fp=? AND seq=?", (root_fp, seq)
        ).fetchone()
        if not r:
            raise HTTPException(404)
        return JSONResponse(json.loads(r["bundle_json"]))


@app.get("/api/v1/alerts")
def alerts():
    db.init()
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM alerts WHERE resolved_at IS NULL ORDER BY severity, last_seen DESC").fetchall()
        return {"alerts": [dict(r) for r in rows]}


@app.get("/api/v1/index")
def index():
    db.init()
    with db.connect() as conn:
        rows = conn.execute("SELECT root_fp, org_id, domain, name FROM orgs ORDER BY name").fetchall()
        return {"organisations": [dict(r) for r in rows]}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
