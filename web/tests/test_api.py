import json
import os
import tempfile
from pathlib import Path

os.environ["SERINUS_DB"] = str(Path(tempfile.mkdtemp()) / "test.sqlite3")
os.environ["SERINUS_STATIC"] = str(Path(__file__).parent.parent / "static")

from fastapi.testclient import TestClient  # noqa: E402
from serinus_web import db, indexer  # noqa: E402
from serinus_web.app import app  # noqa: E402


VEC = Path(__file__).parent.parent.parent / "spec" / "vectors"


def load_bundle():
    return json.loads((VEC / "bundle-001.json").read_text())


def load_pins():
    root = json.loads((VEC / "root-001.pub.json").read_text())
    log = json.loads((VEC / "log-001.pub.json").read_text())
    return {root_fp(root): root}, log


def root_fp(pub):
    from serinus_web.verify import key_id
    return key_id(pub)


def test_index_and_search():
    b = load_bundle()
    roots, log = load_pins()
    db.init()
    indexer.index_bundle(b, roots, log, verified_domain=True)
    client = TestClient(app)
    r = client.get("/api/v1/search?q=example")
    assert r.status_code == 200
    data = r.json()
    assert data["results"]
    org = data["results"][0]
    assert org["domain"] == "example.org"
    assert org["status"] == "valid"

    r = client.get("/api/v1/orgs/" + org["root_fp"])
    assert r.status_code == 200
    assert r.json()["statements"][0]["seq"] == 1

    r = client.get("/api/v1/orgs/" + org["root_fp"] + "/statements/1")
    assert r.status_code == 200
    assert r.json()["receipt"]["statement_hash"] == org["statement_hash"]


def test_csp_and_headers():
    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "wasm-unsafe-eval" not in csp
    assert r.headers["origin-agent-cluster"] == "?1"


def test_unverified_bundle_rejected():
    b = load_bundle()
    b["statement"]["org"]["root_fp"] = "sha256:" + "11" * 32
    import pytest
    with pytest.raises(ValueError):
        indexer.index_bundle(b, {}, None)


def test_malformed_cadence_does_not_500():
    b = load_bundle()
    b["statement"]["org"]["root_fp"] = "sha256:" + "22" * 32
    b["statement"]["org"]["id"] = "malformed"
    b["statement"]["org"]["domain"] = "malformed.example"
    b["statement"]["org"]["name"] = "Malformed"
    b["statement"]["cadence"]["deadline"] = "not-a-date"
    b["receipt"]["statement_hash"] = "sha256:" + "22" * 32
    db.init()
    with db.connect() as conn:
        db.upsert_org(conn, b["statement"]["org"], verified=True)
        db.upsert_statement(conn, b)
    client = TestClient(app)
    r = client.get("/api/v1/search?q=malformed")
    assert r.status_code == 200
    assert r.json()["results"][0]["status"] == "invalid"
