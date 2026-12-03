"""Server-side verification for the Serinus indexer.

This mirrors the Go verifier for the fields the indexer trusts: JCS
canonicalisation, root->epoch certificate, dual statement signatures, receipt
inclusion/checkpoint binding, and freshness challenge.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

ML = {"ml-dsa-44": mldsa.MLDSA44PublicKey, "ml-dsa-65": mldsa.MLDSA65PublicKey, "ml-dsa-87": mldsa.MLDSA87PublicKey}


def canon(v):
    return rfc8785.dumps(v)


def hash_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def key_id(pub: dict) -> str:
    body = {
        "role": pub["role"], "epoch": pub["epoch"],
        "ed25519_pub": pub["ed25519_pub"], "ml_dsa_pub": pub["ml_dsa_pub"],
        "ml_dsa_params": pub["ml_dsa_params"],
    }
    return "sha256:" + hash_hex(canon(body))


def cert_public(cert: dict) -> dict:
    return {k: cert[k] for k in ("role", "epoch", "ed25519_pub", "ml_dsa_pub", "ml_dsa_params")}


def cert_payload(cert: dict) -> dict:
    return {
        "schema": cert["schema"], "root_fp": cert["root_fp"], "key_id": cert["key_id"],
        "role": cert["role"], "epoch": cert["epoch"], "ed25519_pub": cert["ed25519_pub"],
        "ml_dsa_pub": cert["ml_dsa_pub"], "ml_dsa_params": cert["ml_dsa_params"],
        "not_before": cert["not_before"], "not_after": cert["not_after"],
    }


def verify_hybrid(pub: dict, domain: str, message: bytes, sigs: list) -> tuple[bool, str]:
    kid = key_id(pub)
    ed = ml = None
    for sig in sigs or []:
        if sig.get("key") != kid:
            continue
        if sig.get("alg") == "ed25519":
            ed = b64u(sig["sig"])
        elif sig.get("alg") == pub["ml_dsa_params"]:
            ml = b64u(sig["sig"])
    if ed is None or ml is None:
        return False, "both signatures required"
    ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(b64u(pub["ed25519_pub"]))
    try:
        ed_pub.verify(ed, domain.encode() + b"\x00" + message)
    except InvalidSignature:
        return False, "ed25519 signature invalid"
    cls = ML.get(pub["ml_dsa_params"])
    if cls is None:
        return False, "unknown ML-DSA parameter set"
    ml_pub = cls.from_public_bytes(b64u(pub["ml_dsa_pub"]))
    try:
        ml_pub.verify(ml, message, context=domain.encode())
    except InvalidSignature:
        return False, "ML-DSA signature invalid"
    return True, ""


def verify_inclusion(receipt: dict) -> bool:
    leaf = hashlib.sha256(b"\x00" + receipt["statement_hash"].encode()).digest()
    fn, sn = int(receipt["index"]), int(receipt["size"]) - 1
    root = leaf
    for p in receipt["proof"]:
        h = b64u(p)
        if (fn & 1) or fn == sn:
            root = hashlib.sha256(b"\x01" + h + root).digest()
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            root = hashlib.sha256(b"\x01" + root + h).digest()
        fn >>= 1
        sn >>= 1
        if sn == 0:
            break
    return hmac.compare_digest(b64u_enc(root), receipt["root_hash"])


def verify_bundle(bundle: dict, roots: dict, log_pub: dict | None = None) -> tuple[bool, str]:
    try:
        st = bundle["statement"]
        cadence = st["cadence"]
        if int(cadence["period_seconds"]) <= 0 or int(cadence["grace_seconds"]) < 0:
            return False, "invalid cadence values"
        datetime.fromisoformat(st["issued_at"].replace("Z", "+00:00"))
        datetime.fromisoformat(cadence["deadline"].replace("Z", "+00:00"))
        cert = bundle["key_chain"][-1]
        root = roots.get(st["org"]["root_fp"])
        if root is None:
            return False, "root fingerprint is not pinned"
        root_id = key_id(root)
        if root_id != st["org"]["root_fp"] or cert["root_fp"] != root_id or cert["key_id"] != st["key"]["id"]:
            return False, "key chain identity mismatch"
        nb = datetime.strptime(cert["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        na = datetime.strptime(cert["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        if time.time() < nb or time.time() > na:
            return False, "key certificate outside validity window"
        ok, why = verify_hybrid(root, "serinus/v1/key-cert", canon(cert_payload(cert)), cert.get("signatures", []))
        if not ok:
            return False, "key certificate: " + why
        epoch = cert_public(cert)
        ok, why = verify_hybrid(epoch, "serinus/v1/statement", canon(st), bundle.get("signatures", []))
        if not ok:
            return False, "statement: " + why
        st_hash = "sha256:" + hash_hex(canon(st))
        receipt = bundle.get("receipt")
        if log_pub is not None and receipt is None:
            return False, "receipt required when log key is pinned"
        if receipt:
            if receipt.get("statement_hash") != st_hash:
                return False, "receipt statement hash mismatch"
            if not verify_inclusion(receipt):
                return False, "receipt inclusion proof invalid"
            if log_pub is None:
                return False, "receipt present but no log key pinned"
            cp = receipt["checkpoint"]
            if cp["origin"] != receipt["log_id"] or cp["size"] != receipt["size"] or cp["root_hash"] != receipt["root_hash"]:
                return False, "checkpoint does not bind receipt"
            payload = {"schema": cp["schema"], "origin": cp["origin"], "size": cp["size"], "root_hash": cp["root_hash"], "timestamp": cp["timestamp"]}
            if cp.get("note_hash"):
                payload["note_hash"] = cp["note_hash"]
                if cp["note_hash"] != hash_hex(receipt.get("note", "").encode()):
                    return False, "checkpoint note hash mismatch"
            ok, why = verify_hybrid(log_pub, "serinus/v1/log-checkpoint", canon(payload), cp.get("signatures", []))
            if not ok:
                return False, "checkpoint: " + why
        return True, st_hash
    except Exception as exc:  # malformed input must fail closed, not crash the indexer
        return False, f"verification error: {exc}"


def load_json(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)
