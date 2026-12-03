import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const ML = { "ml-dsa-44": ml_dsa44, "ml-dsa-65": ml_dsa65, "ml-dsa-87": ml_dsa87 };

function b64u(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64uEnc(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function canon(v) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("non-integer number in canonical form");
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  }
  throw new Error("unsupported canonical value");
}
async function sha256(bytes) {
  const d = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(d);
}
async function sha256hex(bytes) {
  return [...(await sha256(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function keyID(pub) {
  const msg = enc.encode(canon({
    role: pub.role, epoch: pub.epoch, ed25519_pub: pub.ed25519_pub,
    ml_dsa_pub: pub.ml_dsa_pub, ml_dsa_params: pub.ml_dsa_params,
  }));
  return "sha256:" + (await sha256hex(msg));
}
function certPayload(c) {
  return {
    schema: c.schema, root_fp: c.root_fp, key_id: c.key_id, role: c.role, epoch: c.epoch,
    ed25519_pub: c.ed25519_pub, ml_dsa_pub: c.ml_dsa_pub, ml_dsa_params: c.ml_dsa_params,
    not_before: c.not_before, not_after: c.not_after,
  };
}
async function verifyHybrid(pub, domain, message, sigs, errors) {
  const id = await keyID(pub);
  let ed = null, ml = null;
  for (const s of sigs || []) {
    if (s.key !== id) continue;
    if (s.alg === "ed25519") ed = b64u(s.sig);
    else if (s.alg === pub.ml_dsa_params) ml = b64u(s.sig);
  }
  if (!ed || !ml) { errors.push("both Ed25519 and " + pub.ml_dsa_params + " signatures are required"); return false; }
  const edMsg = new Uint8Array([...enc.encode(domain + "\0"), ...message]);
  if (!ed25519.verify(ed, edMsg, b64u(pub.ed25519_pub))) { errors.push("Ed25519 signature invalid"); return false; }
  const m = ML[pub.ml_dsa_params];
  if (!m) { errors.push("unknown ML-DSA parameter set"); return false; }
  if (!m.verify(ml, message, b64u(pub.ml_dsa_pub), { context: enc.encode(domain) })) {
    errors.push("ML-DSA signature invalid"); return false;
  }
  return true;
}
async function verifyCheckpoint(bundle, receipt, errors, expectedLogKey) {
  if (!expectedLogKey) { errors.push("log public key not pinned out of band; checkpoint not verified"); return false; }
  const logKey = expectedLogKey;
  if (expectedLogKey && bundle.log) {
    const want = await keyID(expectedLogKey);
    const got = await keyID(bundle.log);
    if (want !== got) { errors.push("bundle log key does not match the pinned log key"); return false; }
  }
  const cp = receipt.checkpoint;
  if (cp.origin !== receipt.log_id || cp.size !== receipt.size || cp.root_hash !== receipt.root_hash) {
    errors.push("checkpoint does not bind receipt");
    return false;
  }
  const payload = { schema: cp.schema, origin: cp.origin, size: cp.size, root_hash: cp.root_hash, timestamp: cp.timestamp };
  if (cp.note_hash) payload.note_hash = cp.note_hash;
  const raw = enc.encode(canon(payload));
  return verifyHybrid(logKey, "serinus/v1/log-checkpoint", raw, cp.signatures, errors);
}
async function verifyReceipt(bundle, receipt, errors) {
  if (!receipt) return true;
  const leaf = await sha256(new Uint8Array([0, ...enc.encode(receipt.statement_hash)]));
  let fn = receipt.index, sn = receipt.size - 1, r = leaf;
  for (const p of receipt.proof) {
    const h = b64u(p);
    let combined;
    if ((fn & 1) === 1 || fn === sn) {
      combined = [1, ...h, ...r];
      if ((fn & 1) === 0) { while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    } else {
      combined = [1, ...r, ...h];
    }
    r = await sha256(new Uint8Array(combined));
    fn >>= 1; sn >>= 1;
    if (sn === 0) break;
  }
  const root = b64uEnc(r);
  if (root !== receipt.root_hash) { errors.push("inclusion proof does not reach the checkpoint root"); return false; }
  return true;
}
export async function verifyBundle(bundle, expected = {}) {
  const errors = [], checks = [];
  const add = (name, ok, detail) => { checks.push({ name, ok, detail: detail || "" }); if (!ok) errors.push(name + (detail ? ": " + detail : "")); };
  try {
    if (!bundle || bundle.schema !== "serinus/bundle/1") throw new Error("not a Serinus bundle");
    const st = bundle.statement;
    const raw = enc.encode(canon(st));
    const stHash = "sha256:" + (await sha256hex(raw));
    add("statement canonicalised", true, stHash);
    if (expected.rootFP) add("requested root fingerprint", st.org.root_fp === expected.rootFP, st.org.root_fp);
    if (expected.statementHash) add("requested statement hash", stHash === expected.statementHash, stHash);
    if (expected.sequence !== undefined) add("requested sequence", st.sequence === expected.sequence, String(st.sequence));
    if (expected.previousHash !== undefined) add("previous hash", (st.previous || "") === expected.previousHash, st.previous || "");
    const cert = bundle.key_chain[bundle.key_chain.length - 1];
    add("key chain present", !!cert);
    if (!cert) return { ok: false, checks, errors, statementHash: stHash };
    add("key id matches", cert.key_id === st.key.id, cert.key_id);
    const now = Date.now();
    const nb = Date.parse(cert.not_before), na = Date.parse(cert.not_after);
    const windowOk = Number.isFinite(nb) && Number.isFinite(na) && now >= nb && now <= na;
    add("key certificate validity window", windowOk, cert.not_before + " .. " + cert.not_after);
    const epoch = {
      role: cert.role, epoch: cert.epoch, ed25519_pub: cert.ed25519_pub,
      ml_dsa_pub: cert.ml_dsa_pub, ml_dsa_params: cert.ml_dsa_params,
    };
    add("statement signature", await verifyHybrid(epoch, "serinus/v1/statement", raw, bundle.signatures, errors));
    if (bundle.root) {
      const rootID = await keyID(bundle.root);
      add("root fingerprint", rootID === st.org.root_fp, rootID);
      const cRaw = enc.encode(canon(certPayload(cert)));
      add("key certificate signature", await verifyHybrid(bundle.root, "serinus/v1/key-cert", cRaw, cert.signatures, errors));
    } else {
      add("root key present", false, "bundle did not include the root public key");
    }
    const prev = st.previous || "";
    const want = await sha256hex(enc.encode("serinus/v1/challenge\0" + prev + (st.freshness.drand?.randomness || "") + (st.freshness.bitcoin?.[0]?.hash || "") + st.issued_at));
    add("freshness challenge", want === st.freshness.challenge, st.freshness.challenge);
    if (bundle.receipt) {
      add("receipt statement hash", bundle.receipt.statement_hash === stHash);
      add("inclusion proof", await verifyReceipt(bundle, bundle.receipt, errors));
      add("checkpoint signature", await verifyCheckpoint(bundle, bundle.receipt, errors, expected.logKey));
      if (bundle.receipt.note) {
        const noteHash = await sha256hex(enc.encode(bundle.receipt.note));
        add("Tessera checkpoint note", noteHash === bundle.receipt.checkpoint.note_hash, noteHash);
      }
    } else {
      add("log receipt present", false, "no receipt");
    }
    return { ok: errors.length === 0, checks, errors, statementHash: stHash };
  } catch (e) {
    errors.push(String(e && e.message ? e.message : e));
    return { ok: false, checks, errors };
  }
}


export async function verifyMirror(envelope, expectedKey) {
  const errors = [];
  if (!envelope || !envelope.manifest || !envelope.signatures) return { ok: false, errors: ["not a mirror envelope"] };
  if (!expectedKey) return { ok: false, errors: ["no pinned mirror key"] };
  const raw = enc.encode(canon(envelope.manifest));
  const ok = await verifyHybrid(expectedKey, "serinus/v1/mirror", raw, envelope.signatures, errors);
  return { ok, manifest: envelope.manifest, errors };
}
