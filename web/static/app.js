"use strict";

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const fmt = (s) => {
  if (!s) return "—";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? s : d.toISOString().replace(".000Z", "Z");
};
const short = (s) => (s && s.length > 22 ? s.slice(0, 10) + "…" + s.slice(-8) : s || "");
const badge = (status) => el("span", "badge " + status, status.replaceAll("_", " "));
let staticMode = false;
let currentBundlePath = null;
let trust = {};
let mirrorInfo = null;

function computeStatus(o) {
  const state = o.state || "normal";
  if (state === "duress") return "duress";
  const now = Date.now();
  const deadline = Date.parse(o.deadline || "");
  const issued = Date.parse(o.issued_at || "");
  const period = Number(o.period_seconds || 0) * 1000;
  const grace = Number(o.grace_seconds || 0) * 1000;
  if (!Number.isFinite(deadline) || !Number.isFinite(issued)) return state === "degraded" ? "degraded" : "invalid";
  if (now > deadline) return now > deadline + grace ? "overdue" : "due_soon";
  if (period > 0 && now - issued >= period * 0.8) return "due_soon";
  return state === "degraded" ? "degraded" : "valid";
}

async function api(path) {
  const r = await fetch(path, { headers: { accept: "application/json" } });
  if (!r.ok) throw new Error(r.status + " " + r.statusText);
  return r.json();
}

function renderOrg(o) {
  const li = el("li");
  const a = el("a", "", o.name || o.org_id);
  a.href = "#org=" + encodeURIComponent(o.root_fp);
  const dom = el("span", "mono", o.domain);
  const fp = el("span", "mono", o.root_fp);
  const status = o.status || computeStatus(o);
  const meta = el("span", "meta", "seq " + o.sequence + " · " + fmt(o.issued_at));
  li.append(a, dom, badge(status), meta, fp);
  return li;
}

async function allOrgs() {
  if (staticMode) {
    if (!trust.mirror_key || !window.SerinusVerify) {
      $("#net").textContent = "mirror unverified: no pinned mirror key";
      return [];
    }
    const r = await fetch("/.well-known/serinus/mirror.json", { headers: { accept: "application/json" } });
    if (!r.ok) { $("#net").textContent = "mirror manifest missing"; return []; }
    const env = await r.json();
    const result = await window.SerinusVerify.verifyMirror(env, trust.mirror_key);
    if (!result.ok) { $("#net").textContent = "mirror signature invalid"; return []; }
    mirrorInfo = result.manifest;
    const pinned = Object.keys(trust.roots || {});
    if (!pinned.length) { $("#net").textContent = "no pinned org roots"; return []; }
    const orgs = (mirrorInfo.organisations || []).filter((o) => pinned.includes(o.root_fp));
    const age = mirrorInfo.generated_at ? fmt(mirrorInfo.generated_at) : "unknown";
    $("#net").textContent = "signed mirror · updated " + age + " · " + orgs.length + " pinned orgs";
    return orgs;
  }
  const roots = Object.keys(trust.roots || {});
  if (!roots.length) {
    $("#net").textContent = "no pinned org roots";
    return [];
  }
  const data = await api("/api/v1/search?q=");
  return data.results.filter((o) => roots.includes(o.root_fp));
}

async function loadIndex() {
  const data = await allOrgs();
  const list = $("#org-list");
  list.replaceChildren();
  $("#empty").hidden = data.length !== 0;
  for (const o of data) list.append(renderOrg(o));
}

async function loadAlerts() {
  const data = await api("/api/v1/alerts");
  if (!data.alerts.length) return;
  $("#alerts").hidden = false;
  const list = $("#alert-list");
  list.replaceChildren();
  for (const a of data.alerts) {
    const li = el("li");
    li.append(el("strong", "", a.kind + " "), document.createTextNode(a.detail || ""));
    list.append(li);
  }
}

async function search(q) {
  let data = await allOrgs();
  if (q) {
    const needle = q.toLowerCase();
    data = data.filter((o) => [o.org_id, o.domain, o.name, o.root_fp].some((v) => (v || "").toLowerCase().includes(needle)));
  }
  const list = $("#org-list");
  list.replaceChildren();
  $("#empty").hidden = data.length !== 0;
  for (const o of data) list.append(renderOrg(o));
  $("#results").querySelector("h2").textContent = q ? "Results for " + q : "Organisations";
}

function statusBox(status) {
  const box = $("#status-box");
  box.className = "status-box " + (status === "valid" ? "ok" : status === "overdue" || status === "duress" ? "critical" : "warn");
  box.replaceChildren(badge(status), document.createTextNode(" This organisation is currently " + status.replaceAll("_", " ") + "."));
}

let currentOrg = null;
let currentLatest = null;
let currentBundle = null;

function setRawCanary(bundle) {
  const raw = $("#raw-canary");
  if (!raw) return;
  if (!bundle) {
    raw.textContent = "Raw canary unavailable.";
    return;
  }
  raw.textContent = JSON.stringify(bundle, null, 2);
}

async function loadOrg(fp) {
  let data;
  if (!staticMode && !(trust.roots || {})[fp]) {
    throw new Error("root fingerprint is not pinned");
  }
  if (staticMode) {
    const all = await allOrgs();
    const o = all.find((x) => x.root_fp === fp);
    if (!o) throw new Error("not found");
    data = {
      org: { root_fp: o.root_fp, org_id: o.org_id, domain: o.domain, name: o.name, first_seen: o.issued_at },
      status: computeStatus(o),
      statements: [{ hash: o.statement_hash, seq: o.sequence, issued_at: o.issued_at, previous: o.previous,
                     deadline: o.deadline, state: o.state,
                     period_seconds: o.period_seconds, grace_seconds: o.grace_seconds }],
    };
    if (!o.bundle || !o.bundle.startsWith("bundles/")) throw new Error("invalid mirror bundle path");
    currentBundlePath = "/" + o.bundle;
  } else {
    data = await api("/api/v1/orgs/" + encodeURIComponent(fp));
    currentBundlePath = null;
  }
  currentOrg = fp;
  currentLatest = data.statements.length ? data.statements[0] : null;
  currentBundle = null;
  if (currentLatest) {
    try {
      currentBundle = currentBundlePath
        ? await (await fetch(currentBundlePath, { headers: { accept: "application/json" } })).json()
        : await api("/api/v1/orgs/" + encodeURIComponent(fp) + "/statements/" + currentLatest.seq);
      setRawCanary(currentBundle);
    } catch (e) {
      setRawCanary(null);
    }
  }
  $("#results").hidden = true;
  $("#detail").hidden = false;
  $("#detail-title").textContent = data.org.name + " (" + data.org.domain + ")";
  $("#detail-meta").replaceChildren(
    el("span", "mono", data.org.root_fp), document.createTextNode(" · first seen " + fmt(data.org.first_seen))
  );
  statusBox(data.status);
  const hist = $("#history");
  hist.replaceChildren();
  for (const s of data.statements) {
    const li = el("li");
    li.append(el("span", "seq", "#" + s.seq), badge(s.state === "normal" ? "valid" : s.state), el("span", "", fmt(s.issued_at)),
      el("span", "mono", short(s.hash)));
    hist.append(li);
  }
}

async function route() {
  const m = location.hash.match(/^#org=(.+)$/);
  if (m) {
    try { await loadOrg(decodeURIComponent(m[1])); } catch (e) { location.hash = ""; }
  } else {
    $("#detail").hidden = true;
    $("#results").hidden = false;
    await loadIndex();
  }
}

$("#search").addEventListener("submit", (e) => {
  e.preventDefault();
  search($("#q").value.trim());
});
$("#verify").addEventListener("click", async () => {
  const out = $("#verify-out");
  out.hidden = false;
  out.replaceChildren(el("p", "meta", "Verifying…"));
  if (!currentLatest || !window.SerinusVerify) {
    out.replaceChildren(el("p", "meta", "Browser verifier unavailable."));
    return;
  }
  try {
    const bundle = currentBundle;
    const expected = { rootFP: currentOrg, sequence: currentLatest.seq, statementHash: currentLatest.hash, logKey: trust.log_key };
    if (staticMode && currentLatest.seq > 1) {
      expected.previousHash = currentLatest.previous || "";
    }
    if (!staticMode && currentLatest.seq > 1) {
      try {
        const prev = currentBundlePath
          ? await (await fetch(currentBundlePath.replace(/[^/]+$/, String(currentLatest.seq - 1) + ".json"), { headers: { accept: "application/json" } })).json()
          : await api("/api/v1/orgs/" + encodeURIComponent(currentOrg) + "/statements/" + (currentLatest.seq - 1));
        expected.previousHash = prev.receipt?.statement_hash || null;
      } catch (e) { expected.previousHash = null; }
    }
    const result = await window.SerinusVerify.verifyBundle(bundle, expected);
    const list = el("ul", "checks");
    for (const c of result.checks) {
      const li = el("li", c.ok ? "check-ok" : "check-bad");
      li.textContent = (c.ok ? "✓ " : "✗ ") + c.name + (c.detail ? " — " + c.detail : "");
      list.append(li);
    }
    out.replaceChildren(
      el("p", result.ok ? "check-ok" : "check-bad", result.ok ? "Verified locally." : "Verification failed."),
      list
    );
  } catch (e) {
    out.replaceChildren(el("p", "check-bad", "Verification error: " + e.message));
  }
});
$("#back").addEventListener("click", () => { location.hash = ""; });
window.addEventListener("hashchange", route);

fetch("/trust.json").then((r) => r.ok ? r.json() : {}).then((t) => { trust = t || {}; }).catch(() => {}).finally(() => {
  api("/api/v1/health").then((h) => {
    $("#net").textContent = h.ok ? "index online" : "index unavailable";
    loadAlerts().catch(() => {});
  }).catch(() => {
    staticMode = true;
    $("#net").textContent = "signed mirror (verifying)";
    $("#alerts").hidden = true;
  }).finally(() => { route().catch(() => {}); });
});
