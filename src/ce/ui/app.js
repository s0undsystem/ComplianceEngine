const M = {
  "technical-config":   {l:"Config & settings", c:"var(--ok)",      b:"b-ok",      auto:1},
  "log-or-result":      {l:"Logs & results",    c:"var(--info)",    b:"b-info",    auto:1},
  "third-party-report": {l:"Vendor report",     c:"var(--warn)",    b:"b-warn",    auto:0},
  "policy-document":    {l:"Document",          c:"var(--neutral)", b:"b-neutral", auto:0},
  "observation":        {l:"Observation",       c:"var(--crit)",    b:"b-crit",    auto:0},
  "unclassified":       {l:"Unclassified",      c:"var(--idle)",    b:"b-idle",    auto:0}
};
const MORDER = ["technical-config","log-or-result","third-party-report","policy-document","observation","unclassified"];
const ST = {
  "pass":{l:"Collected",b:"b-ok"}, "manual":{l:"Manual",b:"b-info"},
  "not-collected":{l:"Not collected",b:"b-idle"}, "error":{l:"Error",b:"b-warn"},
  "partial":{l:"Partial",b:"b-warn"},
  "not-applicable":{l:"Not applicable",b:"b-neutral"},
  "fail":{l:"Failing",b:"b-crit"}
};
const KIND = {"requirement":"REQ","sub-requirement":"SUB","testing-procedure":"PROC"};
/* `status` on a system says whether it was CONFIRMED AS AN EVIDENCE SOURCE.
   It never said anything about a connection, and rendering "confirmed" as
   "Connected" claimed a working integration for systems with no collector at
   all. Connection state comes from what collectors actually did; see RUN. */
const SOURCE = {"confirmed":"confirmed source","candidate":"unconfirmed source",
                "retired":"retired","unknown":""};

const N = DATA.nodes, byId = {}; N.forEach(n => byId[n.id] = n);
const REQS = N.filter(n => n.kind === "requirement");
const kids = {}; N.forEach(n => { if (n.parent) (kids[n.parent] = kids[n.parent] || []).push(n); });
/* Three honest counts. Nodes (649) include the structure: a requirement, or a
   sub-requirement that only exists to hold its procedures. Items are what
   needs evidence: a testing procedure, or a sub-requirement with none split
   out. Work units expand each shared item into its team lanes, which is what
   the 2025 board looked like once the QSA split a task per team. */
const isItem = n => n.kind !== "requirement" && !(kids[n.id] || []).length;
const ITEMS = N.filter(isItem);
const units = list => list.reduce((a, n) => a + Math.max(1, (n.lanes || []).length), 0);
/* Deliverables expand both dimensions: each kind of evidence an item needs,
   for each team lane that owes it. The largest honest count. */
const deliverables = list => list.reduce((a, n) => a + Math.max(1, (n.types || []).length) * Math.max(1, (n.lanes || []).length), 0);
const WORK_UNITS = units(ITEMS), DELIVERABLES = deliverables(ITEMS);
/* Items some collector definition claims, whether or not it has run yet:
   the automation that is built, as distinct from the automation that is
   possible (method) or that has produced evidence (status). */
const CLAIMED = new Set();
DATA.systems.forEach(s => (s.collectors || []).forEach(c => (c.satisfies || []).forEach(id => CLAIMED.add(id))));
const STATUS_ORDER = ["pass", "partial", "fail", "not-collected", "not-applicable"];
const SCOL = {pass:"var(--ok)", partial:"var(--warn)", fail:"var(--crit)", "not-collected":"var(--surface-3)", "not-applicable":"var(--neutral)"};
function statusBar(list, cls) {
  const t = list.length || 1, c = {};
  list.forEach(n => c[n.status] = (c[n.status] || 0) + 1);
  return `<div class="bar gap ${cls || ""}">` + STATUS_ORDER.filter(k => c[k]).map(k =>
    `<span style="width:${(100 * c[k] / t).toFixed(3)}%;background:${SCOL[k]}" title="${ST[k].l}: ${c[k]}"></span>`).join("") + `</div>`;
}
/* Part-to-whole of one population by state. Status colours are reserved and
   never carry identity alone: every segment has a 2px surface gap and the
   legend beside it names and counts each state. */
function donut(list, size) {
  const t = list.length || 1, c = {};
  list.forEach(n => c[n.status] = (c[n.status] || 0) + 1);
  const r = (size / 2) - 7, C = 2 * Math.PI * r, gap = 2;
  let off = 0;
  const segs = STATUS_ORDER.filter(k => c[k]).map(k => {
    const len = Math.max(0, C * c[k] / t - gap);
    const el = `<circle r="${r}" cx="${size/2}" cy="${size/2}" fill="none" stroke="${SCOL[k]}" stroke-width="10"
      stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 ${size/2} ${size/2})"><title>${ST[k].l}: ${c[k]}</title></circle>`;
    off += C * c[k] / t;
    return el;
  }).join("");
  return `<svg class="donut" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="status of ${t} items">${segs}</svg>`;
}
/* Lanes met: every lane on a shared item, one per unshared item. */
function unitsMet(list) {
  let met = 0;
  list.forEach(n => {
    if ((n.lanes || []).length) met += n.lanes.filter(l => l.status !== "not-collected").length;
    else if (n.status === "pass" || n.status === "not-applicable") met += 1;
  });
  return met;
}
function statusLegend(list) {
  const t = list.length || 1, c = {};
  list.forEach(n => c[n.status] = (c[n.status] || 0) + 1);
  return `<div class="legend">` + STATUS_ORDER.filter(k => c[k]).map(k =>
    `<div class="lrow"><i style="background:${SCOL[k]}"></i><span class="nm">${ST[k].l}</span>
     <span class="ct">${c[k]}</span><span class="pc">${pct(c[k], t)}%</span></div>`).join("") + `</div>`;
}

const NOW = new Date(DATA.now);
const DAY = 86400000;
/* whole days from now to an ISO instant; null when there is no instant */
const daysUntil = iso => iso ? Math.floor((new Date(iso) - NOW) / DAY) : null;
const fmtBytes = b => b == null ? "" : b < 1024 ? b + " B" : b < 1048576 ? (b/1024).toFixed(1) + " KB" : (b/1048576).toFixed(2) + " MB";
const short = h => h ? h.slice(0, 12) : "";
const esc = s => { const d = document.createElement("span"); d.textContent = s == null ? "" : String(s); return d.innerHTML; };
const pct = (a, b) => b ? Math.round(100 * a / b) : 0;
const fam = r => N.filter(n => n.req === r);
const isAuto = n => n.method && M[n.method] && M[n.method].auto;

function mix(list) { const o = {}; list.forEach(n => { if (n.method) o[n.method] = (o[n.method] || 0) + 1; }); return o; }
function bar(counts, cls) {
  const t = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
  return `<div class="bar ${cls || ""}">` + MORDER.filter(k => counts[k])
    .map(k => `<span style="width:${(100 * counts[k] / t).toFixed(3)}%;background:${M[k].c}" title="${M[k].l}: ${counts[k]}"></span>`).join("") + `</div>`;
}
function legend(counts) {
  const t = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
  return `<div class="legend">` + MORDER.filter(k => counts[k]).map(k =>
    `<div class="lrow"><i style="background:${M[k].c}"></i><span class="nm">${M[k].l}</span>
     <span class="ct">${counts[k]}</span><span class="pc">${pct(counts[k], t)}%</span></div>`).join("") + `</div>`;
}
function meter(a, b) {
  return `<div class="meter"><div class="track"><div class="fill" style="width:${pct(a,b)}%"></div></div>
          <span class="pct">${pct(a,b)}%</span></div>`;
}
/* Every pointer in the tree, flattened with its control. `current` is the
   pointer that counts toward status today: not superseded, not expired.
   Same artifact can sit on several controls (one SSL Labs run answers
   4.2.1.b and 4.2.1.1.b), so counts of "artifacts" dedupe on sha256. */
const POINTERS = [];
N.forEach(n => (n.evidence || []).forEach(p => {
  const d = daysUntil(p.expires);
  POINTERS.push(Object.assign({}, p, {
    node: n, days: d,
    current: !p.supersededAt && (d == null || d >= 0),
    expired: !p.supersededAt && d != null && d < 0
  }));
}));
const ARTIFACTS = new Set(POINTERS.filter(p => p.current && p.sha256).map(p => p.sha256)).size;
/* The landing zone root, derived from the pointers themselves: strip the
   file and the requirement folder off any SharePoint uri. Nothing to link
   until the first artifact is stored, and then it is always right. */
const LANDING = (() => {
  const u = (POINTERS.find(p => /sharepoint\.com/.test(p.uri || "")) || {}).uri || "";
  const parts = u.split("/"); return parts.length > 3 ? parts.slice(0, -2).join("/") : "";
})();
const FINDINGS = (() => {
  const by = {};
  POINTERS.filter(p => p.status === "fail").forEach(p => {
    const f = by[p.collector] = by[p.collector] || {collector: p.collector, controls: new Set(), first: p.at, last: p.at, detail: "", open: false};
    if (p.at < f.first) f.first = p.at;
    if (p.at >= f.last) { f.last = p.at; f.detail = p.detail; }
    if (p.current) { f.open = true; f.controls.add(p.node.id); }
  });
  return Object.values(by).filter(f => f.open).map(f => Object.assign(f, {controls: [...f.controls].sort()}));
})();
const TICKETS = DATA.systems.filter(s => s.ticket);
const expBadge = p => {
  if (p.supersededAt) return `<span class="badge b-idle">superseded</span>`;
  if (p.days == null) return `<span class="badge b-neutral">no expiry</span>`;
  if (p.days < 0) return `<span class="badge b-crit dot">${-p.days}d overdue</span>`;
  if (p.days <= 30) return `<span class="badge b-warn dot">${p.days}d left</span>`;
  return `<span class="muted mono" style="font-size:.75rem">${p.days}d</span>`;
};
const spLink = (p, label) => p.uri ? `<a class="lnk" href="${esc(p.uri)}" target="_blank" rel="noopener">${label || "Open in SharePoint"} &nearr;</a>` : `<span class="muted">not stored</span>`;
const shaCell = h => h ? `<button class="sha mono" title="${esc(h)} (click to copy)" onclick="copyText('${esc(h)}', this)">${short(h)}</button>` : `<span class="muted">none</span>`;
function copyText(t, el) {
  try { navigator.clipboard.writeText(t); } catch (e) {}
  if (el) { const was = el.textContent; el.textContent = "copied"; setTimeout(() => el.textContent = was, 900); }
}
function download(name, text, mime) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], {type: mime || "text/plain"}));
  a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
/* Assessor exports, built in the browser from the same data the page shows.
   Nothing new is computed for them, so what the QSA receives is exactly
   what the dashboard claimed. */
const csvq = v => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
function exportCsv(rows, name) {
  const head = ["control","title","collector","status","collected_at","expires_at","superseded_at","sha256","bytes","sharepoint_url"];
  const body = rows.map(p => [p.node.id, p.node.title, p.collector, p.status, p.at, p.expires || "", p.supersededAt || "", p.sha256, p.bytes, p.uri].map(csvq).join(","));
  download(name, [head.join(",")].concat(body).join("\n"), "text/csv");
}
function exportMd(rows, name, heading) {
  const byReq = {};
  rows.forEach(p => (byReq[p.node.req] = byReq[p.node.req] || []).push(p));
  const out = [`# ${heading}`, "", `Generated ${DATA.generated}. ${rows.length} pointer(s), ${new Set(rows.map(p=>p.sha256)).size} distinct artifact(s).`, ""];
  Object.keys(byReq).sort((a,b)=>a-b).forEach(r => {
    const root = REQS.find(x => x.req === r);
    out.push(`## Requirement ${r}: ${root ? root.title : ""}`, "");
    out.push("| Control | Collector | Status | Collected | Expires | SHA-256 | Evidence |", "|---|---|---|---|---|---|---|");
    byReq[r].forEach(p => out.push(`| ${p.node.id} | ${p.collector} | ${p.status}${p.supersededAt ? " (superseded)" : ""} | ${(p.at||"").slice(0,10)} | ${(p.expires||"").slice(0,10)} | \`${p.sha256}\` | ${p.uri ? `[open](${p.uri})` : ""} |`));
    out.push("");
  });
  download(name, out.join("\n"), "text/markdown");
}
const mbadge = m => m ? `<span class="badge ${M[m].b} dot">${M[m].l}</span>` : `<span class="badge b-idle">none</span>`;
const sbadge = s => `<span class="badge ${(ST[s]||ST["not-collected"]).b} dot">${(ST[s]||{l:s}).l}</span>`;

/* ---------------- nav ---------------- */
const NAV = [
  {h:"#/",             t:"Dashboard",     n:""},
  {h:"#/requirements", t:"Requirements",  n:REQS.length},
  {h:"#/controls",     t:"Controls",      n:ITEMS.length},
  {h:"#/evidence",     t:"Evidence",      n:ARTIFACTS},
  {h:"#/findings",     t:"Findings",      n:FINDINGS.length},
  {h:"#/sources",      t:"Data sources",  n:DATA.systems.length}
];
const ICONS = {
  "Dashboard":'<path d="M2 9 8 3l6 6"/><path d="M4 8v5h8V8"/>',
  "Requirements":'<rect x="3" y="2" width="10" height="12" rx="1.5"/><path d="M5.5 5.5h5M5.5 8h5M5.5 10.5h3"/>',
  "Controls":'<path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/><circle cx="5.5" cy="4.5" r="1.4"/><circle cx="10" cy="8" r="1.4"/><circle cx="6.5" cy="11.5" r="1.4"/>',
  "Evidence":'<path d="M4 2.5h5.5L13 6v7.5H4z"/><path d="M9.5 2.5V6H13"/><path d="M6 9h4M6 11h4"/>',
  "Findings":'<path d="M8 2.5 14 13H2z"/><path d="M8 6.5v3M8 11.2v.3"/>',
  "Data sources":'<ellipse cx="8" cy="4" rx="5" ry="2"/><path d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4"/><path d="M3 8c0 1.1 2.2 2 5 2s5-.9 5-2"/>'
};
function renderNav(route) {
  document.getElementById("nav").innerHTML =
    `<div class="navlabel">Program</div>` + NAV.map(i => {
      const on = i.h === "#/" ? route === "#/" : route.startsWith(i.h);
      return `<a class="navitem ${on ? "on" : ""}" href="${i.h}">
        <svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"
          stroke-linecap="round">${ICONS[i.t]}</svg>${i.t}
        ${i.n !== "" ? `<span class="n">${i.n}</span>` : ""}</a>`;
    }).join("");
}
function crumb(parts) {
  document.getElementById("crumb").innerHTML = parts.map((p, i) =>
    (i ? `<span class="sep">/</span>` : "") + (p.h ? `<a href="${p.h}">${esc(p.t)}</a>` : `<b>${esc(p.t)}</b>`)
  ).join("");
}

/* ---------------- dashboard ---------------- */
function vDashboard() {
  const counts = mix(ITEMS);
  const auto = ITEMS.filter(isAuto).length;
  const classified = ITEMS.filter(n => n.method).length;
  const manual = classified - auto;
  const sourced = ITEMS.filter(n => n.sources.length).length;
  const collected = ITEMS.filter(n => n.status === "pass").length;
  const partial = ITEMS.filter(n => n.status === "partial").length;
  const na = ITEMS.filter(n => n.status === "not-applicable").length;
  const asksTotal = ITEMS.reduce((a, n) => a + (n.asks || 0), 0);
  const activeCount = DATA.systems.filter(
    x => (x.collectors || []).some(c => c.active)).length;
  const inactiveCount = DATA.systems.filter(
    x => (x.collectors || []).length && !(x.collectors || []).some(c => c.active)).length;

  const claimed = ITEMS.filter(n => CLAIMED.has(n.id)).length;
  const due30 = new Set(POINTERS.filter(p => !p.supersededAt && p.days != null && p.days < 31).map(p => p.node.id)).size;
  const openTickets = Object.values(TICKETS.reduce((o, x) => { o[(x.ticket.to||"?") + "|" + (x.ticket.ref||"")] = x.ticket; return o; }, {})).filter(t => !["closed","approved"].includes(t.status)).length;
  const done = collected + na, failing = ITEMS.filter(n => n.status === "fail").length;
  const remaining = ITEMS.length - done - partial;
  const kpis = [
    [done ? "ok" : "idle", done, "Done", `${pct(done, ITEMS.length)}% of ${ITEMS.length} items${na ? ` &middot; ${na} not applicable` : ""}`],
    [partial ? "" : "idle", partial, "Partial", "some lanes still owed"],
    ["", remaining, "Remaining", `${failing} failing &middot; ${claimed - ITEMS.filter(n => CLAIMED.has(n.id) && n.status !== "not-collected").length} automated but not yet run`],
    [due30 ? "crit" : "idle", due30, "Expiring in 30 days", "including overdue"],
    [openTickets ? "" : "idle", openTickets, "Open tickets", `${TICKETS.length} systems waiting`]
  ].map(([c, v, l, s]) => `<div class="kpi ${c}"><div class="lab">${l}</div>
      <div class="val">${v}</div><div class="sub2">${s}</div></div>`).join("");

  const reqRows = REQS.map(r => {
    const f = fam(r.req).filter(isItem), mx = mix(f);
    const a = f.filter(isAuto).length, cl = f.filter(n => n.method).length;
    const done = f.filter(n => n.status === "pass" || n.status === "not-applicable").length;
    return `<tr class="click" onclick="go('#/requirements/${r.req}')">
      <td><span class="ref">REQ ${r.req}</span></td>
      <td class="wrap">${esc(r.title)}</td>
      <td class="num">${f.length}</td>
      <td class="num">${units(f)}</td>
      <td style="min-width:110px">${statusBar(f)}</td>
      <td style="min-width:110px">${meter(done, f.length)}</td></tr>`;
  }).join("");

  const flagCounts = {};
  N.forEach(n => (n.flags || []).forEach(f => flagCounts[f] = (flagCounts[f] || 0) + 1));
  const maxF = Math.max(1, ...Object.values(flagCounts));
  const flagRows = Object.entries(flagCounts).sort((a, b) => b[1] - a[1]).map(([f, c]) =>
    `<div class="lrow"><span class="nm">${esc(DATA.flagLabels[f] || f)}</span>
      <span class="ct">${c}</span>
      <span style="width:64px"><span style="display:block;height:4px;border-radius:99px;
        background:var(--accent);width:${100 * c / maxF}%"></span></span></div>`).join("");

  /* The internal list. The store first - nothing below it means anything if
     evidence cannot be written and verified - then every system with a
     collector, labelled by how its evidence actually arrives. */
  const st = DATA.store || {};
  const storeOk = st.status === "connected";
  const verdicts = st.verdicts || {};
  const storeLine = storeOk
    ? `connected${st.verified_at ? ` &middot; verified ${esc(st.verified_at.slice(0,10))}: ${Object.entries(verdicts).map(([k,v])=>`${v} ${k}`).join(", ")}` : ""}`
    : (st.status ? esc(st.status) : "no record yet");
  const sysRows = `<div class="lrow"><i style="background:${storeOk ? "var(--ok)" : "var(--warn)"}"></i>
      <span class="nm">Evidence store &middot; SharePoint</span>
      <span class="hint" style="margin-left:auto;text-align:right">${storeLine}</span></div>`
    + DATA.systems.filter(s => (s.collectors||[]).length).map(s => {
      const on = (s.collectors||[]).some(c=>c.active);
      const modes = [...new Set(s.collectors.map(c=>c.mode))].join(" / ");
      const cad = [...new Set(s.collectors.map(c=>c.cadence).filter(Boolean))].join(" / ");
      const last = s.collectors.map(c=>c.lastRun).filter(Boolean).sort().pop();
      return `<div class="lrow"><i style="background:${on ? "var(--ok)" : "var(--warn)"}"></i>
        <span class="nm">${esc(s.name)}</span>
        <span class="hint" style="margin-left:auto;text-align:right">${esc(modes)}${cad?" &middot; "+esc(cad):""}${last?" &middot; "+esc(last.slice(0,10)):" &middot; never run"}</span></div>`;
    }).join("");

  /* Trend: controls holding current evidence at each committed seal. */
  const H = DATA.history || [];
  let trend = `<div class="empty" style="padding:1rem">No seals committed yet</div>`;
  if (H.length) {
    const W = 320, Hh = 56, max = Math.max(1, ...H.map(h => h.controls));
    const pts = H.map((h, i) => [H.length === 1 ? W/2 : i * W / (H.length - 1), Hh - 4 - (h.controls / max) * (Hh - 8)]);
    const path = pts.map((q, i) => (i ? "L" : "M") + q[0].toFixed(1) + " " + q[1].toFixed(1)).join(" ");
    const lastH = H[H.length - 1], firstH = H[0];
    trend = `<svg class="spark" viewBox="0 0 ${W} ${Hh}" preserveAspectRatio="none">
        <path d="${path}" fill="none" stroke="var(--text-2)" stroke-width="1.5"/>
        ${pts.map((q, i) => `<circle cx="${q[0].toFixed(1)}" cy="${q[1].toFixed(1)}" r="2.2" fill="var(--bg)" stroke="var(--text)" stroke-width="1.2"><title>${esc((H[i].at||"").slice(0,10))}: ${H[i].controls} controls, ${H[i].artifacts} artifacts</title></circle>`).join("")}
      </svg>
      <div class="lrow" style="margin-top:.4rem"><span class="nm">${esc((firstH.at||"").slice(0,10))} to ${esc((lastH.at||"").slice(0,10))}</span>
        <span class="ct">${lastH.controls} controls &middot; ${lastH.artifacts} artifacts &middot; ${H.length} seal${H.length>1?"s":""}</span></div>`;
  }
  /* Expiry queue, straight from expires_at on the current pointers. */
  const cur = POINTERS.filter(p => !p.supersededAt);
  const bucket = (lo, hi) => new Set(cur.filter(p => p.days != null && p.days >= lo && p.days < hi).map(p => p.node.id)).size;
  const due = [["Overdue", bucket(-1e9, 0), "b-crit", "overdue"], ["30 days", bucket(0, 31), "b-warn", "30"],
               ["60 days", bucket(31, 61), "b-neutral", "60"], ["90 days", bucket(61, 91), "b-neutral", "90"]];
  const dueRows = due.map(([l, c, b, k]) => `<a class="lrow" href="#/evidence?due=${k}"><span class="nm">${l}</span>
      <span class="ct"><span class="badge ${c ? b : "b-idle"}">${c}</span></span></a>`).join("");
  /* Findings: what is currently failing, by collector. */
  const findRows = FINDINGS.length ? FINDINGS.map(f => `<a class="lrow" href="#/findings"><i style="background:var(--crit)"></i>
      <span class="nm mono" style="font-size:.75rem">${esc(f.collector)}</span>
      <span class="ct">${f.controls.length} ctl</span></a>`).join("")
    : `<div class="muted" style="font-size:.8125rem">Nothing failing</div>`;
  /* Tickets, grouped by who they went to: one Microsoft ask covers five systems. */
  const tk = {};
  TICKETS.forEach(x => { const k = (x.ticket.to || "?") + "|" + (x.ticket.ref || ""); (tk[k] = tk[k] || {t: x.ticket, systems: []}).systems.push(x.name); });
  const tkRows = Object.values(tk).length ? Object.values(tk).map(g => `<a class="lrow" href="#/sources">
      <span class="nm">${esc(g.t.to || "")}<span class="muted" style="font-size:.75rem"> &middot; ${g.systems.length} system${g.systems.length>1?"s":""}</span></span>
      <span class="ct"><span class="badge ${TSTAT[g.t.status] || "b-idle"}">${esc(g.t.ref || g.t.status)}</span></span></a>`).join("")
    : `<div class="muted" style="font-size:.8125rem">No open asks</div>`;

  return `<div class="phead"><div><h1>Program overview</h1>
      <p class="sub">PCI DSS v4.0 &middot; ${ITEMS.length} evidence items &middot; generated ${esc(DATA.generated)}</p></div></div>
    <div class="grid kpis">${kpis}</div>
    <div class="grid cols2">
      <div class="card"><header><h2>Requirement readiness</h2>
        <a class="hint" href="#/requirements">View all &rarr;</a></header>
        <div class="tablewrap"><table><thead><tr><th></th><th>Requirement</th>
          <th style="text-align:right">Items</th><th style="text-align:right">Units</th>
          <th>Status</th><th>Collected</th>
        </tr></thead><tbody>${reqRows}</tbody></table></div></div>
      <div style="display:flex;flex-direction:column;gap:.75rem;min-width:0">
        <div class="card"><header><h2>Progress</h2>
          <span class="hint">${ITEMS.length} items &middot; ${WORK_UNITS} work units</span></header>
          <div class="cbody hero">
            <div class="heronum"><div class="val">${pct(done, ITEMS.length)}<span class="unit">%</span></div>
              <div class="sub2">${done} of ${ITEMS.length} items done</div>
              <div class="sub2">${unitsMet(ITEMS)} of ${WORK_UNITS} work units met</div></div>
            ${donut(ITEMS, 128)}
          </div>
          <div class="cbody hero" style="padding-top:0;border-top:1px solid var(--border)">
            <div class="heronum"><div class="val" style="font-size:1.9rem">${pct(ITEMS.filter(n => isAuto(n) && (n.status === "pass" || n.status === "not-applicable")).length, auto)}<span class="unit">%</span></div>
              <div class="sub2">of the ${auto} automatable items collected</div>
              <div class="sub2">${manual} items are documents, interviews or observations</div></div>
            ${donut(ITEMS.filter(isAuto), 96)}
          </div>
          <div class="cbody" style="padding-top:0">${statusLegend(ITEMS)}</div></div>
        <div class="card"><header><h2>Connections</h2>
          <span class="hint"><a href="${esc(DATA.links.collect)}" target="_blank" rel="noopener" title="Opens the collect workflow in GitHub; run it from there">Run collect &nearr;</a>
            ${LANDING ? ` &middot; <a href="${esc(LANDING)}" target="_blank" rel="noopener">Landing zone &nearr;</a>` : ""}
            &middot; <a href="#/sources">Manage &rarr;</a></span></header>
          <div class="cbody">
            <div style="display:flex;gap:1.25rem;margin-bottom:.65rem">
              <div><div class="lab" style="font:500 .625rem/1 var(--mono);color:var(--text-3)">ACTIVE</div>
                <div class="mono" style="font-size:1.2rem;color:${activeCount?"var(--ok)":"var(--text-3)"}">${activeCount}</div></div>
              <div><div class="lab" style="font:500 .625rem/1 var(--mono);color:var(--text-3)">INACTIVE</div>
                <div class="mono" style="font-size:1.2rem;color:${inactiveCount?"var(--warn)":"var(--text-3)"}">${inactiveCount}</div></div>
              <div><div class="lab" style="font:500 .625rem/1 var(--mono);color:var(--text-3)">CONTROLS SERVED</div>
                <div class="mono" style="font-size:1.2rem">${sourced}</div></div>
            </div>${sysRows}</div></div>
        <div class="card"><header><h2>Evidence trend</h2>
          <span class="hint">controls with current evidence per seal</span></header>
          <div class="cbody">${trend}</div></div>
        <div class="grid" style="grid-template-columns:1fr 1fr">
          <div class="card"><header><h2>Expiring</h2><a class="hint" href="#/evidence">All &rarr;</a></header>
            <div class="cbody" style="padding:.6rem 1rem">${dueRows}</div></div>
          <div class="card"><header><h2>Findings</h2><a class="hint" href="#/findings">All &rarr;</a></header>
            <div class="cbody" style="padding:.6rem 1rem">${findRows}</div></div>
        </div>
        <div class="card"><header><h2>Waiting on tickets</h2>
          <span class="hint">${TICKETS.length} systems</span></header>
          <div class="cbody" style="padding:.6rem 1rem">${tkRows}</div></div>
      </div></div>`;
}
const TSTAT = {drafted:"b-idle", open:"b-warn", "in-progress":"b-info", approved:"b-ok", denied:"b-crit", closed:"b-neutral"};

/* ---------------- requirements ---------------- */
function vRequirements() {
  const rows = REQS.map(r => {
    const f = fam(r.req).filter(isItem), mx = mix(f);
    const a = f.filter(isAuto).length;
    const done = f.filter(n => n.status === "pass" || n.status === "not-applicable").length;
    return `<tr class="click" onclick="go('#/requirements/${r.req}')">
      <td><span class="ref">REQ ${r.req}</span></td>
      <td class="wrap"><strong style="font-weight:600">${esc(r.title)}</strong></td>
      <td class="num">${f.length}</td>
      <td class="num">${units(f)}</td>
      <td class="num">${a}</td>
      <td style="min-width:130px">${bar(mx)}</td>
      <td style="min-width:120px">${meter(done, f.length)}</td>
      <td class="num">${f.filter(n => n.sources.length).length}</td>
      <td class="num">${f.reduce((x, n) => x + (n.asks || 0), 0)}</td>
      <td class="muted">${esc((DATA.team && DATA.team.gates && DATA.team.gates[r.req]) || "")}</td></tr>`;
  }).join("");
  return `<div class="phead"><div><h1>Requirements</h1>
      <p class="sub">12 requirements &middot; ${ITEMS.length} evidence items &middot; ${WORK_UNITS} work units &middot; ${DELIVERABLES} deliverables</p></div></div>
    <div class="card"><div class="tablewrap"><table><thead><tr>
      <th></th><th>Requirement</th><th style="text-align:right">Items</th>
      <th style="text-align:right">Work units</th><th style="text-align:right">Automatable</th>
      <th>Evidence mix</th><th>Collected</th><th style="text-align:right">Sourced</th>
      <th style="text-align:right">Artifacts</th><th>Gate</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
}

/* ---------------- requirement detail ---------------- */
let OPEN = new Set();
function vRequirement(num) {
  const root = REQS.find(r => r.req === num);
  if (!root) return `<div class="empty">Requirement ${esc(num)} not found.</div>`;
  const f = fam(num).filter(isItem), mx = mix(f);
  const a = f.filter(isAuto).length;
  const done = f.filter(n => n.status === "pass").length;
  const kpis = [
    ["ac", f.length, "Evidence items", `${units(f)} work units &middot; ${deliverables(f)} deliverables`],
    ["ok", a, "Automatable", `${pct(a, f.length)}% of items`],
    [done ? "ok" : "idle", done, "Collected", `${f.filter(n => n.status === "partial").length} partial &middot; ${f.filter(n => n.status === "not-applicable").length} n/a`],
    ["", f.filter(n => n.sources.length).length, "Source mapped", ""],
    ["", f.reduce((x, n) => x + (n.asks || 0), 0), "Artifacts required", ""]
  ].map(([c, v, l, s]) => `<div class="kpi ${c}"><div class="lab">${l}</div>
      <div class="val">${v}</div>${s ? `<div class="sub2">${s}</div>` : ""}</div>`).join("");

  return `<a class="back" href="#/requirements">&larr; Requirements</a>
    <div class="phead"><div><h1>Requirement ${esc(num)}: ${esc(root.title)}</h1>
      <p class="sub">Full control breakdown${(DATA.team && DATA.team.gates && DATA.team.gates[num]) ? ` &middot; gate owner ${esc(DATA.team.gates[num])}` : ""}</p></div>
      <div class="actions"><button class="fbtn" onclick="exportReq('${esc(num)}','csv')">Evidence index CSV</button>
        <button class="fbtn" onclick="exportReq('${esc(num)}','md')">Markdown</button></div></div>
    <div class="grid kpis">${kpis}</div>
    <div class="card"><header><h2>Controls</h2>
      <span class="hint">${f.filter(n => n.status === "pass").length} collected &middot; ${f.filter(n => n.status === "partial").length} partial &middot; ${f.filter(n => n.status === "not-applicable").length} n/a</span></header>
      <div class="tree">${treeOf(root.id, 0)}</div></div>`;
}
function exportReq(num, kind) {
  const rows = POINTERS.filter(p => p.node.req === num && !p.supersededAt);
  const root = REQS.find(r => r.req === num);
  kind === "csv" ? exportCsv(rows, `evidence-index-req-${num}.csv`)
                 : exportMd(rows, `evidence-index-req-${num}.md`, `Evidence index: Requirement ${num} ${root ? root.title : ""}`);
}
function treeOf(id, depth) {
  const children = (kids[id] || []).slice().sort((x, y) => x.ref.localeCompare(y.ref, undefined, {numeric:true}));
  return children.map(n => {
    const has = (kids[n.id] || []).length;
    const open = OPEN.has(n.id);
    // A sub-requirement's generated title ("... - sub requirement 6.1") says
    // nothing the ref does not; show the ref alone and let the row breathe.
    const generated = /- sub requirement /.test(n.title);
    const leafish = !has || n.method;
    return `<div class="tnode">
      <button class="trow d${Math.min(depth+1,4)} ${leafish ? "" : "group"}" onclick="toggle('${n.id}')">
        <span class="caret">${has || n.method ? (open ? "&minus;" : "+") : ""}</span>
        <span class="tw"><span class="ref">${esc(n.ref)}</span>
          ${generated ? "" : `<span class="tt">${esc(n.title)}</span>`}</span>
        ${(n.lanes||[]).length ? `<span class="chip" title="shared responsibility">${n.lanes.filter(l=>l.status!=="not-collected").length}/${n.lanes.length} lanes</span>` : ""}
        ${n.method ? mbadge(n.method) : ""}
        ${leafish || n.status !== "not-collected" ? sbadge(n.status) : ""}
      </button>
      ${open ? detailPanel(n) : ""}
      ${has ? treeOf(n.id, depth + 1) : ""}</div>`;
  }).join("");
}
function detailPanel(n) {
  const blk = (l, v) => `<div class="pblock"><div class="pl">${l}</div><div class="pv">${v}</div></div>`;
  const types = n.types.length ? `<div class="chips">${n.types.map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div>` : `<span class="muted">none</span>`;
  const flags = n.flags.length ? `<div class="chips">${n.flags.map(f => `<span class="chip">${esc(DATA.flagLabels[f] || f)}</span>`).join("")}</div>` : `<span class="muted">None recorded</span>`;
  const tech = n.tech.length ? `<div class="chips">${n.tech.map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div>` : `<span class="muted">none</span>`;
  const src = n.sources.length ? n.sources.map(s =>
      `<div class="srcline"><span class="badge b-accent">${esc(s.system)}</span>
        <span>${esc(s.confidence || "")} &middot; ${esc(s.basis || "")}</span></div>
       <div class="sd">${esc(s.detail)}${s.seen ? ` &middot; <a href="${esc(s.seen)}"
         target="_blank" rel="noopener" style="color:var(--accent)">evidence thread</a>` : ""}</div>`
    ).join("") : `<span class="muted">No source identified</span>`;
  const ptrs = POINTERS.filter(p => p.node.id === n.id);
  const live = ptrs.filter(p => !p.supersededAt), old = ptrs.filter(p => p.supersededAt);
  const evRow = p => `<div class="evrow">
      <div class="srcline">${sbadge(p.status)}<span class="mono" style="font-size:.75rem">${esc(p.collector)}</span>
        <span class="sd">collected ${esc((p.at||"").slice(0,10))}</span>${expBadge(p)}</div>
      <div class="evmeta">${spLink(p)}<span>${shaCell(p.sha256)}</span><span class="sd">${fmtBytes(p.bytes)}</span>
        ${p.expires ? `<span class="sd">expires ${esc(p.expires.slice(0,10))}</span>` : ""}</div>
      ${p.detail ? `<div class="sd" style="margin-top:.15rem">${esc(p.detail)}</div>` : ""}</div>`;
  const ev = ptrs.length ? live.map(evRow).join("")
      + (old.length ? `<details class="prev"><summary>${old.length} previous version${old.length>1?"s":""}</summary>${old.map(evRow).join("")}</details>` : "")
    : `<span class="muted">No evidence pointer</span>`;
  const lanes = (n.lanes || []).length ? `<div class="req-list">${n.lanes.map(l =>
      `<div class="srcline">${sbadge(l.status)}<span>${esc(l.lane)}</span>${l.sme ? `<span class="chip">${esc(l.sme)}</span>` : ""}
        <span class="sd">${l.systems && l.systems.length ? l.systems.map(esc).join(", ") : "no system mapped"}</span></div>`).join("")}</div>` : "";
  const ap = n.applicability;
  const apBlock = ap ? `<div style="font-size:.8125rem;color:var(--text-2)">
      <span class="badge ${ap.effective_from && ap.effective_from <= DATA.now.slice(0,10) ? "b-neutral" : "b-warn"}">${ap.status === "not-applicable" ? (ap.effective_from ? (ap.effective_from <= DATA.now.slice(0,10) ? "not applicable since " + esc(ap.effective_from) : "not applicable from " + esc(ap.effective_from)) : "not applicable, date pending") : "applicable"}</span>
      ${ap.declared_on && ap.declared_on !== n.id ? `<span class="sd" style="margin-left:.4rem">inherited from ${esc(ap.declared_on)}</span>` : ""}
      <div style="margin-top:.4rem">${esc(ap.justification || "")}</div>
      ${ap.basis ? `<div class="sd" style="margin-top:.3rem">Basis: ${esc(ap.basis)}</div>` : ""}
      ${(ap.evidence||[]).length ? `<div class="chips" style="margin-top:.4rem">${ap.evidence.map(e => `<span class="chip">${esc(e)}</span>`).join("")}</div>` : ""}
      ${ap.decided_by ? `<div class="sd" style="margin-top:.3rem">Decided by ${esc(ap.decided_by)}${ap.decided_on ? " on " + esc(ap.decided_on) : ""}</div>` : ""}
    </div>` : "";
  const counts = `<span class="mono">${n.asks || 0}</span> artifact${n.asks === 1 ? "" : "s"} required &middot; <span class="mono">${n.sources.length}</span> source${n.sources.length === 1 ? "" : "s"}`;
  return `<div class="panel">
    ${apBlock ? blk("Scoping determination", apBlock) : ""}
    ${blk("Summary", `<div style="font-size:.8125rem;color:var(--text-2)">${counts}</div>`)}
    ${lanes ? blk(`Shared responsibility &middot; ${n.lanes.filter(l => l.status !== "not-collected").length} of ${n.lanes.length} lanes`, lanes) : ""}
    ${blk("Artifacts required", types)}
    ${blk("Evidence conditions", flags)}
    ${blk("Technology", tech)}
    ${blk("Source system", src)}
    ${blk("Evidence", ev)}
    ${blk("Workbook rows", n.qsa.length ? `<span class="mono">${n.qsa.map(esc).join(", ")}</span>` : `<span class="muted">none</span>`)}
    ${n.gate ? blk("Gate owner", esc(n.gate)) : ""}
  </div>`;
}

/* ---------------- controls ---------------- */
const F = {q:"", req:"", method:"", src:"", status:""};
function vControls() {
  return `<div class="phead"><div><h1>Controls</h1>
      <p class="sub">${ITEMS.length} evidence items &middot; ${N.length - ITEMS.length} structural nodes shown dimmed</p></div></div>
    <div class="card">
      <div class="filters">
        <select id="fr"><option value="">All requirements</option>
          ${REQS.map(r => `<option value="${r.req}" ${F.req===r.req?"selected":""}>REQ ${r.req}: ${esc(r.title)}</option>`).join("")}</select>
        <select id="fm"><option value="">All evidence kinds</option>
          ${MORDER.map(m => `<option value="${m}" ${F.method===m?"selected":""}>${M[m].l}</option>`).join("")}</select>
        <select id="fs"><option value="">Any source</option>
          <option value="yes" ${F.src==="yes"?"selected":""}>Has source</option>
          <option value="no" ${F.src==="no"?"selected":""}>No source</option></select>
        <select id="fst"><option value="">Any status</option>
          ${["pass","partial","fail","not-collected","not-applicable"].map(k => `<option value="${k}" ${F.status===k?"selected":""}>${ST[k].l}</option>`).join("")}</select>
        <button class="fbtn" id="fclear">Reset</button>
        <span class="spacer tally" id="ctally"></span>
      </div>
      <div class="tablewrap" style="max-height:calc(100vh - 260px);overflow-y:auto">
        <table><thead><tr><th>Control</th><th>Status</th><th>Title</th>
          <th>Evidence kind</th><th style="text-align:right">Artifacts</th>
          <th>Source</th></tr></thead>
          <tbody id="ctbody"></tbody></table></div></div>`;
}
function paintControls() {
  const q = F.q.toLowerCase();
  const rows = N.filter(n =>
    (!F.req || n.req === F.req) && (!F.method || n.method === F.method) && (!F.status || n.status === F.status) &&
    (!F.src || (F.src === "yes" ? n.sources.length : !n.sources.length)) &&
    (!q || (n.id + " " + n.title + " " + (n.method||"") + " " + n.sources.map(s=>s.system).join(" ") + " " + n.tech.join(" ") + " " + n.types.join(" ")).toLowerCase().includes(q))
  );
  const tb = document.getElementById("ctbody"); if (!tb) return;
  tb.innerHTML = rows.map(n => `<tr class="click ${n.kind === "testing-procedure" ? "" : "group"}" onclick="go('#/requirements/${n.req}')">
    <td><span class="ref">${esc(n.id)}</span></td>
    <td>${n.kind === "testing-procedure" || n.status !== "not-collected" ? sbadge(n.status) : ""}</td>
    <td class="wrap">${/- sub requirement /.test(n.title) ? "" : esc(n.title)}</td>
    <td>${n.method ? mbadge(n.method) : ""}</td><td class="num">${n.asks||""}</td>
    <td class="wrap muted" style="min-width:0">${n.sources.length ? n.sources.map(s=>esc(s.system)).join(", ") : ""}</td></tr>`).join("")
    || `<tr><td colspan="6"><div class="empty">No controls match.</div></td></tr>`;
  document.getElementById("ctally").textContent = `${rows.length} of ${N.length}`;
}
function wireControls() {
  const on = (id, k) => { const el = document.getElementById(id); if (el) el.onchange = e => { F[k] = e.target.value; paintControls(); }; };
  on("fr","req"); on("fm","method"); on("fs","src"); on("fst","status");
  const c = document.getElementById("fclear");
  if (c) c.onclick = () => { F.req=F.method=F.src=F.q=F.status=""; document.getElementById("gq").value=""; render(); };
  paintControls();
}

/* ---------------- evidence ---------------- */
/* The register of what is actually in SharePoint, one row per pointer, with
   the link, the digest and the expiry. This is the page you open when
   someone asks "where is the evidence for 8.6.2". */
const E = {req:"", coll:"", due:"", q:""};
function vEvidence() {
  const colls = [...new Set(POINTERS.map(p => p.collector))].sort();
  const cur = POINTERS.filter(p => p.current);
  const kpis = [
    ["ac", ARTIFACTS, "Artifacts", "distinct by SHA-256"],
    ["ok", new Set(cur.map(p => p.node.id)).size, "Controls covered", "current evidence"],
    ["", POINTERS.filter(p => p.supersededAt).length, "Superseded", "kept for their period"],
    ["idle", new Set(POINTERS.filter(p => !p.supersededAt && p.days != null && p.days < 31).map(p => p.node.id)).size, "Due in 30 days", "including overdue"]
  ].map(([c, v, l, s]) => `<div class="kpi ${c}"><div class="lab">${l}</div><div class="val">${v}</div><div class="sub2">${s}</div></div>`).join("");
  const chip = (k, l) => `<button class="fbtn ${E.due===k?"on":""}" onclick="E.due='${k}';paintEvidence()">${l}</button>`;
  return `<div class="phead"><div><h1>Evidence</h1>
      <p class="sub">${POINTERS.length} pointers &middot; ${LANDING ? `<a class="lnk" href="${esc(LANDING)}" target="_blank" rel="noopener">landing zone &nearr;</a>` : "nothing stored yet"}</p></div>
      <div class="actions"><button class="fbtn" onclick="exportEv('csv')">Export CSV</button>
        <button class="fbtn" onclick="exportEv('md')">Export Markdown</button></div></div>
    <div class="grid kpis">${kpis}</div>
    <div class="card">
      <div class="filters">
        <select id="er"><option value="">All requirements</option>
          ${REQS.map(r => `<option value="${r.req}" ${E.req===r.req?"selected":""}>REQ ${r.req}: ${esc(r.title)}</option>`).join("")}</select>
        <select id="ec"><option value="">All collectors</option>
          ${colls.map(c => `<option value="${esc(c)}" ${E.coll===c?"selected":""}>${esc(c)}</option>`).join("")}</select>
        ${chip("", "All")}${chip("overdue", "Overdue")}${chip("30", "30 days")}${chip("60", "60 days")}${chip("90", "90 days")}${chip("superseded", "Superseded")}
        <span class="spacer tally" id="etally"></span></div>
      <div class="tablewrap" style="max-height:calc(100vh - 330px);overflow-y:auto">
        <table><thead><tr><th>Control</th><th>Collector</th><th>Status</th><th>Collected</th>
          <th>Expiry</th><th style="text-align:right">Size</th><th>SHA-256</th><th>Evidence</th></tr></thead>
          <tbody id="etbody"></tbody></table></div></div>`;
}
function evidenceRows() {
  const q = E.q.toLowerCase();
  return POINTERS.filter(p => {
    if (E.req && p.node.req !== E.req) return false;
    if (E.coll && p.collector !== E.coll) return false;
    if (E.due === "superseded") { if (!p.supersededAt) return false; }
    else if (E.due) {
      if (p.supersededAt || p.days == null) return false;
      if (E.due === "overdue" ? p.days >= 0 : (p.days < 0 || p.days > +E.due)) return false;
    }
    if (q && !(p.node.id + " " + p.node.title + " " + p.collector + " " + (p.uri||"") + " " + (p.sha256||"")).toLowerCase().includes(q)) return false;
    return true;
  }).sort((a, b) => (+a.node.req) - (+b.node.req)
      || a.node.ref.localeCompare(b.node.ref, undefined, {numeric:true})
      || (a.supersededAt ? 1 : 0) - (b.supersededAt ? 1 : 0)
      || a.collector.localeCompare(b.collector));
}
function paintEvidence() {
  const tb = document.getElementById("etbody"); if (!tb) return;
  const rows = evidenceRows();
  let lastReq = null;
  tb.innerHTML = rows.map(p => {
    const head = p.node.req !== lastReq ? (lastReq = p.node.req, `<tr class="grp"><td colspan="8"><span class="ref">REQ ${esc(p.node.req)}</span> ${esc((REQS.find(r => r.req === p.node.req) || {}).title || "")}</td></tr>`) : "";
    return head + `<tr class="${p.supersededAt ? "old" : ""}">
    <td><a class="ref" href="#/requirements/${p.node.req}" title="${esc(p.node.title)}">${esc(p.node.id)}</a></td>
    <td class="mono" style="font-size:.75rem">${esc(p.collector)}</td>
    <td>${sbadge(p.status)}</td>
    <td class="mono muted">${esc((p.at||"").slice(0,10))}</td>
    <td>${expBadge(p)}</td>
    <td class="num muted">${fmtBytes(p.bytes)}</td>
    <td>${shaCell(p.sha256)}</td>
    <td>${spLink(p, "Open")}</td></tr>`; }).join("")
    || `<tr><td colspan="8"><div class="empty">No evidence matches.</div></td></tr>`;
  document.getElementById("etally").textContent = `${rows.length} of ${POINTERS.length}`;
}
function wireEvidence() {
  const on = (id, k) => { const el = document.getElementById(id); if (el) el.onchange = e => { E[k] = e.target.value; paintEvidence(); }; };
  on("er", "req"); on("ec", "coll"); paintEvidence();
}
function exportEv(kind) {
  const rows = evidenceRows();
  kind === "csv" ? exportCsv(rows, "evidence-index.csv") : exportMd(rows, "evidence-index.md", "Evidence index");
}

/* ---------------- findings ---------------- */
/* A collector that returns `fail` reached its system and disliked what it
   saw. That is a compliance finding, and it stays on this page until a later
   run of the same collector passes and supersedes the failing pointer. */
function vFindings() {
  const errs = [];
  DATA.systems.forEach(s => (s.collectors||[]).forEach(c => { if (c.lastStatus === "error") errs.push(Object.assign({system: s.name}, c)); }));
  const rows = FINDINGS.length ? FINDINGS.map(f => {
    const sys = DATA.systems.find(s => (s.collectors||[]).some(c => c.id === f.collector));
    return `<div class="card" style="margin-bottom:.75rem"><header>
        <div style="min-width:0"><h2 class="mono" style="font-weight:500">${esc(f.collector)}</h2>
          <div class="hint" style="margin-top:.2rem">${sys ? esc(sys.name) : ""} &middot; first seen ${esc((f.first||"").slice(0,10))} &middot; last seen ${esc((f.last||"").slice(0,10))}</div></div>
        <span class="badge b-crit dot">Failing</span></header>
      <div class="cbody" style="display:grid;gap:.7rem">
        <div style="font-size:.875rem">${esc(f.detail)}</div>
        <div><div class="pl" style="font:500 .625rem/1 var(--mono);color:var(--text-3);letter-spacing:.11em">CONTROLS AFFECTED</div>
          <div class="chips" style="margin-top:.35rem">${f.controls.map(c => { const n = byId[c]; return `<a class="chip" href="#/requirements/${n ? n.req : ""}" title="${n ? esc(n.title) : ""}">${esc(c)}</a>`; }).join("")}</div></div>
        <div class="hint">Latest artifact: ${POINTERS.filter(p => p.collector === f.collector && p.current && p.uri).slice(0,1).map(p => spLink(p)).join("") || "not stored"}</div>
      </div></div>`;
  }).join("") : `<div class="card"><div class="empty">Nothing is failing. Every collector that ran last time was satisfied with what it found.</div></div>`;
  const errRows = errs.length ? `<div style="margin-top:1.6rem"><h2 style="margin-bottom:.7rem">Collector errors</h2>
      <p class="sub" style="margin:-.4rem 0 .7rem">Not findings. These collectors did not reach their system, so they say nothing about the control either way.</p>
      ${errs.map(c => `<div class="card" style="margin-bottom:.5rem"><div class="cbody" style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap">
        <span class="badge b-warn dot">Error</span><span class="mono" style="font-size:.75rem">${esc(c.id)}</span>
        <span class="muted" style="font-size:.8125rem">${esc(c.system)}</span><span class="hint" style="margin-left:auto">${esc((c.lastRun||"").slice(0,10))}</span>
        <div style="flex-basis:100%;font-size:.8125rem;color:var(--text-2)">${esc(c.lastDetail||"")}</div></div></div>`).join("")}</div>` : "";
  return `<div class="phead"><div><h1>Findings</h1>
      <p class="sub">${FINDINGS.length} failing collector${FINDINGS.length===1?"":"s"} &middot; ${new Set(FINDINGS.flatMap(f=>f.controls)).size} controls</p></div>
      <a class="fbtn" href="${esc(DATA.links.runs)}" target="_blank" rel="noopener">Workflow runs &nearr;</a></div>
    ${rows}${errRows}`;
}

/* ---------------- data sources ---------------- */
/* Sorted by reach, grouped by whether anything is actually collecting. */
const COLL = {
  api:{l:"API", b:"b-ok"}, export:{l:"Export", b:"b-info"},
  "log-query":{l:"Log query", b:"b-info"}, attestation:{l:"Attestation", b:"b-neutral"},
  manual:{l:"Manual", b:"b-warn"}, none:{l:"Not a source", b:"b-idle"}
};
/* Active means a collector reached this system and produced an artifact the
   last time it ran - not that a definition exists, and not `status:
   confirmed`, which only says the system was confirmed as an evidence source.
   A `fail` counts as active: a repository with review switched off is a
   finding, not a broken connector. */
const active = s => (s.collectors || []).some(c => c.active);
const defined = s => (s.collectors || []).length > 0;
const RUN = {
  pass:            {l:"Active",        b:"b-ok"},
  fail:            {l:"Active",        b:"b-ok"},
  error:           {l:"Failing",       b:"b-crit"},
  "not-collected": {l:"Not collected", b:"b-warn"},
};

function sysCard(s) {
  const cn = active(s) ? {l:"Active", b:"b-ok"} : {l:"Inactive", b:"b-warn"};
  const cb = COLL[s.collectable];
  const rows = (s.collectors||[]).map(c => {
    const r = c.enabled === false ? {l:"Off", b:"b-idle"} : (RUN[c.lastStatus] || {l:"Never run", b:"b-idle"});
    return `<div class="crow"><span class="badge ${r.b} ${c.enabled === false ? "" : "dot"}">${r.l}</span>
        <span class="mono cid" title="${esc(c.lastDetail||"")}">${esc(c.id)}</span>
        <span class="hint">${c.cadence ? esc(c.cadence) : ""}${c.lastRun ? " &middot; " + esc(c.lastRun.slice(0,10)) : ""}</span></div>`;
  }).join("");
  const ticket = s.ticket ? `<span class="badge ${TSTAT[s.ticket.status]||"b-idle"}">${esc(s.ticket.status)}</span>${s.ticket.ref ? ` <span class="mono" style="font-size:.75rem">${esc(s.ticket.ref)}</span>` : ""}` : "";
  const more = [s.access && s.access !== "none" && !active(s) ? `<div><span class="kd">Needs</span><div>${esc(s.access)}</div></div>` : "",
                s.ticket && s.ticket.note ? `<div><span class="kd">Ticket</span><div>${esc(s.ticket.note)}</div></div>` : "",
                s.note ? `<div><span class="kd">Notes</span><div>${esc(s.note)}</div></div>` : ""].filter(Boolean).join("");
  return `<div class="card syscard"><header>
      <div style="min-width:0"><h2>${esc(s.name)}</h2>
        <div class="hint" style="margin-top:.2rem">${esc(s.owner || s.kind)}${s.sme ? " &middot; " + esc(s.sme) : ""}</div></div>
      <span class="badge ${cn.b} dot">${cn.l}</span></header>
    <div class="cbody">
      ${rows ? `<div class="crows">${rows}</div>` : `<div class="muted" style="font-size:.8125rem">No collector yet</div>`}
      <div class="sysmeta">
        <span><span class="kd">Controls</span> <span class="mono">${s.controlsFirm}</span></span>
        ${cb ? `<span><span class="kd">Via</span> ${cb.l}</span>` : ""}
        ${ticket ? `<span><span class="kd">Ticket</span> ${ticket}</span>` : ""}
      </div>
      ${more ? `<details class="prev"><summary>Details</summary><div class="sysmore">${more}</div></details>` : ""}
    </div></div>`;
}

function sysGroup(title, list) {
  if (!list.length) return "";
  return `<div style="margin-top:1.6rem">
      <div style="display:flex;align-items:baseline;gap:.6rem;margin-bottom:.7rem">
        <h2 style="font-size:.9375rem;margin:0">${title}</h2>
        <span class="hint">${list.length}</span></div>
      <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(420px,1fr))">
        ${list.map(sysCard).join("")}</div></div>`;
}

/* Procedures a system would unblock: every control that names it as a
   source with better than low confidence, plus whatever its collectors claim. */
function unblocks(s) {
  const set = new Set();
  N.forEach(n => n.sources.forEach(x => { if (x.system === s.slug && x.confidence !== "low") set.add(n.id); }));
  (s.collectors||[]).forEach(c => (c.satisfies||[]).forEach(id => set.add(id)));
  return [...set].sort((a,b) => a.localeCompare(b, undefined, {numeric:true}));
}
function ticketTable() {
  if (!TICKETS.length) return "";
  const groups = {};
  TICKETS.forEach(s => { const k = (s.ticket.to||"?") + "|" + (s.ticket.ref||"") + "|" + s.ticket.status; (groups[k] = groups[k] || {t: s.ticket, systems: []}).systems.push(s); });
  const rows = Object.values(groups).sort((a,b) => (a.t.to||"").localeCompare(b.t.to||"")).map(g => {
    const procs = [...new Set(g.systems.flatMap(unblocks))].sort((a,b) => a.localeCompare(b, undefined, {numeric:true}));
    return `<tr><td>${esc(g.t.to||"")}</td>
      <td class="muted">${esc((DATA.team && DATA.team.lanes && DATA.team.lanes[g.t.to]) || "")}</td>
      <td><span class="badge ${TSTAT[g.t.status]||"b-idle"}">${esc(g.t.status)}</span></td>
      <td class="mono">${esc(g.t.ref || "")}</td>
      <td class="mono muted">${esc(g.t.opened || "")}</td>
      <td class="wrap">${g.systems.length > 2 ? `<span title="${g.systems.map(s => esc(s.name)).join(", ")}">${esc(g.systems[0].name)} and ${g.systems.length - 1} more</span>` : g.systems.map(s => esc(s.name)).join(", ")}</td>
      <td class="wrap"><details><summary>${procs.length} procedure${procs.length===1?"":"s"}</summary>
        <div class="chips" style="margin-top:.4rem">${procs.map(c => `<span class="chip">${esc(c.replace(/^PCI-/,""))}</span>`).join("")}</div></details></td></tr>`;
  }).join("");
  return `<div class="card"><header><h2>Tickets</h2>
      <span class="hint">${Object.values(groups).filter(g => !["closed","approved"].includes(g.t.status)).length} open</span></header>
    <div class="tablewrap"><table><thead><tr><th>To</th><th>SME</th><th>Status</th><th>Ticket</th><th>Opened</th><th>Systems</th><th>Unblocks</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
}
function vSources() {
  const by = (a,b) => b.controlsFirm - a.controlsFirm || b.controls - a.controls
                      || a.name.localeCompare(b.name);
  const A = DATA.systems.filter(active).sort(by);
  const I = DATA.systems.filter(s => !active(s)).sort(by);
  return `<div class="phead"><div><h1>Data sources</h1>
      <p class="sub"><b style="color:var(--ok)">${A.length} active</b> &middot;
        ${I.length} inactive &middot; ${TICKETS.length} waiting on a ticket</p></div>
      <a class="fbtn" href="${esc(DATA.links.collect)}" target="_blank" rel="noopener">Run collect &nearr;</a></div>
    ${ticketTable()}
    ${sysGroup("Active", A)}
    ${sysGroup("Inactive", I)}`;
}

/* ---------------- router ---------------- */
function go(h) { location.hash = h; }
function render() {
  const h = location.hash || "#/";
  renderNav(h);
  const view = document.getElementById("view");
  const m = h.match(/^#\/requirements\/(\d+)/);
  if (m) {
    const r = REQS.find(x => x.req === m[1]);
    crumb([{t:"Requirements",h:"#/requirements"},{t:`Requirement ${m[1]}`}]);
    view.innerHTML = vRequirement(m[1]);
  } else if (h.startsWith("#/requirements")) {
    crumb([{t:"Requirements"}]); view.innerHTML = vRequirements();
  } else if (h.startsWith("#/controls")) {
    crumb([{t:"Controls"}]); view.innerHTML = vControls(); wireControls();
  } else if (h.startsWith("#/evidence")) {
    const q = h.match(/due=([a-z0-9]+)/); E.due = q ? q[1] : "";
    crumb([{t:"Evidence"}]); view.innerHTML = vEvidence(); wireEvidence();
  } else if (h.startsWith("#/findings")) {
    crumb([{t:"Findings"}]); view.innerHTML = vFindings();
  } else if (h.startsWith("#/sources")) {
    crumb([{t:"Data sources"}]); view.innerHTML = vSources();
  } else {
    crumb([{t:"Program overview"}]); view.innerHTML = vDashboard();
  }
  window.scrollTo(0, 0);
}
function toggle(id) {
  OPEN.has(id) ? OPEN.delete(id) : OPEN.add(id);
  const h = location.hash.match(/^#\/requirements\/(\d+)/);
  if (h) document.getElementById("view").innerHTML = vRequirement(h[1]);
}
document.getElementById("gq").addEventListener("input", e => {
  if (location.hash.startsWith("#/evidence")) { E.q = e.target.value; paintEvidence(); return; }
  F.q = e.target.value;
  if (!location.hash.startsWith("#/controls")) { go("#/controls"); }
  else paintControls();
});
document.getElementById("stamp").textContent = DATA.generated;

/* Theme. Default is whatever the OS says; the footer word flips it and the
   choice sticks in localStorage. Storage can be unavailable (private window,
   blocked site data), and the page must still render, so every touch is
   wrapped. */
const THEME_KEY = "ce-theme";
const themeBtn = document.getElementById("theme");
function currentTheme() {
  const set = document.documentElement.getAttribute("data-theme");
  if (set) return set;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}
function paintTheme() { if (themeBtn) themeBtn.textContent = currentTheme() === "dark" ? "light mode" : "dark mode"; }
try { const saved = localStorage.getItem(THEME_KEY); if (saved) document.documentElement.setAttribute("data-theme", saved); } catch (e) {}
if (themeBtn) themeBtn.onclick = () => {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
  paintTheme();
};
paintTheme();
window.addEventListener("hashchange", render);
render();

