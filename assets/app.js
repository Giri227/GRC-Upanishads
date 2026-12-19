let allControls = [];

function badgeClass(status) {
  if (status === "In Place") return "badge badge-pass";
  if (status === "In Place with CCW") return "badge badge-ccw";
  return "badge badge-fail";
}

function cell(text, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

const REPO_BLOB = "https://github.com/Giri227/GRC-Upanishads/blob/main/";

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

function evidenceCell(c) {
  const td = el("td", "mono");
  const a = el("a", "ev-link", c.evidence_ref.split("/").pop());
  a.href = REPO_BLOB + c.evidence_ref;
  a.target = "_blank";
  a.rel = "noopener";
  td.appendChild(a);
  if (c.finding_id) td.appendChild(el("span", "chip", c.finding_id));
  if (c.ccw && c.ccw.ccw_id) td.appendChild(el("span", "chip chip-ccw", c.ccw.ccw_id));
  const btn = el("button", "detail-btn no-print", "Details");
  btn.type = "button";
  btn.setAttribute("aria-expanded", "false");
  td.appendChild(btn);
  return td;
}

function detailRow(c) {
  const tr = el("tr", "detail-row");
  tr.hidden = true;
  const td = el("td");
  td.colSpan = 6;
  const facts = [
    ["Requirement", c.requirement + " · " + c.title],
    ["Verified by", c.verified_by],
    ["Evidence file", c.evidence_ref]
  ];
  if (c.finding_id) facts.push(["Finding", c.finding_id + (c.finding_summary ? " — " + c.finding_summary : "")]);
  if (c.remediation_due_date) facts.push(["Remediation due", c.remediation_due_date]);
  if (c.remediation_plan) facts.push(["Remediation plan", c.remediation_plan]);
  if (c.ccw) {
    facts.push(["CCW", c.ccw.ccw_id + " · review expires " + c.ccw.review_expiry_date]);
    facts.push(["CCW worksheet", c.ccw.worksheet_ref]);
  }
  const dl = el("dl", "facts");
  facts.forEach(([k, v]) => {
    dl.appendChild(el("dt", null, k));
    if (k === "CCW worksheet") {
      const dd = el("dd", "mono");
      const link = el("a", "ev-link", v);
      link.href = REPO_BLOB + v;
      link.target = "_blank";
      link.rel = "noopener";
      dd.appendChild(link);
      dl.appendChild(dd);
    } else {
      dl.appendChild(el("dd", "mono", v));
    }
  });
  const pre = el("pre", "evidence-pre", "Open to load evidence...");
  pre.dataset.ref = c.evidence_ref;
  td.append(dl, el("div", "ev-title", "Evidence content"), pre);
  tr.appendChild(td);
  return tr;
}

function loadEvidence(pre) {
  if (pre.dataset.loaded) return;
  pre.dataset.loaded = "1";
  pre.textContent = "Loading...";
  fetch("./" + pre.dataset.ref)
    .then(r => { if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); })
    .then(t => { pre.textContent = t.length > 6000 ? t.slice(0, 6000) + "\n... (truncated, open on GitHub for full file)" : t; })
    .catch(e => { pre.textContent = "Could not load evidence (" + e.message + ")"; delete pre.dataset.loaded; });
}

function renderRows(filter) {
  const tbody = document.getElementById("roc-tbody");
  tbody.textContent = "";
  const rows = filter === "ALL" ? allControls : allControls.filter(c => c.status === filter);
  rows.forEach(c => {
    const tr = document.createElement("tr");
    const tdStatus = document.createElement("td");
    const span = el("span", badgeClass(c.status), c.status);
    tdStatus.appendChild(span);
    tr.append(cell(c.requirement, "mono req-cell"), cell(c.domain), cell(c.title), tdStatus, cell(c.verified_by, "mono"), evidenceCell(c));
    tbody.append(tr, detailRow(c));
  });
}

function renderFindings(controls) {
  const list = document.getElementById("findings-list");
  list.textContent = "";
  controls.filter(c => c.finding_id).forEach(c => {
    const card = el("div", "finding");
    const head = el("div", "finding-head");
    head.append(el("strong", "mono", c.finding_id + " · Req " + c.requirement), el("span", badgeClass(c.status), c.status));
    card.append(head, el("div", null, c.title));
    if (c.finding_summary) card.appendChild(el("p", "muted", c.finding_summary));
    if (c.remediation_due_date) card.appendChild(el("div", "mono", "Due: " + c.remediation_due_date));
    if (c.ccw) card.appendChild(el("div", "mono", "Closed via CCW (" + c.ccw.ccw_id + "), review by " + c.ccw.review_expiry_date));
    list.appendChild(card);
  });
}

function setText(id, text) {
  document.getElementById(id).textContent = text;
}

function updateKpis(controls) {
  const inPlace = controls.filter(c => c.status === "In Place");
  const withCcw = controls.filter(c => c.status === "In Place with CCW");
  const notInPlace = controls.filter(c => c.status === "Not in Place");
  const domains = new Set(controls.map(c => c.domain));
  const auto = inPlace.filter(c => c.verified_by !== "manual review").length;
  setText("kpi-total", controls.length);
  setText("kpi-domains-sub", domains.size + " PCI DSS v4.0.1 domains");
  setText("btn-all", "All (" + controls.length + ")");
  setText("kpi-pass", inPlace.length);
  setText("kpi-pass-sub", auto + " scanner-verified · " + (inPlace.length - auto) + " manual review");
  setText("kpi-ccw", withCcw.length);
  setText("kpi-ccw-sub", withCcw.length ? withCcw.map(c => "Req " + c.requirement + " · " + c.ccw.ccw_id + " (exp " + c.ccw.review_expiry_date + ")").join("; ") : "None active");
  setText("kpi-fail", notInPlace.length);
  setText("kpi-fail-sub", notInPlace.length ? notInPlace.map(c => c.finding_id + " (Req " + c.requirement + ")").join(" · ") : "0 open findings");
}

async function initRoc() {
  try {
    const res = await fetch("./data/roc_findings.json");
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    allControls = data.controls || [];
    updateKpis(allControls);
    if (data.metadata && data.metadata.scope_note) setText("scope-note", "Scope boundary: " + data.metadata.scope_note);
    renderRows("ALL");
    renderFindings(allControls);
  } catch (err) {
    const tbody = document.getElementById("roc-tbody");
    tbody.textContent = "";
    const tr = document.createElement("tr");
    const td = cell("Unable to load ./data/roc_findings.json (" + err.message + "). Serve over HTTP or GitHub Pages.", "mono");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

document.getElementById("print-btn").addEventListener("click", () => window.print());
document.getElementById("filter-bar").addEventListener("click", e => {
  if (!e.target.matches(".filter-btn")) return;
  document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
  e.target.classList.add("active");
  renderRows(e.target.dataset.filter);
});

document.getElementById("roc-tbody").addEventListener("click", e => {
  const btn = e.target.closest(".detail-btn");
  if (!btn) return;
  const detail = btn.closest("tr").nextElementSibling;
  detail.hidden = !detail.hidden;
  btn.setAttribute("aria-expanded", String(!detail.hidden));
  if (!detail.hidden) loadEvidence(detail.querySelector(".evidence-pre"));
});

initRoc();
