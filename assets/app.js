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

function renderRows(filter) {
  const tbody = document.getElementById("roc-tbody");
  tbody.textContent = "";
  const rows = filter === "ALL" ? allControls : allControls.filter(c => c.status === filter);
  rows.forEach(c => {
    const tr = document.createElement("tr");
    const tdStatus = document.createElement("td");
    const span = document.createElement("span");
    span.className = badgeClass(c.status);
    span.textContent = c.status;
    tdStatus.appendChild(span);
    const notes = [c.evidence_ref];
    if (c.finding_id) notes.push("Finding: " + c.finding_id);
    if (c.ccw && c.ccw.ccw_id) notes.push("CCW: " + c.ccw.ccw_id + " (exp " + c.ccw.review_expiry_date + ")");
    if (c.remediation_due_date) notes.push("Due: " + c.remediation_due_date);
    tr.append(cell(c.requirement, "mono req-cell"), cell(c.domain), cell(c.title), tdStatus, cell(c.verified_by, "mono"), cell(notes.join(" · "), "mono"));
    tbody.appendChild(tr);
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

initRoc();
