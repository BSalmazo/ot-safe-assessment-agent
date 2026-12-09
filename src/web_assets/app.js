"use strict";
const $ = (id) => document.getElementById(id);
const token = location.hash.slice(1) || sessionStorage.getItem("ots-token") || "";
if (location.hash) {
  sessionStorage.setItem("ots-token", token);
  history.replaceState(null, "", "/");
}
let activeId = null, poll = null, sessions = [], selectedSession = null;
const terminal = new Set(["succeeded", "failed", "partial", "denied", "unavailable", "cancelled"]);
function display(id, value) { $(id).textContent = value; }
function notice(message = "") { display("notice", message); }
async function api(path, body) {
  const request = {headers: {"X-OTS-Token": token}};
  if (body !== undefined) {
    request.method = "POST";
    request.body = JSON.stringify(body);
    request.headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, request);
  if (!response.ok) {
    const data = await response.json();
    throw new Error(data.error);
  }
  return response;
}
async function data(path, body) { return (await api(path, body)).json(); }
async function safely(action) {
  try { await action(); } catch (error) { notice(error.message || "Operação indisponível."); }
}
function section(name) {
  document.querySelectorAll(".view").forEach((view) => { view.hidden = view.id !== name; });
  document.querySelectorAll("nav button").forEach((button) => {
    if (button.dataset.section === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
}
function button(label, action) {
  const node = document.createElement("button");
  node.type = "button";
  node.textContent = label;
  node.addEventListener("click", () => safely(action));
  return node;
}
function row(parent, label, action) {
  const item = document.createElement("div");
  item.className = "row";
  const labelNode = document.createElement("span");
  labelNode.textContent = label;
  item.append(labelNode);
  if (action) item.append(action);
  parent.append(item);
}
function listSessions(id, records) {
  const parent = $(id);
  parent.replaceChildren();
  if (!records.length) { row(parent, "Nenhuma sessão registrada."); return; }
  for (const item of records) {
    row(parent, [item.alias, item.status, new Date(item.started_at).toLocaleString("pt-BR")].join(" · "),
        button("Abrir sessão", () => openSession(item.id)));
  }
}
async function refreshSessions() {
  sessions = await data("/api/sessions");
  display("stat-sessions", sessions.length);
  display("stat-running", sessions.filter(item => !terminal.has(item.status)).length);
  listSessions("recent", sessions.slice(0, 5));
  filterSessions();
}
function filterSessions() {
  listSessions("history-list", sessions.filter(item =>
    item.alias.toLowerCase().includes($("filter").value.toLowerCase())));
}
async function refreshInventory() {
  const inventory = await data("/api/inventory");
  display("stat-assets", inventory.assets.length);
  display("preferences", JSON.stringify(inventory.preferences, null, 2));
  $("asset-list").replaceChildren();
  $("target").replaceChildren();
  $("mode").value = inventory.preferences.mode === "full" ? "full" : "quick";
  for (const asset of inventory.assets) {
    row($("asset-list"), [asset.alias, asset.source, "portas " + asset.ports.join(", ")].join(" · "));
    $("target").append(new Option(asset.alias, asset.alias));
  }
  if (!inventory.assets.length) row($("asset-list"), "Cadastre um ativo com otsafe config add.");
}
async function refreshReports() {
  const reports = await data("/api/reports");
  const parent = $("report-list");
  parent.replaceChildren();
  if (!reports.length) row(parent, "Nenhum relatório salvo.");
  for (const name of reports) {
    const exports = document.createElement("div");
    for (const format of ["json", "html", "csv"]) {
      exports.append(button(format.toUpperCase(), async () => {
        const response = await api("/api/reports/export?name=" + encodeURIComponent(name) + "&format=" + format);
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement("a");
        link.href = url; link.download = name.replace(/\.json$/, "." + format); link.click();
        setTimeout(() => URL.revokeObjectURL(url), 3000);
      }));
    }
    row(parent, name, exports);
  }
}
function evidenceList(id, entries, fallback = "Nenhum registro.") {
  const parent = $(id);
  parent.replaceChildren();
  if (!entries.length) { row(parent, fallback); return; }
  for (const [label, value] of entries) {
    const detail = document.createElement("span");
    detail.textContent = value;
    detail.className = "detail-value";
    row(parent, label, detail);
  }
}
async function openSession(id) {
  clearTimeout(poll);
  activeId = id;
  display("answer", "");
  section("session");
  await refreshSession(id);
}
async function refreshSession(id) {
  const session = await data("/api/session/" + id);
  if (id !== activeId) return;
  selectedSession = session;
  const result = session.result || {};
  const snapshot = result.assessment_state || session.snapshot || {};
  display("session-title", session.alias);
  display("session-ref", session.id);
  display("session-status", session.status + (result.origin ? " · " + result.origin : ""));
  const tcp = result.observations || snapshot.facts?.filter(item => item.field === "tcp_observation") || [];
  evidenceList("observations", tcp.map(item => [
    item.port ? item.port + "/tcp" : item.evidence_ref || "TCP",
    [item.state || item.value, item.confidence, item.origin || item.source].filter(Boolean).join(" · "),
  ]));
  const siemens = result.siemens || snapshot.siemens;
  const industrial = siemens ? Object.entries(siemens.fields || {}).filter(([, field]) => field.status !== "unknown")
    .map(([name, field]) => [name, [field.value, field.status,
      ...field.observations.map(item => [item.confidence, item.source].join(" · "))].filter(Boolean).join(" · ")]) : [];
  const capture = (result.identification || snapshot.identification)?.capture;
  if (capture) for (const flow of capture.flows) industrial.push([
    flow.transport + "/" + flow.target_port, [flow.service || "serviço desconhecido", flow.confidence].join(" · "),
  ]);
  evidenceList("industrial", industrial, "Nenhuma identidade industrial validada.");
  const findings = [];
  for (const item of result.advisory_candidates || []) findings.push([item.id, "Aplicabilidade potencial"]);
  for (const item of siemens?.advisories || []) findings.push([item.advisory.identifier, item.disposition]);
  for (const item of result.recommendations || []) findings.push([item.code, item.rationale]);
  evidenceList("findings", findings, "Nenhum achado confirmado.");
  const evidence = (snapshot.facts || []).filter(item => item.confidence !== "unknown")
    .map(item => [item.field, [item.value, item.confidence, item.source].filter(Boolean).join(" · ")]);
  for (const decision of snapshot.operator_decisions || []) evidence.push([decision.capability, decision.decision]);
  for (const missing of snapshot.missing_information || []) evidence.push([missing, "Desconhecido"]);
  if (result.reason || snapshot.stop_reason) evidence.unshift(["Motivo da parada", result.reason || snapshot.stop_reason]);
  evidenceList("evidence", evidence);
  $("stop").hidden = terminal.has(session.status);
  $("resume").hidden = !terminal.has(session.status);
  if (!terminal.has(session.status)) poll = setTimeout(() => safely(() => refreshSession(id)), 650);
}
document.querySelectorAll("[data-section]").forEach(node => node.addEventListener("click", () => safely(async () => {
  clearTimeout(poll); activeId = null; notice();
  const name = node.dataset.section;
  section(name);
  if (name === "dashboard" || name === "history") await refreshSessions();
  if (name === "new" || name === "inventory") await refreshInventory();
  if (name === "reports") await refreshReports();
  if (name === "diagnostics") display("doctor", JSON.stringify(await data("/api/diagnostics"), null, 2));
})));
$("advisory-search").addEventListener("submit", (event) => {
  event.preventDefault();
  safely(async () => {
    const query = new URLSearchParams({cve: $("research-id").value, source: $("research-source").value});
    const result = await data("/api/research?" + query);
    display("research-result", JSON.stringify(result, null, 2));
  });
});
$("assessment").addEventListener("submit", (event) => {
  event.preventDefault();
  safely(async () => {
    notice();
    const result = await data("/api/assess", {target: $("target").value, mode: $("mode").value});
    await openSession(result.id);
  });
});
$("chat").addEventListener("submit", (event) => {
  event.preventDefault();
  safely(async () => {
    const answer = await data("/api/chat", {id: activeId, topic: $("topic").value});
    display("answer", answer.explanation);
  });
});
$("stop").addEventListener("click", () => safely(async () => {
  await data("/api/stop", {id: activeId});
  notice("Parada solicitada. A operação atual pode terminar primeiro.");
}));
$("resume").addEventListener("click", () => safely(async () => {
  const reply = await data("/api/resume", {id: selectedSession.id});
  await openSession(reply.id);
}));
$("filter").addEventListener("input", filterSessions);
$("theme").addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme !== "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $("theme").setAttribute("aria-pressed", String(dark));
});
safely(async () => { await refreshInventory(); await refreshSessions(); });
