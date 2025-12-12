// server/static/app.js
// Minimal frontend: polls /api/alerts and /api/logs and renders them.

const POLL_MS = 5000;
let alertsPaused = false;

function el(id){ return document.getElementById(id); }

async function fetchJson(path){ 
  try {
    const r = await fetch(path, { cache: "no-store" });
    if(!r.ok) throw new Error(`${r.status} ${r.statusText}`);
    return await r.json();
  } catch (e) {
    console.error("fetch error", path, e);
    throw e;
  }
}

function formatTime(t){
  try { return new Date(t).toLocaleString(); } catch(e){ return t; }
}

function renderAlerts(alerts){
  const ul = el("alerts-list");
  ul.innerHTML = "";
  if(!alerts || alerts.length===0){ ul.innerHTML = "<li>No alerts</li>"; return; }
  alerts.forEach(a=>{
    const li = document.createElement("li");
    li.className = a.severity==="high" ? "alert-high" : (a.severity==="medium" ? "alert-med" : "alert-low");
    const left = document.createElement("div"); left.className="left";
    const badge = document.createElement("span"); badge.className="badge"; badge.textContent = a.type || "alert";
    const txt = document.createElement("div"); txt.innerHTML = `<div><strong>${a.alert_id || "id"}</strong></div><div class="log-time">${formatTime(a.evidence?.detected_at || a.time || a.created_at || "")} — ${a.description || ""}</div>`;
    left.appendChild(badge); left.appendChild(txt);
    const right = document.createElement("div");
    const btn = document.createElement("button"); btn.textContent="Details"; btn.onclick = ()=> showDetails(a);
    right.appendChild(btn);
    li.appendChild(left); li.appendChild(right);
    ul.appendChild(li);
  });
}

function renderLogs(logs){
  const ul = el("logs-list");
  ul.innerHTML = "";
  if(!logs || logs.length===0){ ul.innerHTML = "<li>No logs</li>"; return; }
  logs.forEach(l=>{
    const li = document.createElement("li");
    li.innerHTML = `<div class="left"><div><strong>${l.logger}</strong></div><div class="log-time">${formatTime(l.time)}</div></div><div style="margin-left:12px">${l.message?.slice(0,120)}</div>`;
    li.onclick = ()=> showDetails(l);
    ul.appendChild(li);
  });
}

function renderCommands(cmds){
  const ul = el("commands-list");
  ul.innerHTML = "";
  if(!cmds || cmds.length===0){ ul.innerHTML = "<li>No commands</li>"; return; }
  cmds.forEach(c=>{
    const li = document.createElement("li");
    li.innerHTML = `<div class="left"><div><strong>${c.id || c.command_id || "cmd"}</strong></div><div class="log-time">${formatTime(c.delivered_at || c.time || "")}</div></div><div>${c.action || ""}</div>`;
    li.onclick = ()=> showDetails(c);
    ul.appendChild(li);
  });
}

function showDetails(obj){
  el("details-pre").textContent = JSON.stringify(obj, null, 2);
}

async function refreshAll(){
  // alerts
  try {
    if(!alertsPaused){
      const data = await fetchJson("/api/alerts");
      // if proxied endpoint returned {source, data} wrap, else accept array
      let alerts = [];
      if(data && data.data && data.data.alerts) alerts = data.data.alerts;
      else if(data && data.alerts) alerts = data.alerts;
      else if(Array.isArray(data)) alerts = data;
      else if(data && data.cached) alerts = data.cached;
      renderAlerts(alerts.slice(0,50));
      el("alerts-error").textContent = "";
    }
  } catch(e){
    el("alerts-error").textContent = "Failed to load alerts: " + e;
  }

  // logs
  try {
    const d = await fetchJson("/api/logs?limit=200");
    renderLogs(d.logs || []);
    el("logs-error").textContent = "";
  } catch(e){
    el("logs-error").textContent = "Failed to load logs: " + e;
  }

  // commands
  try {
    const d = await fetchJson("/api/commands");
    let cmds = [];
    if(d && d.data && d.data.commands) cmds = d.data.commands;
    else if(d && d.cached) cmds = d.cached;
    renderCommands(cmds.slice(0,50));
    el("commands-error").textContent = "";
  } catch(e){
    el("commands-error").textContent = "Failed to load commands: " + e;
  }
}

function setupUI(){
  el("btn-refresh").addEventListener("click", () => refreshAll());
  el("btn-toggle-alerts").addEventListener("click", (ev)=>{
    alertsPaused = !alertsPaused;
    el("btn-toggle-alerts").textContent = alertsPaused ? "Resume Alerts" : "Pause Alerts";
  });
}

window.addEventListener("load", ()=>{
  setupUI();
  refreshAll();
  setInterval(() => refreshAll(), POLL_MS);
});
