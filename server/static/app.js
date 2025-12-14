// server/static/app.js

const $ = (id) => document.getElementById(id);

const state = {
  view: "alerts",
  selectedAlert: null,
  emailEnabled: false,
  logsAuto: false,
  logsTimer: null,
};

// ---------- Helpers ----------
function toast(msg, ok = true) {
  const t = $("toast");
  if (!t) return;
  t.textContent = msg;
  t.className = "toast " + (ok ? "ok" : "bad");
  t.style.display = "block";
  setTimeout(() => (t.style.display = "none"), 2600);
}

async function apiGet(url) {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

async function apiPost(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

function pillSeverity(sev) {
  const s = (sev || "").toLowerCase();
  if (s === "high" || s === "critical") return "pill red";
  if (s === "medium") return "pill amber";
  return "pill gray";
}

function safeJson(x) {
  try { return JSON.stringify(x, null, 2); }
  catch { return "{}"; }
}

function setToggle(btn, enabled) {
  if (!btn) return;
  btn.classList.toggle("on", !!enabled);
}

// ---------- Status Pills ----------
async function updateStatusPills() {
  try {
    const h = await apiGet("/api/health");
    const bridge = $("bridgeStatus");
    const backend = $("backendStatus");

    if (bridge) {
      bridge.textContent = h.bridge_ok ? "ok" : "down";
      bridge.className = "pill " + (h.bridge_ok ? "green" : "red");
    }
    if (backend) {
      backend.textContent = h.backend_ok ? "ok" : "down";
      backend.className = "pill " + (h.backend_ok ? "green" : "red");
    }
  } catch (e) {
    const bridge = $("bridgeStatus");
    const backend = $("backendStatus");
    if (bridge) { bridge.textContent = "down"; bridge.className = "pill red"; }
    if (backend) { backend.textContent = "down"; backend.className = "pill red"; }
  }
}

// ---------- Navigation ----------
function setView(v) {
  state.view = v;
  ["alerts", "logs", "commands", "settings"].forEach(name => {
    const el = $("view-" + name);
    if (!el) return;
    el.classList.toggle("hidden", name !== v);
  });

  document.querySelectorAll(".nav-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === v);
  });

  if ($("pageTitle")) $("pageTitle").textContent = v[0].toUpperCase() + v.slice(1);
  if ($("pageHint")) {
    $("pageHint").textContent =
      v === "alerts" ? "Review, approve, and track alert response." :
      v === "logs" ? "Live agent logs streaming via UI bridge." :
      v === "commands" ? "Manual command fetch (delivered changes backend state)." :
      "Email + thresholds + cooldown.";
  }
}

// ---------- Settings ----------
async function loadSettings() {
  const res = await apiGet("/api/settings");
  const s = res.settings || res;

  state.emailEnabled = !!s.email_enabled;

  setToggle($("emailToggle"), state.emailEnabled);
  setToggle($("emailToggle2"), state.emailEnabled);

  if ($("thresholdInput")) $("thresholdInput").value = s.email_threshold ?? 80;
  if ($("cooldownInput")) $("cooldownInput").value = s.cooldown_seconds ?? 600;
  if ($("settingsState")) $("settingsState").textContent = "loaded";
}

async function toggleEmail() {
  try {
    const newVal = !state.emailEnabled;
    await apiPost("/api/settings", { email_enabled: newVal });
    state.emailEnabled = newVal;
    setToggle($("emailToggle"), newVal);
    setToggle($("emailToggle2"), newVal);
    toast("Email notifications: " + (newVal ? "ON" : "OFF"), true);
  } catch (e) {
    toast("Email toggle failed: " + e.message, false);
  }
}

// ---------- Alerts ----------
async function loadAlerts() {
  const host = ($("alertsHost")?.value || "").trim();
  const status = ($("alertsStatus")?.value || "").trim();
  const limit = parseInt($("alertsLimit")?.value || "200", 10);

  const qs = new URLSearchParams();
  qs.set("limit", String(limit));
  if (host) qs.set("host", host);
  if (status) qs.set("status", status);

  const res = await apiGet("/api/alerts?" + qs.toString());
  const items = res.items || [];

  if ($("alertsCount")) $("alertsCount").textContent = String(res.total ?? items.length);

  const tbody = $("alertsTbody");
  tbody.innerHTML = "";

  if (!items.length) {
    $("alertsEmpty").style.display = "block";
    return;
  }
  $("alertsEmpty").style.display = "none";

  items.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));

  items.forEach(a => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${a.created_at || ""}</td>
      <td><span class="${pillSeverity(a.severity)}">${a.severity || ""}</span></td>
      <td class="mono">${a.score ?? ""}</td>
      <td>${a.alert_type || a.type || ""}</td>
      <td>${a.host || ""}</td>
      <td>${a.title || ""}</td>
      <td>${a.status || ""}</td>
    `;
    tr.addEventListener("click", () => selectAlert(a));
    tbody.appendChild(tr);
  });
}

function selectAlert(a) {
  state.selectedAlert = a;

  $("detailId").textContent = a.id || a.alert_id || "—";
  $("detailHost").textContent = a.host || "—";
  $("detailType").textContent = a.alert_type || a.type || "—";
  $("detailStatus").textContent = a.status || "—";
  $("detailTime").textContent = a.created_at || "—";

  $("detailSeverity").className = pillSeverity(a.severity);
  $("detailSeverity").textContent = a.severity || "—";
  $("detailScore").textContent = "score: " + (a.score ?? "—");

  $("detailDesc").textContent = a.description || "—";
  $("detailEvidence").textContent = safeJson(a.evidence || {});

  const approveBtn = $("approveBtn");
  const openApproveLinkBtn = $("openApproveLinkBtn");
  const suppressBtn = $("markSuppressedBtn");
  const closeBtn = $("markClosedBtn");

  const token = a.approval_token || "";
  const directUrl = a.approval_url || "";

  approveBtn.disabled = !token;
  openApproveLinkBtn.disabled = !(directUrl || token);
  suppressBtn.disabled = !(a.id || a.alert_id);
  closeBtn.disabled = !(a.id || a.alert_id);

  approveBtn.onclick = async () => {
    try {
      // ✅ FIX: calls GET /api/approve
      await apiGet("/api/approve?token=" + encodeURIComponent(token));
      toast("Approved ✅ Command generated", true);
      await loadAlerts();
    } catch (e) {
      toast("Approve failed: " + e.message, false);
    }
  };

  openApproveLinkBtn.onclick = () => {
    const url = directUrl || ("http://127.0.0.1:8000/approve?token=" + encodeURIComponent(token));
    window.open(url, "_blank");
  };

  suppressBtn.onclick = async () => {
    try {
      const id = a.id || a.alert_id;
      await apiPost(`/api/alerts/${encodeURIComponent(id)}/label`, {
        label: "false_positive",
        suppress_mode: "process"
      });
      toast("Marked suppressed (FP)", true);
      await loadAlerts();
    } catch (e) {
      toast("Suppress failed: " + e.message, false);
    }
  };

  closeBtn.onclick = async () => {
    try {
      const id = a.id || a.alert_id;
      await apiPost(`/api/alerts/${encodeURIComponent(id)}/label`, { label: "closed" });
      toast("Closed", true);
      await loadAlerts();
    } catch (e) {
      toast("Close failed: " + e.message, false);
    }
  };
}

// ---------- Logs ----------
async function loadLogs() {
  const host = ($("logsHost")?.value || "").trim();
  const limit = parseInt($("logsLimit")?.value || "200", 10);

  const qs = new URLSearchParams();
  qs.set("limit", String(limit));
  if (host) qs.set("host", host);

  const res = await apiGet("/api/logs?" + qs.toString());
  const items = res.items || [];

  if ($("logsCount")) $("logsCount").textContent = String(items.length);

  const list = $("logsList");
  list.innerHTML = "";

  if (!items.length) {
    $("logsEmpty").style.display = "block";
    return;
  }
  $("logsEmpty").style.display = "none";

  items.slice().reverse().forEach(l => {
    const div = document.createElement("div");
    div.className = "log";
    div.innerHTML = `
      <div class="log-meta">
        <span class="mono">${l.time || ""}</span>
        <span class="pill gray">${l.level || ""}</span>
        <span class="mono">${l.host || ""}</span>
      </div>
      <div class="log-msg mono">${(l.msg || "").replaceAll("<","&lt;")}</div>
    `;
    list.appendChild(div);
  });
}

function toggleLogsAuto() {
  state.logsAuto = !state.logsAuto;
  setToggle($("logsAutoToggle"), state.logsAuto);

  if (state.logsTimer) clearInterval(state.logsTimer);
  state.logsTimer = null;

  if (state.logsAuto) {
    state.logsTimer = setInterval(loadLogs, 3000);
  }
}

// ---------- Commands ----------
async function loadCommands() {
  const host = ($("cmdHost")?.value || "").trim();
  if (!host) return toast("Enter host first", false);

  try {
    const res = await apiGet("/api/commands?host=" + encodeURIComponent(host));
    const items = res.items || res || [];

    const tbody = $("cmdTbody");
    tbody.innerHTML = "";

    if (!items.length) {
      $("cmdEmpty").style.display = "block";
      if ($("cmdCount")) $("cmdCount").textContent = "0";
      return;
    }
    $("cmdEmpty").style.display = "none";
    if ($("cmdCount")) $("cmdCount").textContent = String(items.length);

    items.forEach(c => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono">${c.id || ""}</td>
        <td>${c.host || ""}</td>
        <td>${c.action || ""}</td>
        <td>${c.status || ""}</td>
        <td class="mono">${c.created_at || ""}</td>
        <td class="mono">${c.delivered_at || ""}</td>
        <td class="mono">${c.executed_at || ""}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (e) {
    toast("Fetch commands failed: " + e.message, false);
  }
}

// ---------- Boot ----------
async function boot() {
  document.querySelectorAll(".nav-btn").forEach(btn => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
  });

  $("refreshBtn")?.addEventListener("click", async () => {
    if (state.view === "alerts") await loadAlerts();
    if (state.view === "logs") await loadLogs();
  });

  $("alertsLoadBtn")?.addEventListener("click", loadAlerts);
  $("logsLoadBtn")?.addEventListener("click", loadLogs);
  $("cmdFetchBtn")?.addEventListener("click", loadCommands);

  $("emailToggle")?.addEventListener("click", toggleEmail);
  $("emailToggle2")?.addEventListener("click", toggleEmail);

  $("logsAutoToggle")?.addEventListener("click", () => {
    toggleLogsAuto();
    toast("Logs auto refresh: " + (state.logsAuto ? "ON" : "OFF"), true);
  });

  $("saveThresholdBtn")?.addEventListener("click", async () => {
    try {
      const v = parseInt($("thresholdInput").value || "80", 10);
      await apiPost("/api/settings", { email_threshold: v });
      toast("Saved email threshold", true);
    } catch (e) {
      toast("Save failed: " + e.message, false);
    }
  });

  $("saveCooldownBtn")?.addEventListener("click", async () => {
    try {
      const v = parseInt($("cooldownInput").value || "600", 10);
      await apiPost("/api/settings", { cooldown_seconds: v });
      toast("Saved cooldown", true);
    } catch (e) {
      toast("Save failed: " + e.message, false);
    }
  });

  setView("alerts");

  await updateStatusPills();
  setInterval(updateStatusPills, 5000);

  await loadSettings();
  await loadAlerts();
}
// Use SAME origin (works if UI is served by bridge / same port)
const API_BASE = window.location.origin;

// If your UI is served elsewhere, force it:
 // const API_BASE = "http://127.0.0.1:9000";

async function apiGet(path) {
  const r = await fetch(`${API_BASE}${path}`);
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

async function apiPost(path, body) {
  const r = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

boot();
