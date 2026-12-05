"use strict";
// Dashboard control plane: setup first-run, login, sesi, instance settings,
// serta editor workspace F4c (auth mode, token, header, diagnostik, snippet).
// Tanpa dependensi/CDN; hanya fetch ke origin sendiri.
const api = {
  csrf: "",
  async req(method, path, body, csrf) {
    const headers = { "Accept": "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const res = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    try { data = await res.json(); } catch { /* 204/HTML */ }
    return { status: res.status, ok: res.ok, data };
  },
  get(p) { return this.req("GET", p); },
  post(p, b, c) { return this.req("POST", p, b, c); },
  put(p, b, c) { return this.req("PUT", p, b, c); },
  patch(p, b, c) { return this.req("PATCH", p, b, c); },
  del(p, c) { return this.req("DELETE", p, undefined, c); },
};

const $ = (id) => document.getElementById(id);
function show(which) {
  for (const v of ["view-setup", "view-login", "view-dashboard"]) $(v).hidden = v !== which;
}
function errMsg(data, fallback) {
  return (data && data.error && data.error.message) || fallback;
}
function wsMsg(text, ok) {
  const el = $("ws-msg");
  el.textContent = text;
  el.className = ok ? "ok" : "err";
}

let ws = null;
let responseHeaders = {};

async function loadDashboard() {
  const me = await api.get("/api/v1/auth/me");
  if (!me.ok) { show("view-login"); return; }
  api.csrf = me.data.data.csrf_token || "";
  const user = me.data.data.user;
  $("whoami").textContent = user ? `${user.username}` : "";
  $("account-form").display_name.value = user ? user.display_name : "";
  await refreshSessions();
  await refreshSettings();
  await refreshWorkspace();
  await refreshAudit();
  startLiveStream();
  show("view-dashboard");
}

let liveSource = null;
let pollTimer = null;

function renderLiveSnapshot(snap) {
  const el = $("live-metrics");
  if (!el || !snap) return;
  const m = snap.metrics || {};
  const wsSummary = (snap.workspaces || [])
    .map((w) => `${w.slug}:${w.status}${w.actual_port ? `(:${w.actual_port})` : ""}`)
    .join(", ");
  el.textContent = `queue=${m.queue_depth ?? 0} total=${m.tools_total ?? 0} ok=${m.tools_succeeded ?? 0} fail=${m.tools_failed ?? 0} | ${wsSummary}`;
}

function startPollingFallback() {
  if (pollTimer) return;
  $("live-mode").textContent = "(polling)";
  const tick = async () => {
    const res = await api.get("/healthz");
    if (res.ok && res.data) renderLiveSnapshot({ metrics: res.data.metrics, workspaces: [] });
  };
  tick();
  pollTimer = setInterval(tick, 1000);
}

function startLiveStream() {
  if (liveSource) { liveSource.close(); liveSource = null; }
  if (typeof EventSource === "undefined") { startPollingFallback(); return; }
  $("live-mode").textContent = "(SSE)";
  liveSource = new EventSource("/api/v1/events", { withCredentials: true });
  const onData = (e) => {
    try { renderLiveSnapshot(JSON.parse(e.data)); } catch { /* ignore */ }
  };
  liveSource.addEventListener("status", onData);
  liveSource.addEventListener("metric", onData);
  liveSource.onerror = () => {
    if (liveSource) { liveSource.close(); liveSource = null; }
    startPollingFallback();
  };
}

async function refreshAudit() {
  const res = await api.get("/api/v1/audit?limit=10");
  const list = $("audit-list");
  if (!list) return;
  list.textContent = "";
  if (!res.ok) return;
  for (const a of res.data.data) {
    const li = document.createElement("li");
    const ts = new Date(a.created_at).toLocaleTimeString();
    li.textContent = `${ts} — ${a.action} (${a.actor_type}:${a.actor_id || "-"})`;
    list.appendChild(li);
  }
}

async function refreshSessions() {
  const res = await api.get("/api/v1/sessions");
  const list = $("session-list");
  list.textContent = "";
  if (!res.ok) return;
  for (const s of res.data.data) {
    const li = document.createElement("li");
    const when = new Date(s.expires_at).toLocaleString();
    li.textContent = `${s.current ? "• ini  " : ""}${s.id_hash_hex.slice(0, 12)}… aktif ${when}`;
    list.appendChild(li);
  }
}

async function refreshSettings() {
  const res = await api.get("/api/v1/system/settings");
  const dl = $("settings");
  dl.textContent = "";
  if (!res.ok) return;
  for (const [k, v] of Object.entries(res.data.data.instance)) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = String(v);
    dl.append(dt, dd);
  }
}

// ---------------------------------------------------------------- workspace

let selectedWsId = null;

async function refreshWorkspace() {
  const res = await api.get("/api/v1/workspaces");
  const panel = $("workspace-panel");
  const list = $("listener-list");
  if (list) list.textContent = "";
  if (!res.ok || !res.data.data.length) { panel.hidden = true; return; }
  const all = res.data.data;

  if (list) {
    for (const item of all) {
      const li = document.createElement("li");
      const rt = item.runtime || {};
      const portInfo = rt.actual_port ? `:${rt.actual_port}` : (item.preferred_port ? `:${item.preferred_port} (pref)` : ":auto");
      const warn = item.shared_project_dir_warning ? " [PERINGATAN: dir berbagi]" : "";
      const pub = item.tunnel && item.tunnel.public_url ? ` → ${item.tunnel.public_url}` : "";
      li.textContent = `${item.title} (${item.slug}) ${item.host}${portInfo} [${rt.status || "stopped"}]${pub}${warn} `;

      const selBtn = document.createElement("button");
      selBtn.type = "button";
      selBtn.textContent = "Kelola";
      selBtn.onclick = () => { selectedWsId = item.id; refreshWorkspace(); };

      const startBtn = document.createElement("button");
      startBtn.type = "button";
      startBtn.textContent = "Start";
      startBtn.onclick = async () => {
        const r = await api.post(`/api/v1/workspaces/${item.id}/actions/start`, { port_fallback: true }, api.csrf);
        wsMsg(r.ok ? `${item.slug}: start (${r.data.data.state})` : errMsg(r.data, "gagal start"), r.ok);
        refreshWorkspace();
      };

      const stopBtn = document.createElement("button");
      stopBtn.type = "button";
      stopBtn.textContent = "Stop";
      stopBtn.onclick = async () => {
        const r = await api.post(`/api/v1/workspaces/${item.id}/actions/stop`, {}, api.csrf);
        wsMsg(r.ok ? `${item.slug}: stopped` : errMsg(r.data, "gagal stop"), r.ok);
        refreshWorkspace();
      };

      li.append(selBtn, startBtn, stopBtn);
      list.appendChild(li);
    }
  }

  ws = all.find((x) => x.id === selectedWsId) || all[0];
  selectedWsId = ws.id;
  panel.hidden = false;
  $("ws-title").textContent = `${ws.title} (${ws.slug})`;
  $("auth-form").mode.value = ws.auth_mode;
  await Promise.all([loadTokens(), loadHeaders(), loadSnippet(), loadTunnel(), loadConnections()]);
}

async function loadTokens() {
  const res = await api.get(`/api/v1/workspaces/${ws.id}/tokens`);
  const list = $("token-list");
  list.textContent = "";
  if (!res.ok) return;
  for (const t of res.data.data) {
    const li = document.createElement("li");
    const revoked = t.revoked_at ? " (dicabut)" : "";
    li.textContent = `${t.prefix}… [${t.scopes.join(", ") || "tanpa scope"}]${revoked}`;
    if (!t.revoked_at) {
      const rot = document.createElement("button");
      rot.type = "button"; rot.textContent = "Rotasi";
      rot.addEventListener("click", async () => {
        const r = await api.post(`/api/v1/tokens/${t.id}/rotate`, {}, api.csrf);
        if (r.ok) { showTokenOnce(r.data.data.token); wsMsg("token dirotasi", true); }
        else wsMsg(errMsg(r.data, "rotasi gagal"));
        loadTokens();
      });
      const rev = document.createElement("button");
      rev.type = "button"; rev.textContent = "Cabut";
      rev.addEventListener("click", async () => {
        const r = await api.del(`/api/v1/tokens/${t.id}`, api.csrf);
        if (r.ok) wsMsg("token dicabut", true); else wsMsg(errMsg(r.data, "gagal mencabut"));
        loadTokens();
      });
      li.append(" ", rot, " ", rev);
    }
    list.appendChild(li);
  }
}

function showTokenOnce(token) {
  const el = $("token-once");
  el.hidden = false;
  el.textContent = `Token (hanya tampil sekali):\n${token}`;
}

async function loadHeaders() {
  const res = await api.get(`/api/v1/workspaces/${ws.id}/headers`);
  responseHeaders = res.ok ? (res.data.data.response_headers || {}) : {};
  renderHeaders();
}

function renderHeaders() {
  const list = $("header-list");
  list.textContent = "";
  for (const [name, value] of Object.entries(responseHeaders)) {
    const li = document.createElement("li");
    li.textContent = `${name}: ${value} `;
    const rm = document.createElement("button");
    rm.type = "button"; rm.textContent = "Hapus";
    rm.addEventListener("click", () => {
      delete responseHeaders[name];
      saveHeaders();
    });
    li.appendChild(rm);
    list.appendChild(li);
  }
}

async function saveHeaders() {
  const res = await api.put(
    `/api/v1/workspaces/${ws.id}/headers`,
    { response_headers: responseHeaders },
    api.csrf,
  );
  if (res.ok) { responseHeaders = res.data.data.response_headers || {}; wsMsg("header tersimpan", true); }
  else wsMsg(errMsg(res.data, "header gagal disimpan"));
  renderHeaders();
}

async function loadTunnel() {
  const res = await api.get(`/api/v1/workspaces/${ws.id}/tunnel`);
  if (!res.ok) return;
  const d = res.data.data;
  const f = $("tunnel-form");
  if (f) {
    f.provider.value = d.config.provider || "none";
    f.hostname.value = d.config.hostname || "";
    f.public_url.value = d.config.public_url || "";
  }
  const st = $("tunnel-status");
  if (st) {
    st.textContent = `status=${d.runtime.runtime_status} dns=${d.runtime.dns_status} ${d.dns_instructions || ""}`;
  }
}

async function loadConnections() {
  const ul = $("conn-list");
  if (!ul) return;
  const res = await api.get(`/api/v1/workspaces/${ws.id}/connections`);
  ul.textContent = "";
  if (!res.ok) return;
  for (const c of res.data.data.connections || []) {
    const li = document.createElement("li");
    li.textContent = `${c.name} (${c.transport}) — ${c.runtime.status} [${c.url}] `;
    const testBtn = document.createElement("button");
    testBtn.type = "button";
    testBtn.textContent = "Test";
    testBtn.onclick = async () => {
      const r = await api.post(`/api/v1/connections/${c.id}/test`, {}, api.csrf);
      wsMsg(r.ok ? `${c.name}: ${r.data.data.status} (${r.data.data.tool_count} tools)` : errMsg(r.data, "test gagal"), r.ok);
      loadConnections();
    };
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.textContent = "Hapus";
    delBtn.onclick = async () => {
      const r = await api.del(`/api/v1/connections/${c.id}`, api.csrf);
      wsMsg(r.ok ? `${c.name} dihapus` : errMsg(r.data, "hapus gagal"), r.ok);
      loadConnections();
    };
    li.appendChild(testBtn);
    li.appendChild(delBtn);
    ul.appendChild(li);
  }
}

async function loadSnippet() {
  const res = await api.get(`/api/v1/workspaces/${ws.id}/snippets`);
  if (!res.ok) { $("snippet").textContent = ""; return; }
  $("snippet").textContent = JSON.stringify({
    mcpServers: res.data.data.mcp_servers,
  }, null, 2);
}

async function runDiagnostics() {
  const res = await api.post(`/api/v1/workspaces/${ws.id}/diagnostics`, {}, api.csrf);
  const list = $("diag-list");
  list.textContent = "";
  if (!res.ok) { wsMsg(errMsg(res.data, "diagnostik gagal")); return; }
  for (const c of res.data.data.checks) {
    const li = document.createElement("li");
    li.textContent = `${c.status.toUpperCase()} — ${c.name}: ${c.detail}`;
    list.appendChild(li);
  }
}

function bind() {
  $("setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await fetch("/api/v1/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Setup-Token": f.setup_token.value },
      credentials: "same-origin",
      body: JSON.stringify({
        username: f.username.value,
        display_name: f.display_name.value,
        password: f.password.value,
      }),
    });
    const d = await res.json().catch(() => null);
    if (!res.ok) { $("setup-msg").textContent = errMsg(d, "setup gagal"); return; }
    await loadDashboard();
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await api.post("/api/v1/auth/login", { username: f.username.value, password: f.password.value });
    if (!res.ok) { $("login-msg").textContent = errMsg(res.data, "login gagal"); return; }
    $("login-msg").textContent = "";
    await loadDashboard();
  });

  $("logout").addEventListener("click", async () => {
    await api.post("/api/v1/auth/logout", {}, api.csrf);
    location.reload();
  });
  $("logout-all").addEventListener("click", async () => {
    await api.post("/api/v1/auth/logout-all", {}, api.csrf);
    location.reload();
  });

  $("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api.patch("/api/v1/account", { display_name: e.target.display_name.value }, api.csrf);
    $("account-msg").textContent = res.ok ? "tersimpan" : errMsg(res.data, "gagal menyimpan");
  });

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api.put(`/api/v1/workspaces/${ws.id}/auth`, { mode: e.target.mode.value }, api.csrf);
    wsMsg(res.ok ? "mode auth tersimpan" : errMsg(res.data, "gagal menyimpan mode"), res.ok);
  });

  $("token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { scopes: f.scopes.value.split(/\s+/).filter(Boolean) };
    const days = parseInt(f.days.value, 10);
    if (days > 0) body.expires_in_days = days;
    const res = await api.post(`/api/v1/workspaces/${ws.id}/tokens`, body, api.csrf);
    if (res.ok) { showTokenOnce(res.data.data.token); wsMsg("token dibuat", true); }
    else wsMsg(errMsg(res.data, "gagal membuat token"));
    loadTokens();
  });

  $("header-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target;
    if (!f.name.value || !f.value.value) return;
    responseHeaders[f.name.value] = f.value.value;
    f.name.value = ""; f.value.value = "";
    saveHeaders();
  });

  $("diag-btn").addEventListener("click", runDiagnostics);

  $("tunnel-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await api.put(
      `/api/v1/workspaces/${ws.id}/tunnel`,
      {
        provider: f.provider.value,
        hostname: f.hostname.value || null,
        public_url: f.public_url.value || null,
      },
      api.csrf,
    );
    wsMsg(res.ok ? "config tunnel tersimpan" : errMsg(res.data, "gagal menyimpan tunnel"), res.ok);
    loadTunnel();
  });
  $("tunnel-start").addEventListener("click", async () => {
    const res = await api.post(`/api/v1/workspaces/${ws.id}/tunnel/actions/start`, {}, api.csrf);
    wsMsg(res.ok ? "tunnel dijalankan" : errMsg(res.data, "gagal start tunnel"), res.ok);
    loadTunnel();
  });
  $("tunnel-stop").addEventListener("click", async () => {
    const res = await api.post(`/api/v1/workspaces/${ws.id}/tunnel/actions/stop`, {}, api.csrf);
    wsMsg(res.ok ? "tunnel dihentikan" : errMsg(res.data, "gagal stop tunnel"), res.ok);
    loadTunnel();
  });
  $("tunnel-verify").addEventListener("click", async () => {
    const res = await api.post(`/api/v1/workspaces/${ws.id}/tunnel/verify`, {}, api.csrf);
    wsMsg(res.ok ? `DNS: ${res.data.data.dns_status}` : errMsg(res.data, "gagal verifikasi"), res.ok);
    loadTunnel();
  });

  const wsCreateForm = $("ws-create-form");
  if (wsCreateForm) {
    wsCreateForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = e.target;
      const body = {
        slug: f.slug.value,
        title: f.title.value,
        project_dir: f.project_dir.value || "",
      };
      const port = parseInt(f.preferred_port.value, 10);
      if (port > 0) body.preferred_port = port;
      const res = await api.post("/api/v1/workspaces", body, api.csrf);
      wsMsg(res.ok ? `workspace ${f.slug.value} dibuat` : errMsg(res.data, "gagal membuat workspace"), res.ok);
      if (res.ok) {
        selectedWsId = res.data.data.id;
        f.reset();
        refreshWorkspace();
      }
    });
  }

  const connForm = $("conn-form");
  if (connForm) {
    connForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = e.target;
      const body = {
        name: f.name.value,
        url: f.url.value,
        transport: f.transport.value,
        auth_mode: f.bearer_token.value ? "bearer" : "none",
      };
      if (f.bearer_token.value) body.bearer_token = f.bearer_token.value;
      const res = await api.post(`/api/v1/workspaces/${ws.id}/connections`, body, api.csrf);
      wsMsg(res.ok ? "upstream tersimpan" : errMsg(res.data, "gagal menyimpan upstream"), res.ok);
      if (res.ok) { f.reset(); loadConnections(); }
    });
  }

  $("snippet-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("snippet").textContent);
      wsMsg("snippet disalin", true);
    } catch { wsMsg("gagal menyalin"); }
  });
}

async function boot() {
  bind();
  const status = await api.get("/api/v1/setup/status");
  const d = status.ok ? status.data.data : { setup_required: false };
  if (d.setup_required) { show("view-setup"); return; }
  await loadDashboard();
}

boot();
