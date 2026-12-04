"use strict";
// Dashboard control plane F4a: setup first-run, login, sesi, instance settings
// read-only. Tanpa dependensi/CDN; hanya fetch ke origin sendiri.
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

async function loadDashboard() {
  const me = await api.get("/api/v1/auth/me");
  if (!me.ok) { show("view-login"); return; }
  api.csrf = me.data.data.csrf_token || "";
  const user = me.data.data.user;
  $("whoami").textContent = user ? `${user.username}` : "";
  $("account-form").display_name.value = user ? user.display_name : "";
  await refreshSessions();
  await refreshSettings();
  show("view-dashboard");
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
}

async function boot() {
  bind();
  const status = await api.get("/api/v1/setup/status");
  const d = status.ok ? status.data.data : { setup_required: false };
  if (d.setup_required) { show("view-setup"); return; }
  await loadDashboard();
}

boot();
