// MCP Studio Control Plane UI — Zero CDN, Zero innerHTML, Zero localStorage, CSP-safe.
const SVG_NS = "http://www.w3.org/2000/svg";

const ICONS = {
  cpu: [
    ["rect", { x: "4", y: "4", width: "16", height: "16", rx: "2" }],
    ["rect", { x: "9", y: "9", width: "6", height: "6" }],
    ["path", { d: "M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" }],
  ],
  layers: [
    ["polygon", { points: "12 2 2 7 12 12 22 7 12 2" }],
    ["polyline", { points: "2 17 12 22 22 17" }],
    ["polyline", { points: "2 12 12 17 22 12" }],
  ],
  activity: [["polyline", { points: "22 12 18 12 15 21 9 3 6 12 2 12" }]],
  user: [
    ["path", { d: "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" }],
    ["circle", { cx: "12", cy: "7", r: "4" }],
  ],
  folder: [
    ["path", { d: "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" }],
  ],
  play: [["polygon", { points: "5 3 19 12 5 21 5 3" }]],
  stop: [["rect", { x: "6", y: "6", width: "12", height: "12", rx: "1" }]],
  refresh: [
    ["polyline", { points: "23 4 23 10 17 10" }],
    ["path", { d: "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" }],
  ],
  plus: [
    ["line", { x1: "12", y1: "5", x2: "12", y2: "19" }],
    ["line", { x1: "5", y1: "12", x2: "19", y2: "12" }],
  ],
  sliders: [
    ["line", { x1: "4", y1: "21", x2: "4", y2: "14" }],
    ["line", { x1: "4", y1: "10", x2: "4", y2: "3" }],
    ["line", { x1: "12", y1: "21", x2: "12", y2: "12" }],
    ["line", { x1: "12", y1: "8", x2: "12", y2: "3" }],
    ["line", { x1: "20", y1: "21", x2: "20", y2: "16" }],
    ["line", { x1: "20", y1: "12", x2: "20", y2: "3" }],
    ["line", { x1: "1", y1: "14", x2: "7", y2: "14" }],
    ["line", { x1: "9", y1: "8", x2: "15", y2: "8" }],
    ["line", { x1: "17", y1: "16", x2: "23", y2: "16" }],
  ],
  key: [
    ["path", { d: "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" }],
  ],
  shield: [["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }]],
  globe: [
    ["circle", { cx: "12", cy: "12", r: "10" }],
    ["line", { x1: "2", y1: "12", x2: "22", y2: "12" }],
    ["path", { d: "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" }],
  ],
  plug: [["path", { d: "M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z" }]],
  terminal: [
    ["polyline", { points: "4 17 10 11 4 5" }],
    ["line", { x1: "12", y1: "19", x2: "20", y2: "19" }],
  ],
  copy: [
    ["rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
  ],
  external: [
    ["path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" }],
    ["polyline", { points: "15 3 21 3 21 9" }],
    ["line", { x1: "10", y1: "14", x2: "21", y2: "3" }],
  ],
  trash: [
    ["polyline", { points: "3 6 5 6 21 6" }],
    ["path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" }],
  ],
  check: [["polyline", { points: "20 6 9 17 4 12" }]],
  x: [
    ["line", { x1: "18", y1: "6", x2: "6", y2: "18" }],
    ["line", { x1: "6", y1: "6", x2: "18", y2: "18" }],
  ],
  "arrow-left": [
    ["line", { x1: "19", y1: "12", x2: "5", y2: "12" }],
    ["polyline", { points: "12 19 5 12 12 5" }],
  ],
  lock: [
    ["rect", { x: "3", y: "11", width: "18", height: "11", rx: "2" }],
    ["path", { d: "M7 11V7a5 5 0 0 1 10 0v4" }],
  ],
  logout: [
    ["path", { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" }],
    ["polyline", { points: "16 17 21 12 16 7" }],
    ["line", { x1: "21", y1: "12", x2: "9", y2: "12" }],
  ],
  sun: [
    ["circle", { cx: "12", cy: "12", r: "5" }],
    ["line", { x1: "12", y1: "1", x2: "12", y2: "3" }],
    ["line", { x1: "12", y1: "21", x2: "12", y2: "23" }],
    ["line", { x1: "4.22", y1: "4.22", x2: "5.64", y2: "5.64" }],
    ["line", { x1: "18.36", y1: "18.36", x2: "19.78", y2: "19.78" }],
    ["line", { x1: "1", y1: "12", x2: "3", y2: "12" }],
    ["line", { x1: "21", y1: "12", x2: "23", y2: "12" }],
    ["line", { x1: "4.22", y1: "19.78", x2: "5.64", y2: "18.36" }],
    ["line", { x1: "18.36", y1: "5.64", x2: "19.78", y2: "4.22" }],
  ],
  moon: [["path", { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }]],
  list: [
    ["line", { x1: "8", y1: "6", x2: "21", y2: "6" }],
    ["line", { x1: "8", y1: "12", x2: "21", y2: "12" }],
    ["line", { x1: "8", y1: "18", x2: "21", y2: "18" }],
    ["line", { x1: "3", y1: "6", x2: "3.01", y2: "6" }],
    ["line", { x1: "3", y1: "12", x2: "3.01", y2: "12" }],
    ["line", { x1: "3", y1: "18", x2: "3.01", y2: "18" }],
  ],
  "panel-left": [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "2" }],
    ["line", { x1: "9", y1: "3", x2: "9", y2: "21" }],
  ],
};

function makeIcon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "15");
  svg.setAttribute("height", "15");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of ICONS[name] || []) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

function hydrateIcons(root = document) {
  for (const el of root.querySelectorAll("[data-icon]")) {
    el.textContent = "";
    el.appendChild(makeIcon(el.getAttribute("data-icon")));
  }
}

const api = {
  csrf: "",
  async req(method, path, body, csrf, extraHeaders) {
    const headers = { Accept: "application/json", ...(extraHeaders || {}) };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const res = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    if (res.status !== 204 && res.status !== 205) {
      const rawText = await res.text();
      if (rawText.trim().length > 0) {
        try {
          data = JSON.parse(rawText);
        } catch (err) {
          console.warn("[api] failed to parse JSON response", {
            method,
            path,
            status: res.status,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
    return { status: res.status, ok: res.ok, data };
  },
  get(p) { return this.req("GET", p); },
  post(p, b, c, h) { return this.req("POST", p, b, c, h); },
  put(p, b, c) { return this.req("PUT", p, b, c); },
  patch(p, b, c) { return this.req("PATCH", p, b, c); },
  del(p, c, b) { return this.req("DELETE", p, b, c); },
};

const $ = (id) => document.getElementById(id);

function showView(which) {
  for (const v of ["view-setup", "view-login", "view-consent", "view-dashboard"]) $(v).hidden = v !== which;
}

function errMsg(data, fallback) {
  return (data && data.error && data.error.message) || fallback;
}

function toast(text, ok = true) {
  const stack = $("toast-root");
  if (!stack) return;
  const item = document.createElement("div");
  item.className = `toast ${ok ? "toast-ok" : "toast-err"}`;
  const ico = document.createElement("span");
  ico.className = "ico";
  ico.appendChild(makeIcon(ok ? "check" : "x"));
  const msg = document.createElement("span");
  msg.textContent = text;
  item.append(ico, msg);
  stack.appendChild(item);
  setTimeout(() => item.remove(), 3600);
}

function statusDotClass(status) {
  if (status === "running") return "dot dot-running";
  if (status === "degraded") return "dot dot-degraded";
  if (status === "error") return "dot dot-error";
  return "dot dot-idle";
}

function statusBadgeClass(status) {
  if (status === "running") return "badge badge-emerald";
  if (status === "degraded") return "badge badge-amber";
  if (status === "error") return "badge badge-rose";
  return "badge badge-slate";
}

// ---------------------------------------------------------------- state

let allWorkspaces = [];
let selectedWsId = null;
let currentWs = null;
let knlDir = ".knowledges";
let knlFiles = [];
let knlSelectedPath = null;
let knlViewMode = "preview";
let knlCurrentContent = "";
let pendingWsEditBody = null;
let domainResolved = false;
let currentAuthMethods = [];
let savedAuthMethods = [];
let publicHealthy = false;
let oauthHealthChecking = false;
let oauthHealthStatus = "skipped";
let oauthHealthDetail = "";
let savedTunnelProvider = "none";
let savedHostname = "";
let savedOAuthConfigured = false;
let savedOAuthIssuer = "";
let savedOAuthClientId = "";
let savedOAuthAudience = "mcp-studio";
let savedOAuthTtlDays = "";
const OFFICIAL_SCOPES = [
  "tools:read",
  "tools:job",
  "virtual:write",
  "proxy:write",
  "tickets:read",
  "tickets:write",
  "knowledges:read",
  "knowledges:write",
  "git:read",
  "git:write",
  "gh:read",
  "gh:write",
  "queue:read",
  "metrics:read",
];
const DEFAULT_SCOPES = ["tools:read", "virtual:write", "tickets:read", "tickets:write"];

let savedOAuthScopes = DEFAULT_SCOPES.join(" ");
let clientIdCustomMode = false;
let currentPage = "workspaces";
let responseHeaders = {};
let liveSource = null;
let pollTimer = null;
let tokenScopeBuilder = null;
let oauthScopeBuilder = null;
let allPlans = [];
let allTickets = [];
let selectedTicketId = null;
let allProxies = [];
let selectedProxyId = null;
let currentProxy = null;
let activeProxyTab = "listener";
let skipNextProxyTunnelAutoVerify = false;
let currentProxyAuthMethods = [];
let activeWorkspaceTab = "listener";
let wsListening = true;
let wsRequestTraces = [];
let selectedTraceId = null;
let wsLogEntries = [];

// Folder picker state
let folderTargetInput = null;
let folderCurrentPath = "";
let folderParentPath = null;

// ---------------------------------------------------------------- navigation & hash routing

function setHash(hash) {
  if (window.location.hash !== hash) {
    window.history.replaceState(null, "", hash);
  }
}

function navigate(page, updateHash = true) {
  currentPage = page;
  for (const p of ["workspaces", "proxy-hub", "proxy-detail", "ws-detail", "observability", "settings"]) {
    $(`page-${p}`).hidden = p !== page;
  }
  const activeNav = page === "ws-detail" ? "workspaces" : (page === "proxy-detail" ? "proxy-hub" : page);
  for (const btn of document.querySelectorAll("[data-nav]")) {
    btn.classList.toggle("is-active", btn.getAttribute("data-nav") === activeNav);
  }
  if (updateHash && page !== "ws-detail" && page !== "proxy-detail") {
    setHash(`#${page}`);
  }
}

function switchTab(tab) {
  const aliasMap = {
    danger: "listener",
    security: "network",
    sessions: "logs",
    connect: "logs",
    profile: "knowledges",
  };
  const normalized = aliasMap[tab] || tab;
  activeWorkspaceTab = normalized;
  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.classList.toggle("is-active", btn.getAttribute("data-tab") === normalized);
  }
  for (const t of ["listener", "tickets", "knowledges", "network", "logs"]) {
    const el = $(`tab-${t}`);
    if (el) el.hidden = t !== normalized;
  }
  if (normalized === "knowledges" && currentWs) {
    loadWorkspaceKnowledges();
  }
  if (normalized === "logs" && currentWs) {
    Promise.all([loadWsSessions(), loadWorkspaceRequests(), loadWorkspaceLogs()]);
  }
}

async function applyHashRoute() {
  const h = window.location.hash || "#workspaces";
  if (h.startsWith("#ws/")) {
    const id = decodeURIComponent(h.slice(4));
    if (id) {
      await openWorkspace(id, "listener", false);
      return;
    }
  }
  if (h.startsWith("#proxy/")) {
    const id = decodeURIComponent(h.slice(7));
    if (id) {
      await openProxy(id, "listener", false);
      return;
    }
  }
  if (h === "#proxy-hub") {
    navigate("proxy-hub", false);
    await loadProxyHub();
    return;
  }
  if (h === "#observability") {
    navigate("observability", false);
    await refreshAudit();
    return;
  }
  if (h === "#settings") {
    navigate("settings", false);
    await Promise.all([refreshSessions(), refreshSettings(), refreshMfaStatus()]);
    return;
  }
  navigate("workspaces", false);
}

// ---------------------------------------------------------------- dashboard boot

const consentId = new URLSearchParams(location.search).get("consent");

async function loadConsent(username) {
  showView("view-consent");
  const path = `/api/v1/oauth/consent/${encodeURIComponent(consentId)}`;
  const form = $("consent-form");
  form.hidden = true;
  $("consent-msg").textContent = "";
  const res = await api.get(path);
  if (res.status === 401) { showView("view-login"); return; }
  if (!res.ok) { $("consent-msg").textContent = errMsg(res.data, "Cannot load authorization request."); return; }
  const request = res.data.data;
  $("consent-request").textContent = `${username}, allow ${request.client} to access ${request.workspace}?`;
  const list = $("consent-details");
  list.replaceChildren();
  for (const [label, value] of [["Client ID", request.client_id], ["Redirect URI", request.redirect_uri], ["Requested scopes", request.scopes.join(" ")]]) {
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value;
    list.append(term, detail);
  }
  form.hidden = false;
  form.onsubmit = async (event) => {
    event.preventDefault();
    const action = event.submitter?.value;
    if (action !== "allow" && action !== "deny") return;
    form.hidden = true;
    try {
      const result = await api.post(path, { action }, api.csrf);
      if (result.status === 401) { showView("view-login"); return; }
      if (result.ok) { location.replace(result.data.data.redirect_uri); return; }
      if (result.data?.error?.code === "csrf_invalid") { await loadDashboard(); return; }
      $("consent-msg").textContent = errMsg(result.data, "Authorization failed. Reconnect the MCP client.");
    } catch {
      $("consent-msg").textContent = "Connection lost. Reconnect the MCP client.";
    }
  };
}

async function loadDashboard() {
  const me = await api.get("/api/v1/auth/me");
  if (!me.ok) { showView("view-login"); return; }
  api.csrf = me.data.data.csrf_token || "";
  const user = me.data.data.user;
  if (consentId) { await loadConsent(user.username); return; }
  $("whoami").textContent = user ? user.username : "operator";
  $("account-form").display_name.value = user ? user.display_name : "";

  await Promise.all([
    refreshWorkspaces(),
    loadProxyHub(),
    refreshSessions(),
    refreshMfaStatus(),
    refreshSettings(),
    refreshAudit(),
  ]);
  startLiveStream();
  showView("view-dashboard");
  await applyHashRoute();
}

// ---------------------------------------------------------------- workspaces list & active listeners sidebar

function renderSidebarListening() {
  const list = $("sidebar-listening");
  const empty = $("sidebar-listening-empty");
  const count = $("listening-count");
  list.textContent = "";

  const active = allWorkspaces.filter((w) => (w.runtime && w.runtime.status) === "running");
  count.textContent = String(active.length);
  empty.hidden = active.length > 0;

  for (const item of active) {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "listening-btn";
    btn.addEventListener("click", () => openWorkspace(item.id));

    const dot = document.createElement("span");
    dot.className = "dot dot-running";
    const name = document.createElement("span");
    name.className = "listening-name";
    name.textContent = item.title;
    const port = document.createElement("span");
    port.className = "listening-port";
    const actualPort = item.runtime && item.runtime.actual_port;
    port.textContent = actualPort ? `:${actualPort}` : ":on";

    btn.append(dot, name, port);
    li.appendChild(btn);
    list.appendChild(li);
  }
}

function renderWorkspaceList() {
  const rows = $("ws-list");
  const empty = $("ws-empty");
  rows.textContent = "";
  $("nav-ws-count").textContent = String(allWorkspaces.length);
  empty.hidden = allWorkspaces.length > 0;

  const runningCount = allWorkspaces.filter((w) => (w.runtime && w.runtime.status) === "running").length;
  $("ws-summary-text").textContent = `${allWorkspaces.length} total · ${runningCount} listening`;

  for (const item of allWorkspaces) {
    const rt = item.runtime || {};
    const status = rt.status || "stopped";
    const isRunning = status === "running";
    const epStr = rt.actual_port
      ? `${item.host}:${rt.actual_port}`
      : (item.preferred_port ? `${item.host}:${item.preferred_port} (pref)` : `${item.host}:auto`);

    const row = document.createElement("div");
    row.className = "ws-row";

    // Col 1: Status + Name + ID/Slug
    const cMain = document.createElement("div");
    cMain.className = "ws-row-main";
    const dot = document.createElement("span");
    dot.className = statusDotClass(status);
    const titles = document.createElement("div");
    titles.className = "ws-row-titles";
    const nameEl = document.createElement("div");
    nameEl.className = "ws-row-name";
    nameEl.textContent = item.title;
    const sub = document.createElement("div");
    sub.className = "ws-row-sub";
    const idCode = document.createElement("code");
    idCode.textContent = item.id;
    const authBadge = document.createElement("span");
    authBadge.className = "badge badge-slate";
    authBadge.textContent = item.auth_mode;
    const sessCount = Number(item.connected_sessions) || 0;
    const sessBadge = document.createElement("span");
    sessBadge.className = sessCount > 0 ? "badge badge-emerald" : "badge badge-slate";
    sessBadge.textContent = `${sessCount} session${sessCount === 1 ? "" : "s"}`;
    sub.append(idCode, authBadge, sessBadge);
    titles.append(nameEl, sub);
    cMain.append(dot, titles);

    // Col 2: Endpoint
    const cEp = document.createElement("div");
    cEp.className = "ws-row-col";
    cEp.append(makeIcon("terminal"));
    const epCode = document.createElement("code");
    epCode.textContent = epStr;
    cEp.append(epCode);

    // Col 3: Folder
    const cDir = document.createElement("div");
    cDir.className = "ws-row-col";
    cDir.append(makeIcon("folder"));
    const dirCode = document.createElement("code");
    dirCode.textContent = item.project_dir || "(not set)";
    cDir.append(dirCode);

    // Col 4: Actions (Listen/Stop, Open, New Tab)
    const cAct = document.createElement("div");
    cAct.className = "ws-row-actions";

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = isRunning
      ? "btn btn-danger-soft btn-sm btn-fixed-sm"
      : "btn btn-emerald btn-sm btn-fixed-sm";
    toggleBtn.append(makeIcon(isRunning ? "stop" : "play"));
    const tTxt = document.createElement("span");
    tTxt.textContent = isRunning ? "Stop" : "Listen";
    toggleBtn.append(tTxt);
    toggleBtn.addEventListener("click", async () => {
      await doWorkspaceAction(item.id, item.slug, isRunning ? "stop" : "start");
    });

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-secondary btn-sm";
    openBtn.append(makeIcon("sliders"));
    const oTxt = document.createElement("span");
    oTxt.textContent = "Open";
    openBtn.append(oTxt);
    openBtn.addEventListener("click", () => openWorkspace(item.id));

    const newTab = document.createElement("a");
    newTab.className = "btn btn-ghost btn-icon-sm";
    newTab.href = `#ws/${encodeURIComponent(item.id)}`;
    newTab.target = "_blank";
    newTab.rel = "noopener";
    newTab.title = "Open workspace in a new tab";
    newTab.append(makeIcon("external"));

    cAct.append(toggleBtn, openBtn, newTab);
    row.append(cMain, cEp, cDir, cAct);
    rows.appendChild(row);
  }
}

async function refreshWorkspaces() {
  const res = await api.get("/api/v1/workspaces");
  if (!res.ok) return;
  allWorkspaces = res.data.data || [];
  renderSidebarListening();
  renderWorkspaceList();
  syncProxyHubSelect();

  if (selectedWsId && currentPage === "ws-detail") {
    const found = allWorkspaces.find((w) => w.id === selectedWsId);
    if (found) {
      currentWs = Object.assign({}, currentWs || {}, found);
      renderWorkspaceHero(currentWs);
    } else {
      selectedWsId = null;
      currentWs = null;
      navigate("workspaces");
    }
  }
}

async function doWorkspaceAction(wsId, slug, action, extraBody = null) {
  const body =
    extraBody || (action === "start" || action === "restart" ? { port_fallback: true } : {});
  const res = await api.post(`/api/v1/workspaces/${wsId}/actions/${action}`, body, api.csrf);
  if (res.ok) {
    const d = (res.data && res.data.data) || {};
    const st = d.state;
    let portInfo = "";
    if (action === "restart" && d.actual_port) {
      if (d.previous_port && d.previous_port !== d.actual_port) {
        portInfo = ` · port :${d.previous_port} → :${d.actual_port}`;
      } else {
        portInfo = ` · port :${d.actual_port}`;
      }
    } else if (action === "start" && d.actual_port) {
      portInfo = ` · port :${d.actual_port}`;
    }
    toast(`${slug}: ${action}${st ? ` (${st})` : ""}${portInfo}`, true);
  } else {
    toast(errMsg(res.data, `failed to ${action} workspace`), false);
  }
  await refreshWorkspaces();
  if (currentWs && currentWs.id === wsId) {
    $("ws-edit-form").preferred_port.value = currentWs.preferred_port || "";
    await Promise.all([loadTunnel(), loadWorkspaceLogs()]);
  }
}

// ---------------------------------------------------------------- restart modal

function updateRestartModalSummary() {
  if (!currentWs) return;
  const form = $("restart-form");
  const summary = $("restart-port-summary");
  const rt = currentWs.runtime || {};
  const curPort = rt.actual_port;
  const prefPort = currentWs.preferred_port;
  const host = currentWs.host || "127.0.0.1";
  const policyEl = form.querySelector('input[name="port_policy"]:checked');
  const policy = policyEl ? policyEl.value : "keep";
  const fallback = form.port_fallback.checked;

  let line = "";
  if (policy === "keep") {
    line = curPort
      ? `The current port (${host}:${curPort}) will be kept. Active MCP sessions will be briefly disconnected while the listener restarts.`
      : `There is no active port yet; the system will pick a port automatically.`;
  } else if (policy === "preferred") {
    if (prefPort) {
      const same = curPort && Number(curPort) === Number(prefPort);
      line = same
        ? `The listener will use the Preferred Port (${host}:${prefPort}) — the same as the current port.`
        : `The port will change from ${curPort ? `:${curPort}` : "(down)"} to the Preferred Port ${host}:${prefPort}${fallback ? " (or a free port if it conflicts)" : ""}.`;
    } else {
      line = `Preferred Port is set to Auto — the port will likely change from ${curPort ? `:${curPort}` : "(down)"} to a new random port from the OS.`;
    }
  } else {
    line = `The old port ${curPort ? `(${host}:${curPort})` : ""} will be released and replaced with a new random port from the OS. Local clients & tunnel configuration must adjust to the new port.`;
  }
  summary.textContent = line;
}

function openRestartModal(defaultPolicy = "keep") {
  if (!currentWs) return;
  const form = $("restart-form");
  const rt = currentWs.runtime || {};
  const curPort = rt.actual_port;
  const prefPort = currentWs.preferred_port;

  $("restart-ws-label").textContent = `${currentWs.title} (${currentWs.id})`;
  $("restart-opt-keep-title").textContent = curPort
    ? `Keep the current port (:${curPort})`
    : "Keep the current port";
  $("restart-opt-pref-title").textContent = prefPort
    ? `Follow Preferred Port (:${prefPort})`
    : "Follow Preferred Port (Auto / random)";

  const keepRadio = form.querySelector('input[name="port_policy"][value="keep"]');
  const prefRadio = form.querySelector('input[name="port_policy"][value="preferred"]');
  const newRadio = form.querySelector('input[name="port_policy"][value="new"]');
  if (keepRadio && prefRadio && newRadio) {
    keepRadio.disabled = !curPort;
    if (defaultPolicy === "new") {
      newRadio.checked = true;
    } else if (curPort) {
      keepRadio.checked = true;
    } else {
      prefRadio.checked = true;
    }
  }
  form.port_fallback.checked = true;

  const confirmInput = $("restart-confirm-input");
  confirmInput.value = "";
  $("btn-confirm-restart").disabled = true;

  updateRestartModalSummary();
  $("modal-restart").hidden = false;
  confirmInput.focus();
}

function closeRestartModal() {
  $("modal-restart").hidden = true;
  $("restart-confirm-input").value = "";
  $("btn-confirm-restart").disabled = true;
}

// ---------------------------------------------------------------- Standalone MCP Proxy Hub (F25 / T-25.5)

function syncProxyHubSelect() {
  // No-op kept for backward compatibility with workspace refresh hook.
}

function switchProxyTab(tab) {
  const normalized = tab === "target" ? "listener" : tab;
  activeProxyTab = normalized;
  for (const btn of document.querySelectorAll("[data-proxy-tab]")) {
    btn.classList.toggle("is-active", btn.getAttribute("data-proxy-tab") === normalized);
  }
  for (const t of ["listener", "network", "auth", "logs"]) {
    const el = $(`px-tab-${t}`);
    if (el) el.hidden = t !== normalized;
  }
  if (normalized === "network" && currentProxy) {
    const prov = $("px-tunnel-form").provider.value;
    syncProxyTunnelProviderUI(prov, true);
  }
  if (normalized === "logs" && currentProxy) {
    loadProxyTraces(currentProxy.id);
  }
  if (normalized === "auth" && currentProxy) {
    renderProxyAuthMethods();
    if (currentProxyAuthMethods.some((m) => m.enabled && m.method === "bearer")) {
      loadProxyTokens(currentProxy.id);
    }
    if (currentProxyAuthMethods.some((m) => m.enabled && m.method === "oauth")) {
      loadProxyOAuthClients(currentProxy.id);
      loadProxyOAuthRefreshTokens(currentProxy.id);
    }
  }
}

function renderProxyList() {
  const rows = $("proxy-list");
  const empty = $("proxy-empty");
  const summary = $("proxy-summary-text");
  if (!rows) return;
  rows.textContent = "";
  $("nav-proxy-count").textContent = String(allProxies.length);
  const runningCount = allProxies.filter((p) => p.runtime && p.runtime.running).length;
  summary.textContent = `${allProxies.length} prox${allProxies.length === 1 ? "y" : "ies"} · ${runningCount} running`;
  empty.hidden = allProxies.length > 0;

  for (const px of allProxies) {
    const isRunning = Boolean(px.runtime && px.runtime.running);
    const status = (px.runtime && px.runtime.status) || "stopped";
    const row = document.createElement("div");
    row.className = "ws-row";

    const cMain = document.createElement("div");
    cMain.className = "ws-row-main";
    const dot = document.createElement("span");
    dot.className = statusDotClass(status);
    const titles = document.createElement("div");
    titles.className = "ws-row-titles";
    const nameEl = document.createElement("div");
    nameEl.className = "ws-row-name";
    nameEl.textContent = px.title;
    const sub = document.createElement("div");
    sub.className = "ws-row-sub";
    const slugCode = document.createElement("code");
    slugCode.textContent = px.slug;
    const enabledAuth = (px.auth_methods || []).filter((m) => m.enabled).map((m) => m.method);
    const authBadge = document.createElement("span");
    authBadge.className = "badge badge-slate";
    authBadge.textContent = enabledAuth.length ? enabledAuth.join("+") : "passthrough";
    sub.append(slugCode, authBadge);
    if (px.tunnel && px.tunnel.hostname) {
      const tunBadge = document.createElement("span");
      tunBadge.className = px.tunnel.runtime_status === "running" ? "badge badge-emerald" : "badge badge-slate";
      tunBadge.textContent = px.tunnel.hostname;
      sub.append(tunBadge);
    }
    titles.append(nameEl, sub);
    cMain.append(dot, titles);

    const cEp = document.createElement("div");
    cEp.className = "ws-row-col";
    cEp.append(makeIcon("terminal"));
    const epCode = document.createElement("code");
    epCode.textContent = (px.endpoints && px.endpoints.local) || `${px.host}:auto`;
    cEp.append(epCode);

    const cTarget = document.createElement("div");
    cTarget.className = "ws-row-col";
    cTarget.append(makeIcon("plug"));
    const tgtCode = document.createElement("code");
    tgtCode.textContent = px.target_url || "(target not set)";
    cTarget.append(tgtCode);

    const cAct = document.createElement("div");
    cAct.className = "ws-row-actions";

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = isRunning
      ? "btn btn-danger-soft btn-sm btn-fixed-sm"
      : "btn btn-emerald btn-sm btn-fixed-sm";
    toggleBtn.append(makeIcon(isRunning ? "stop" : "play"));
    const tTxt = document.createElement("span");
    tTxt.textContent = isRunning ? "Stop" : "Listen";
    toggleBtn.append(tTxt);
    toggleBtn.addEventListener("click", async () => {
      await doProxyAction(px.id, isRunning ? "stop" : "start");
    });

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-secondary btn-sm";
    openBtn.append(makeIcon("sliders"));
    const oTxt = document.createElement("span");
    oTxt.textContent = "Open";
    openBtn.append(oTxt);
    openBtn.addEventListener("click", () => openProxy(px.id));

    const newTab = document.createElement("a");
    newTab.className = "btn btn-ghost btn-icon-sm";
    newTab.href = `#proxy/${encodeURIComponent(px.id)}`;
    newTab.target = "_blank";
    newTab.rel = "noopener";
    newTab.title = "Open proxy in a new tab";
    newTab.append(makeIcon("external"));

    cAct.append(toggleBtn, openBtn, newTab);
    row.append(cMain, cEp, cTarget, cAct);
    rows.appendChild(row);
  }
}

async function loadProxyHub() {
  const res = await api.get("/api/v1/proxies");
  if (!res.ok || !res.data) return;
  allProxies = res.data.proxies || [];
  renderProxyList();
  if (selectedProxyId && currentPage === "proxy-detail") {
    const found = allProxies.find((p) => p.id === selectedProxyId);
    if (found) renderProxyDetail(found);
  }
}

async function doProxyAction(proxyId, action, body) {
  const res = await api.post(`/api/v1/proxies/${encodeURIComponent(proxyId)}/actions/${action}`, body, api.csrf);
  toast(res.ok ? `Proxy ${action} succeeded` : errMsg(res.data, `Failed to ${action} proxy`), res.ok);
  await loadProxyHub();
  if (selectedProxyId === proxyId) {
    await openProxy(proxyId, activeProxyTab, false);
  }
}

async function openProxy(id, tab = "listener", updateHash = true) {
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(id)}`);
  if (!res.ok || !res.data || !res.data.proxy) {
    toast(errMsg(res.data, "Proxy not found"), false);
    navigate("proxy-hub");
    await loadProxyHub();
    return;
  }
  selectedProxyId = id;
  currentProxy = res.data.proxy;
  navigate("proxy-detail", false);
  if (updateHash) setHash(`#proxy/${encodeURIComponent(id)}`);
  renderProxyDetail(currentProxy);
  switchProxyTab(tab);
}

function renderProxyDetail(px) {
  currentProxy = px;
  const status = (px.runtime && px.runtime.status) || "stopped";
  const isRunning = Boolean(px.runtime && px.runtime.running);

  $("px-crumb-name").textContent = px.title;
  $("px-open-new-tab").href = `#proxy/${encodeURIComponent(px.id)}`;
  $("px-detail-dot").className = statusDotClass(status);
  $("px-detail-title").textContent = px.title;
  const badge = $("px-detail-status-badge");
  badge.className = statusBadgeClass(status);
  badge.textContent = status;
  $("px-detail-id").textContent = px.id;
  const localEp = (px.endpoints && px.endpoints.local) || `${px.host}:auto`;
  $("px-detail-endpoint").textContent = localEp;
  $("px-detail-target").textContent = px.target_url || "(target not set)";

  const pubWrap = $("px-detail-pub-wrap");
  if (px.endpoints && px.endpoints.public) {
    pubWrap.hidden = false;
    $("px-detail-pub").textContent = px.endpoints.public;
  } else {
    pubWrap.hidden = true;
  }

  $("px-btn-start").hidden = isRunning;
  $("px-btn-restart").hidden = !isRunning;
  $("px-btn-stop").hidden = !isRunning;

  // Tab 1: Listener
  const lf = $("px-listener-form");
  lf.title.value = px.title || "";
  lf.description.value = px.description || "";
  lf.host.value = px.host || "127.0.0.1";
  lf.preferred_port.value = px.preferred_port != null ? String(px.preferred_port) : "";
  lf.auto_start.checked = Boolean(px.auto_start);
  lf.enabled.checked = Boolean(px.enabled);
  $("px-listener-endpoint-box").textContent = localEp;

  // Tab 2: Hostname, Tunnel & CORS
  const tf = $("px-tunnel-form");
  const tun = px.tunnel || {};
  tf.provider.value = tun.provider || "none";
  tf.hostname.value = tun.hostname || "";
  tf.tunnel_id.value = tun.tunnel_id || "";
  tf.tunnel_token.value = "";
  tf.tunnel_token.placeholder = tun.has_token ? "Token stored (leave blank to keep)" : "Paste Cloudflare tunnel token";
  tf.clear_tunnel_token.checked = false;
  tf.confirm_target_handles_auth.checked = Boolean(px.confirm_target_handles_auth);
  const prov = tf.provider.value;
  $("px-tunnel-guard-warn").hidden = prov === "none" || Boolean(px.allows_public_tunnel);
  if (prov === "none") {
    $("px-tunnel-status-line").textContent = "Tunnel: disabled (local only)";
  } else if (prov === "external") {
    $("px-tunnel-status-line").textContent = `External routing: ${tun.runtime_status || "pending"} · DNS: ${tun.dns_status || "unknown"}${tun.last_error ? ` · ${tun.last_error}` : ""}`;
  } else {
    $("px-tunnel-status-line").textContent = `Tunnel: ${tun.runtime_status || "stopped"} · DNS: ${tun.dns_status || "unknown"}${tun.last_error ? ` · Error: ${tun.last_error}` : ""}`;
  }
  const dnsAct = tun.dns_status === "active";
  const dnsLabel = tun.dns_status && tun.dns_status !== "unknown" ? tun.dns_status : "Not checked yet";
  for (const dnsEl of [$("px-custom-probe-dns"), $("px-cf-probe-dns")]) {
    if (!dnsEl) continue;
    dnsEl.className = dnsAct ? "badge badge-emerald" : (tun.dns_status === "pending" ? "badge badge-amber" : "badge badge-slate");
    dnsEl.textContent = dnsLabel;
  }
  for (const hcEl of [$("px-custom-probe-health"), $("px-cf-probe-health")]) {
    if (!hcEl) continue;
    hcEl.className = "badge badge-slate";
    hcEl.textContent = tun.hostname ? "Not checked yet" : "Hostname not set";
  }
  const cfHcNote = $("px-cf-health-note");
  if (cfHcNote) {
    cfHcNote.textContent = tun.hostname
      ? ""
      : "Enter a Public Hostname above and click Save Tunnel to verify DNS resolution & /health.";
  }
  syncProxyTunnelProviderUI(prov, activeProxyTab === "network");

  const cf = $("px-cors-form");
  const cors = px.cors || { mode: "auto" };
  cf.mode.value = cors.mode || "auto";
  cf.origins.value = Array.isArray(cors.origins) ? cors.origins.join("\n") : "";

  // Upstream Target (in Tab 1)
  const tgf = $("px-target-form");
  tgf.target_url.value = px.target_url || "";
  tgf.timeout_ms.value = String(px.timeout_ms || 30000);
  tgf.allow_localhost_target.checked = Boolean(px.allow_localhost_target);
  const pathWrap = $("px-test-path-wrap");
  if (pathWrap) pathWrap.hidden = true;
  const pathInput = $("px-test-path-input");
  if (pathInput) pathInput.value = "";
  const testRes = $("px-test-result");
  if (testRes) testRes.textContent = "";

  // Tab 3: Security & Headers (Multi-Auth)
  renderProxyHeaders(px);
  const methods = Array.isArray(px.auth_methods) && px.auth_methods.length
    ? px.auth_methods
    : [{ method: "passthrough", applies_to: "all", enabled: true }];
  currentProxyAuthMethods = methods.map((m) => ({
    method: m.method,
    applies_to: m.applies_to || "all",
    enabled: Boolean(m.enabled),
  }));

  const of = $("px-oauth-form");
  const oauth = px.oauth || null;
  if (of) {
    of.issuer.value = oauth ? (oauth.issuer || "") : "";
    of.client_id.value = oauth ? (oauth.client_id || "") : "";
    of.audience.value = oauth ? (oauth.audience || "") : "";
    of.resource.value = oauth ? (oauth.resource || "") : "";
    of.access_token_ttl_days.value = (oauth && oauth.access_token_ttl_secs)
      ? String(Math.max(1, Math.round(oauth.access_token_ttl_secs / 86400)))
      : "";
  }
  renderProxyAuthMethods();

  // Tab 4: Danger placeholder
  $("px-delete-form").confirm_slug.placeholder = px.slug;
}

function syncProxyCustomRoutingUI() {
  const originEl = $("px-custom-origin-target");
  if (originEl && currentProxy) {
    const rt = currentProxy.runtime || {};
    const port = rt.actual_port || currentProxy.preferred_port || "auto";
    originEl.textContent = `http://${currentProxy.host || "127.0.0.1"}:${port}`;
  }
  const tun = (currentProxy && currentProxy.tunnel) || {};
  const savedExternalHost = tun.provider === "external" && Boolean(tun.hostname);
  const recheckBtn = $("px-btn-probe-custom");
  if (recheckBtn) recheckBtn.hidden = !savedExternalHost;

  const noteEl = $("px-custom-probe-note");
  if (noteEl && !savedExternalHost) {
    noteEl.textContent =
      "Enter a Public Hostname above and click Save Tunnel, then configure Nginx, Caddy, or Traefik to forward traffic to the local origin above.";
  }

  const statusLine = $("px-tunnel-status-line");
  if (statusLine) {
    if (savedExternalHost) {
      statusLine.textContent = `External routing: ${tun.runtime_status || "pending"} · DNS: ${tun.dns_status || "unknown"}${tun.last_error ? ` · ${tun.last_error}` : ""}`;
    } else {
      statusLine.textContent = "External routing: managed by your reverse proxy (Nginx / Caddy). Click Save Tunnel after entering Public Hostname.";
    }
  }
}

function renderProxyTunnelVerify(v) {
  if (!v) return;
  const isExt = $("px-tunnel-form").provider.value === "external";
  const isCf = $("px-tunnel-form").provider.value === "cloudflare";
  const dnsActive = v.dns_status === "active";

  proxyPublicHealthy = dnsActive && v.health_status === "healthy";
  proxyOAuthHealthStatus = v.health_status || "unreachable";
  proxyOAuthHealthDetail = v.health_detail || "";

  const prefix = isExt
    ? `External routing: ${dnsActive && v.reachable !== false ? "running" : (dnsActive ? "degraded" : "pending")} · `
    : "";
  $("px-tunnel-status-line").textContent = `${prefix}DNS: ${v.dns_status} · Health: ${v.health_status} (${v.health_detail})`;

  const ips = Array.isArray(v.resolved_ips) && v.resolved_ips.length ? ` (${v.resolved_ips[0]})` : "";
  for (const dnsBadge of [$("px-custom-probe-dns"), $("px-cf-probe-dns")]) {
    if (!dnsBadge) continue;
    dnsBadge.className = dnsActive ? "badge badge-emerald" : "badge badge-amber";
    dnsBadge.textContent = `${v.dns_status || "pending"}${ips}`;
  }

  for (const hcBadge of [$("px-custom-probe-health"), $("px-cf-probe-health")]) {
    if (!hcBadge) continue;
    if (v.health_status === "healthy") {
      hcBadge.className = "badge badge-emerald";
      hcBadge.textContent = v.health_detail || "Healthy";
    } else if (v.health_status === "origin_unreachable") {
      hcBadge.className = "badge badge-amber";
      hcBadge.textContent = "Origin not responding yet";
    } else if (v.health_status === "dns_pending" || v.health_status === "skipped") {
      hcBadge.className = "badge badge-slate";
      hcBadge.textContent = "Waiting for DNS";
    } else {
      hcBadge.className = "badge badge-rose";
      hcBadge.textContent = v.health_detail || "Unreachable";
    }
  }

  const customNoteEl = $("px-custom-probe-note");
  if (customNoteEl && isExt) {
    customNoteEl.textContent = v.health_detail || "Configure Nginx, Caddy, or Traefik to forward your public hostname to the local origin above.";
  }
  const cfHcNoteEl = $("px-cf-health-note");
  if (cfHcNoteEl && isCf) {
    cfHcNoteEl.textContent = v.health_detail || "";
  }
}

async function verifyProxyTunnel(silent = false) {
  if (!currentProxy) return;
  for (const hcBadge of [$("px-custom-probe-health"), $("px-cf-probe-health")]) {
    if (hcBadge && !silent) {
      hcBadge.className = "badge badge-slate";
      hcBadge.textContent = "Checking...";
    }
  }
  const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/verify`, {}, api.csrf);
  if (res.ok && res.data && res.data.verify) {
    const v = res.data.verify;
    renderProxyTunnelVerify(v);
    if (!silent) {
      toast(`DNS ${v.dns_status}, Health ${v.health_status}`, v.reachable !== false);
    }
  } else if (!silent) {
    toast(errMsg(res.data, "Tunnel verify failed"), false);
  }
}

function syncProxyTunnelProviderUI(provider, runProbe = true) {
  const isCf = provider === "cloudflare";
  const isExternal = provider === "external";
  const isNone = provider === "none";
  const probeBox = $("px-cf-probe-box");
  const customBox = $("px-custom-routing-box");
  const credWrap = $("px-tunnel-cf-credentials-wrap");
  const hostField = $("px-tunnel-hostname-field");
  const confirmWrap = $("px-tunnel-confirm-auth-wrap");
  const guardWarn = $("px-tunnel-guard-warn");
  const startBtn = $("px-btn-tunnel-start");
  const stopBtn = $("px-btn-tunnel-stop");
  const verifyBtn = $("px-btn-tunnel-verify");
  if (!probeBox || !credWrap) return;

  const skipVerify = skipNextProxyTunnelAutoVerify;
  skipNextProxyTunnelAutoVerify = false;

  if (hostField) hostField.hidden = isNone;
  if (confirmWrap) confirmWrap.hidden = isNone;
  if (guardWarn) {
    guardWarn.hidden = isNone || Boolean(currentProxy && currentProxy.allows_public_tunnel);
  }
  probeBox.hidden = !isCf;
  if (customBox) customBox.hidden = !isExternal;
  credWrap.hidden = true;
  startBtn.hidden = true;
  stopBtn.hidden = true;
  if (verifyBtn) verifyBtn.hidden = isNone;

  const tun = (currentProxy && currentProxy.tunnel) || {};
  if (isCf) {
    if (runProbe) {
      probeProxyCloudflared();
      if (!skipVerify && tun.provider === "cloudflare" && tun.hostname) {
        verifyProxyTunnel(true);
      }
    }
  } else if (isExternal) {
    syncProxyCustomRoutingUI();
    if (runProbe && !skipVerify && tun.provider === "external" && tun.hostname) {
      verifyProxyTunnel(true);
    }
  } else {
    const statusLine = $("px-tunnel-status-line");
    if (statusLine) statusLine.textContent = "Tunnel: disabled (local only)";
  }
}

async function probeProxyCloudflared() {
  const binEl = $("px-cf-probe-bin");
  const procEl = $("px-cf-probe-proc");
  const svcEl = $("px-cf-probe-svc");
  const noteEl = $("px-cf-probe-note");
  const credWrap = $("px-tunnel-cf-credentials-wrap");
  const startBtn = $("px-btn-tunnel-start");
  const stopBtn = $("px-btn-tunnel-stop");
  if (!binEl || !procEl || !svcEl || !noteEl) return;

  binEl.className = "badge badge-slate";
  binEl.textContent = "Checking...";
  procEl.className = "badge badge-slate";
  procEl.textContent = "Checking...";
  svcEl.className = "badge badge-slate";
  svcEl.textContent = "Checking...";
  noteEl.textContent = "";

  const res = await api.get("/api/v1/tunnel/cloudflared/status");
  if (!res.ok || !res.data || !res.data.data) {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Check failed";
    procEl.textContent = "-";
    svcEl.textContent = "-";
    if ($("px-tunnel-form").provider.value === "cloudflare") {
      credWrap.hidden = false;
      startBtn.hidden = false;
      stopBtn.hidden = false;
    }
    return;
  }
  const p = res.data.data;

  if (p.installed) {
    binEl.className = "badge badge-emerald";
    const ver = p.version ? p.version.replace(/^cloudflared\s+version\s+/i, "") : "installed";
    binEl.textContent = ver;
  } else {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Not found";
  }

  const externalRunning = Boolean(p.service_running || p.cli_running);

  if (p.any_running) {
    procEl.className = "badge badge-emerald";
    const sources = [];
    if (p.service_running) sources.push("service");
    if (p.cli_running) sources.push("CLI");
    if (Array.isArray(p.processes) && p.processes.some((x) => x.source === "mcp_studio")) {
      sources.push("MCP Studio");
    }
    const ports = Array.isArray(p.listening_ports) && p.listening_ports.length
      ? ` · listen :${p.listening_ports.join(", :")}`
      : "";
    procEl.textContent = `Running (${sources.join(" + ") || "active"})${ports}`;
  } else {
    procEl.className = "badge badge-amber";
    procEl.textContent = "Not running";
  }

  const svc = p.startup_service || {};
  if (svc.configured) {
    svcEl.className = svc.enabled || svc.active ? "badge badge-emerald" : "badge badge-amber";
    const modeTxt = svc.run_mode ? ` · ${svc.run_mode}` : "";
    svcEl.textContent = `${svc.manager || "service"} (${svc.enabled ? "enabled" : "disabled"}${modeTxt})`;
  } else {
    svcEl.className = "badge badge-slate";
    svcEl.textContent = "Not set";
  }

  if ($("px-tunnel-form").provider.value !== "cloudflare") {
    return;
  }

  if (externalRunning) {
    credWrap.hidden = true;
    startBtn.hidden = true;
    stopBtn.hidden = true;
    noteEl.textContent =
      "cloudflared is managed outside MCP Studio (service/CLI). Token input and Start/Stop controls are hidden automatically.";

    if (currentProxy) {
      const tun = currentProxy.tunnel || {};
      const listenerRunning = Boolean(currentProxy.runtime && currentProxy.runtime.running);
      const allowsPublic = Boolean(currentProxy.allows_public_tunnel);
      let rtStatus = "running";
      let detail = "";
      if (!allowsPublic) {
        rtStatus = "degraded";
        detail = " · requires Edge Auth or passthrough confirmation";
      } else if (!listenerRunning) {
        rtStatus = "degraded";
        detail = " · waiting for proxy listener to start";
      }
      $("px-tunnel-status-line").textContent =
        `Tunnel: ${rtStatus} (external cloudflared) · DNS: ${tun.dns_status || "unknown"}${detail}`;
    }
  } else {
    credWrap.hidden = false;
    startBtn.hidden = false;
    stopBtn.hidden = false;
    noteEl.textContent = p.installed
      ? "cloudflared is not running outside the system. Enter your Cloudflare Tunnel Token, click Save Tunnel, then click Start Tunnel."
      : "The cloudflared binary was not found in PATH. Install cloudflared or switch to Custom Routing.";
  }
}

function renderProxyHeaders(px) {
  const plainList = $("px-plain-headers-list");
  plainList.textContent = "";
  const plainEntries = Object.entries(px.forwarded_headers || {});
  if (!plainEntries.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No plain forwarded headers configured.";
    plainList.appendChild(li);
  } else {
    for (const [k, v] of plainEntries) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";
      const nameEl = document.createElement("strong");
      nameEl.textContent = k;
      const valEl = document.createElement("code");
      valEl.className = "muted xs";
      valEl.textContent = v;
      main.append(nameEl, valEl);
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-ghost btn-sm";
      delBtn.textContent = "Remove";
      delBtn.addEventListener("click", async () => {
        const next = { ...(px.forwarded_headers || {}) };
        delete next[k];
        const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(px.id)}`, { forwarded_headers: next }, api.csrf);
        toast(res.ok ? `Removed header ${k}` : errMsg(res.data, "Failed to update headers"), res.ok);
        if (res.ok && res.data.proxy) renderProxyDetail(res.data.proxy);
      });
      li.append(main, delBtn);
      plainList.appendChild(li);
    }
  }

  const secList = $("px-secret-headers-list");
  secList.textContent = "";
  const secNames = px.secret_headers || [];
  if (!secNames.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No encrypted secret headers stored.";
    secList.appendChild(li);
  } else {
    for (const name of secNames) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";
      const nameEl = document.createElement("strong");
      nameEl.textContent = name;
      const maskEl = document.createElement("code");
      maskEl.className = "muted xs";
      maskEl.textContent = "•••••••• (AEAD encrypted)";
      main.append(nameEl, maskEl);
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-soft btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(px.id)}`, { delete_secret_headers: [name] }, api.csrf);
        toast(res.ok ? `Deleted secret header ${name}` : errMsg(res.data, "Failed to delete secret header"), res.ok);
        if (res.ok && res.data.proxy) renderProxyDetail(res.data.proxy);
      });
      li.append(main, delBtn);
      secList.appendChild(li);
    }
  }
}

function proxyDedicatedHostname(px) {
  if (!px || !px.has_dedicated_hostname) return "";
  const tun = px.tunnel || {};
  if (!tun.provider || tun.provider === "none") return "";
  return (tun.hostname || "").trim().toLowerCase();
}

function renderProxyAuthMethods() {
  const list = $("px-auth-methods-list");
  if (!list) return;
  list.textContent = "";

  const host = proxyDedicatedHostname(currentProxy);
  const oauthHint = $("px-auth-oauth-hint");
  if (oauthHint) oauthHint.hidden = Boolean(host);

  if (!currentProxyAuthMethods.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No auth methods configured. Add at least one method below.";
    list.appendChild(li);
  } else {
    currentProxyAuthMethods.forEach((m, idx) => {
      const li = document.createElement("li");
      li.className = "item-row";

      const main = document.createElement("div");
      main.className = "item-row-main";
      const title = document.createElement("strong");
      title.textContent = m.method === "oauth"
        ? "OAuth 2.1 / OIDC"
        : m.method === "bearer"
          ? "Bearer Token (mcs_*)"
          : "Passthrough";
      const sub = document.createElement("span");
      sub.className = "muted xs";
      sub.textContent = m.method === "oauth"
        ? "Built-in OAuth 2.1 + DCR or external OIDC JWT verification (no MCP scopes)"
        : m.method === "bearer"
          ? "Verify proxy mcs_* token at edge and strip before forwarding"
          : "Forward client Authorization header directly to upstream";
      main.append(title, sub);

      const acts = document.createElement("div");
      acts.className = "item-row-actions";

      const sel = document.createElement("select");
      sel.setAttribute("aria-label", `Applies To for ${m.method}`);
      for (const [val, lbl] of [
        ["all", "All (Local + Public)"],
        ["public_only", "Public Only"],
        ["local_only", "Local Only"],
      ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = lbl;
        sel.appendChild(opt);
      }
      sel.value = m.applies_to || "all";
      sel.addEventListener("change", () => {
        currentProxyAuthMethods[idx].applies_to = sel.value;
      });

      const chkWrap = document.createElement("label");
      chkWrap.className = "checkbox-row";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(m.enabled);
      chk.addEventListener("change", () => {
        currentProxyAuthMethods[idx].enabled = chk.checked;
        syncProxyAuthPanels();
      });
      const chkTxt = document.createElement("span");
      chkTxt.textContent = "Enabled";
      chkWrap.append(chk, chkTxt);

      const remBtn = document.createElement("button");
      remBtn.type = "button";
      remBtn.className = "btn btn-ghost btn-sm";
      remBtn.textContent = "Remove";
      remBtn.disabled = currentProxyAuthMethods.length <= 1;
      remBtn.addEventListener("click", () => {
        currentProxyAuthMethods.splice(idx, 1);
        renderProxyAuthMethods();
      });

      acts.append(sel, chkWrap, remBtn);
      li.append(main, acts);
      list.appendChild(li);
    });
  }

  syncProxyAuthPanels();
}

function syncProxyAuthPanels() {
  const hasOAuth = currentProxyAuthMethods.some((m) => m.enabled && m.method === "oauth");
  const hasBearer = currentProxyAuthMethods.some((m) => m.enabled && m.method === "bearer");

  const oauthPanel = $("px-sec-panel-oauth");
  if (oauthPanel) oauthPanel.hidden = !hasOAuth;

  const bearerPanel = $("px-sec-panel-bearer");
  if (bearerPanel) bearerPanel.hidden = !hasBearer;

  const host = proxyDedicatedHostname(currentProxy);
  const missingBox = $("px-oauth-missing-host-box");
  const resolvedBox = $("px-oauth-resolved-box");
  if (missingBox) missingBox.hidden = Boolean(host);
  if (resolvedBox) resolvedBox.hidden = !host;

  const oauth = (currentProxy && currentProxy.oauth) || null;
  const autoBase = host ? `https://${host}` : "";
  const customIssuer = oauth && oauth.issuer ? oauth.issuer.trim().replace(/\/$/, "") : "";
  const isCustomExternal = Boolean(customIssuer && autoBase && customIssuer !== autoBase && customIssuer !== `${autoBase}/mcp`);
  const effectiveIssuer = customIssuer || autoBase;

  const modeBadge = $("px-oauth-mode-badge");
  if (modeBadge) {
    modeBadge.className = isCustomExternal ? "badge badge-indigo" : "badge badge-emerald";
    modeBadge.textContent = isCustomExternal ? "External OIDC" : "Built-in OAuth 2.1";
  }

  const issEl = $("px-oauth-resolved-issuer");
  const asEl = $("px-oauth-resolved-as");
  const prmEl = $("px-oauth-resolved-prm");
  if (issEl) issEl.textContent = effectiveIssuer || "-";
  if (asEl) asEl.textContent = effectiveIssuer ? `${effectiveIssuer}/.well-known/oauth-authorization-server` : "-";
  if (prmEl) prmEl.textContent = autoBase ? `${autoBase}/.well-known/oauth-protected-resource` : "-";
}

function showProxyTokenOnce(tok) {
  const pre = $("px-token-once");
  if (!pre) return;
  pre.textContent = `Save it now (shown only once):
${tok}`;
  pre.hidden = false;
}

async function loadProxyTokens(proxyId) {
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(proxyId)}/tokens`);
  const list = $("px-tokens-list");
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const tokens = res.data.tokens || [];
  if (!tokens.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No proxy API tokens yet.";
    list.appendChild(li);
    return;
  }
  for (const t of tokens) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const pref = document.createElement("strong");
    pref.textContent = `${t.prefix}…${t.revoked_at ? " (revoked)" : ""}`;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    meta.textContent = t.expires_at ? `expires ${new Date(t.expires_at).toLocaleDateString()}` : "permanent";
    main.append(pref, meta);
    li.appendChild(main);

    if (!t.revoked_at) {
      const acts = document.createElement("div");
      acts.className = "item-row-actions";

      const rotBtn = document.createElement("button");
      rotBtn.type = "button";
      rotBtn.className = "btn btn-secondary btn-sm";
      rotBtn.textContent = "Rotate";
      rotBtn.addEventListener("click", async () => {
        const r = await api.post(`/api/v1/proxies/${encodeURIComponent(proxyId)}/tokens/${encodeURIComponent(t.id)}/rotate`, {}, api.csrf);
        if (r.ok && r.data && r.data.plaintext) {
          showProxyTokenOnce(r.data.plaintext);
          toast("Token rotated", true);
        } else {
          toast(errMsg(r.data, "Failed to rotate token"), false);
        }
        loadProxyTokens(proxyId);
      });

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-danger-soft btn-sm";
      revBtn.textContent = "Revoke";
      revBtn.addEventListener("click", async () => {
        const r = await api.del(`/api/v1/proxies/${encodeURIComponent(proxyId)}/tokens/${encodeURIComponent(t.id)}`, api.csrf);
        toast(r.ok ? "Token revoked" : errMsg(r.data, "Failed to revoke token"), r.ok);
        loadProxyTokens(proxyId);
      });

      acts.append(rotBtn, revBtn);
      li.appendChild(acts);
    }
    list.appendChild(li);
  }
}

async function loadProxyOAuthClients(proxyId) {
  const list = $("px-oauth-client-list");
  if (!list) return;
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(proxyId)}/oauth/clients`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const clients = res.data.clients || [];
  if (!clients.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No dynamic OAuth clients registered.";
    list.appendChild(li);
    return;
  }
  for (const c of clients) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = c.client_name ? `${c.client_name} (${c.client_id})` : c.client_id;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    const lastTs = c.last_used_at || c.created_at;
    meta.textContent = `${c.token_endpoint_auth_method || "none"} · ${c.last_used_at ? "used" : "created"} ${new Date(lastTs).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-soft btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/proxies/${encodeURIComponent(proxyId)}/oauth/clients/${encodeURIComponent(c.client_id)}`,
        api.csrf,
      );
      toast(r.ok ? "OAuth client deleted" : errMsg(r.data, "Failed to delete OAuth client"), r.ok);
      loadProxyOAuthClients(proxyId);
      loadProxyOAuthRefreshTokens(proxyId);
    });
    acts.appendChild(delBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadProxyOAuthRefreshTokens(proxyId) {
  const list = $("px-oauth-rt-list");
  if (!list) return;
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(proxyId)}/oauth/refresh-tokens`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const tokens = res.data.refresh_tokens || [];
  if (!tokens.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No active OAuth refresh tokens.";
    list.appendChild(li);
    return;
  }
  for (const rt of tokens) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${rt.client_id} (${String(rt.token_id || "").slice(0, 10)}…)`;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    meta.textContent = `expires ${new Date(rt.expires_at).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const revBtn = document.createElement("button");
    revBtn.type = "button";
    revBtn.className = "btn btn-danger-soft btn-sm";
    revBtn.textContent = "Revoke";
    revBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/proxies/${encodeURIComponent(proxyId)}/oauth/refresh-tokens/${encodeURIComponent(rt.token_id)}`,
        api.csrf,
      );
      toast(r.ok ? "Refresh token revoked" : errMsg(r.data, "Failed to revoke refresh token"), r.ok);
      loadProxyOAuthRefreshTokens(proxyId);
    });
    acts.appendChild(revBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadProxyTraces(proxyId) {
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(proxyId)}/requests`);
  const list = $("px-traces-list");
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const traces = res.data.requests || [];
  if (!traces.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No HTTP requests captured yet.";
    list.appendChild(li);
    return;
  }
  for (const tr of traces) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${tr.method} ${tr.path}${tr.rpc_method ? ` (${tr.rpc_method})` : ""}`;
    const meta = document.createElement("code");
    meta.className = "muted xs";
    meta.textContent = `HTTP ${tr.status} · ${tr.duration_ms}ms · req ${tr.request_body_bytes}B · resp ${tr.response_body_bytes}B`;
    main.append(title, meta);
    li.append(main);
    list.appendChild(li);
  }
}

function renderConnectionRows(listEl, items, onReload) {
  listEl.textContent = "";
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No MCP upstreams registered yet.";
    listEl.appendChild(li);
    return;
  }
  for (const c of items) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${c.name} (${c.transport})`;
    const sub = document.createElement("code");
    sub.className = "muted xs";
    sub.textContent = `${c.url} · ${c.status}`;
    main.append(title, sub);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";

    const testBtn = document.createElement("button");
    testBtn.type = "button";
    testBtn.className = "btn btn-secondary btn-sm";
    testBtn.textContent = "Test";
    testBtn.addEventListener("click", async () => {
      const r = await api.post(`/api/v1/connections/${c.id}/test`, {}, api.csrf);
      if (r.ok && r.data.data) {
        const d = r.data.data;
        toast(`${c.name}: ${d.ok ? `OK (${d.latency_ms}ms)` : (d.error || "failed")}`, Boolean(d.ok));
      } else {
        toast(errMsg(r.data, "test failed"), false);
      }
      onReload();
    });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-soft btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const r = await api.del(`/api/v1/connections/${c.id}`, api.csrf);
      toast(r.ok ? "Upstream deleted" : errMsg(r.data, "failed to delete"), r.ok);
      onReload();
    });

    acts.append(testBtn, delBtn);
    li.append(main, acts);
    listEl.appendChild(li);
  }
}

// ---------------------------------------------------------------- workspace detail window

function renderWorkspaceHero(item) {
  const rt = item.runtime || {};
  const status = rt.status || "stopped";
  const isRunning = status === "running";

  $("ws-crumb-name").textContent = item.title;
  $("ws-open-new-tab").href = `#ws/${encodeURIComponent(item.id)}`;
  $("ws-detail-dot").className = statusDotClass(status);
  $("ws-detail-title").textContent = item.title;
  $("ws-detail-id").textContent = item.id;
  const stBadge = $("ws-detail-status-badge");
  stBadge.className = statusBadgeClass(status);
  stBadge.textContent = status;

  const ep = rt.actual_port
    ? `${item.host}:${rt.actual_port}`
    : (item.preferred_port ? `${item.host}:${item.preferred_port} (not listening)` : `${item.host}:auto`);
  $("ws-detail-endpoint").textContent = ep;
  if ($("ws-detail-dir")) {
    $("ws-detail-dir").textContent = item.project_dir || "(not set)";
  }
  const sessCount = Number(item.connected_sessions) || 0;
  if ($("ws-detail-sessions")) {
    $("ws-detail-sessions").textContent = `${sessCount} session${sessCount === 1 ? "" : "s"}`;
  }
  if ($("ws-tab-sessions-count")) {
    $("ws-tab-sessions-count").textContent = String(sessCount);
    $("ws-tab-sessions-count").className = sessCount > 0 ? "badge badge-emerald" : "badge badge-slate";
  }
  $("ws-shared-badge").hidden = !item.shared_project_dir_warning;

  const pubUrl = item.tunnel && item.tunnel.public_url;
  $("ws-detail-pub-wrap").hidden = !pubUrl;
  $("ws-detail-pub").textContent = pubUrl || "";

  $("ws-btn-start").hidden = isRunning;
  $("ws-btn-restart").hidden = !isRunning;
  $("ws-btn-stop").hidden = !isRunning;
}

async function openWorkspace(id, initialTab = "listener", updateHash = true) {
  selectedWsId = id;
  const detailRes = await api.get(`/api/v1/workspaces/${id}`);
  if (!detailRes.ok) {
    toast(errMsg(detailRes.data, "Workspace not found"), false);
    navigate("workspaces");
    return;
  }
  const d = detailRes.data.data;
  const listItem = allWorkspaces.find((w) => w.id === id);
  currentWs = Object.assign({}, listItem || {}, d);

  domainResolved = false;
  publicHealthy = false;
  oauthHealthChecking = false;
  oauthHealthStatus = "skipped";
  oauthHealthDetail = "";
  renderWorkspaceHero(currentWs);
  fillGeneralForm(currentWs);
  const fallbackMode = currentWs.auth_mode || "bearer";
  currentAuthMethods = [{ method: fallbackMode, applies_to: fallbackMode === "none" ? "local_only" : "all", enabled: true }];
  savedAuthMethods = currentAuthMethods.map((m) => Object.assign({}, m));
  renderAuthMethods();
  syncAuthModeUI();
  $("ws-delete-form").confirm_slug.value = "";
  $("ws-delete-form").confirm_slug.placeholder = currentWs.slug;
  $("token-once").hidden = true;
  wsRequestTraces = [];
  selectedTraceId = null;
  wsLogEntries = [];
  syncListenUI();
  renderTraceList();
  renderTraceInspector(null);
  renderWsLogs();

  navigate("ws-detail", false);
  if (updateHash) setHash(`#ws/${encodeURIComponent(id)}`);
  switchTab(initialTab);

  selectedTicketId = null;
  knlDir = currentWs.knowledge_dir || ".knowledges";
  knlFiles = [];
  knlSelectedPath = null;
  knlCurrentContent = "";
  if (tokenScopeBuilder) tokenScopeBuilder.setValues(DEFAULT_SCOPES);
  renderTicketDetailEmpty();
  renderKnowledgeEmpty();

  await Promise.all([
    loadWorkspaceKnowledges(),
    loadAuthMethods(),
    loadPlans(),
    loadTickets(),
    loadWsSessions(),
    loadTokens(),
    loadOAuth(),
    loadHeaders(),
    loadCors(),
    loadTunnel(),
    loadWorkspaceRequests(),
    loadWorkspaceLogs(),
  ]);
}

function renderKnowledgeEmpty(msg = "Select a document on the left to inspect its contents in read-only mode.") {
  const empty = $("knl-doc-empty");
  const body = $("knl-doc-body");
  if (empty) {
    empty.hidden = false;
    const p = empty.querySelector("p");
    if (p) p.textContent = msg;
  }
  if (body) body.hidden = true;
}

function setKnowledgeViewMode(mode) {
  knlViewMode = mode === "raw" ? "raw" : "preview";
  const prevEl = $("knl-doc-preview");
  const rawEl = $("knl-doc-raw");
  const btnPrev = $("btn-knl-mode-preview");
  const btnRaw = $("btn-knl-mode-raw");
  if (prevEl) prevEl.hidden = knlViewMode !== "preview";
  if (rawEl) rawEl.hidden = knlViewMode !== "raw";
  if (btnPrev) btnPrev.className = knlViewMode === "preview" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (btnRaw) btnRaw.className = knlViewMode === "raw" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
}

function appendInlineMarkdown(parent, text) {
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let last = 0;
  let m;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index > last) {
      parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    }
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    } else if (tok.startsWith("*") && tok.endsWith("*")) {
      const em = document.createElement("em");
      em.textContent = tok.slice(1, -1);
      parent.appendChild(em);
    } else if (tok.startsWith("[")) {
      const split = tok.indexOf("](");
      const label = tok.slice(1, split);
      const href = tok.slice(split + 2, -1).trim();
      if (/^(https?:\/\/|#)/i.test(href)) {
        const a = document.createElement("a");
        a.textContent = label;
        a.href = href;
        if (/^https?:\/\//i.test(href)) {
          a.target = "_blank";
          a.rel = "noopener noreferrer";
        }
        parent.appendChild(a);
      } else {
        parent.appendChild(document.createTextNode(label));
      }
    } else {
      parent.appendChild(document.createTextNode(tok));
    }
    last = m.index + tok.length;
  }
  if (last < text.length) {
    parent.appendChild(document.createTextNode(text.slice(last)));
  }
}

function renderMarkdownSafe(container, markdown) {
  container.textContent = "";
  const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      const buf = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        buf.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      code.textContent = buf.join("\n");
      pre.appendChild(code);
      container.appendChild(pre);
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      container.appendChild(document.createElement("hr"));
      i += 1;
      continue;
    }

    // Heading
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      const h = document.createElement(`h${hMatch[1].length}`);
      appendInlineMarkdown(h, hMatch[2].trim());
      container.appendChild(h);
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const bq = document.createElement("blockquote");
      const bqLines = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        bqLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      const p = document.createElement("p");
      appendInlineMarkdown(p, bqLines.join(" "));
      bq.appendChild(p);
      container.appendChild(bq);
      continue;
    }

    // Pipe table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const parseCells = (row) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseCells(line);
      i += 2;
      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const trH = document.createElement("tr");
      for (const hCell of headers) {
        const th = document.createElement("th");
        appendInlineMarkdown(th, hCell);
        trH.appendChild(th);
      }
      thead.appendChild(trH);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== "") {
        const tr = document.createElement("tr");
        for (const cell of parseCells(lines[i])) {
          const td = document.createElement("td");
          appendInlineMarkdown(td, cell);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
        i += 1;
      }
      table.appendChild(tbody);
      container.appendChild(table);
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const ul = document.createElement("ul");
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*[-*+]\s+/, ""));
        ul.appendChild(li);
        i += 1;
      }
      container.appendChild(ul);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = document.createElement("ol");
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
        ol.appendChild(li);
        i += 1;
      }
      container.appendChild(ol);
      continue;
    }

    // Paragraph
    const pLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trim().startsWith("```") &&
      !/^(#{1,4})\s+/.test(lines[i].trim()) &&
      !lines[i].trim().startsWith(">") &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^(-{3,}|\*{3,}|_{3,})$/.test(lines[i].trim())
    ) {
      pLines.push(lines[i].trim());
      i += 1;
    }
    const p = document.createElement("p");
    appendInlineMarkdown(p, pLines.join(" "));
    container.appendChild(p);
  }
}

function renderKnowledgeFileList() {
  const listEl = $("knl-file-list");
  if (!listEl) return;
  const query = ($("knl-filter")?.value || "").trim().toLowerCase();
  listEl.textContent = "";

  const filtered = query
    ? knlFiles.filter((f) => f.toLowerCase().includes(query))
    : knlFiles;

  if (!filtered.length) {
    const p = document.createElement("p");
    p.className = "muted xs";
    p.textContent = knlFiles.length
      ? "No files match your filter."
      : `No files in ${knlDir}/ yet. Connect an AI agent to scaffold or profile this project.`;
    listEl.appendChild(p);
    return;
  }

  const dirPrefix = `${knlDir}/`;
  const groups = new Map();
  for (const full of filtered) {
    const rel = full.startsWith(dirPrefix) ? full.slice(dirPrefix.length) : full;
    const slash = rel.indexOf("/");
    const group = slash === -1 ? "root" : rel.slice(0, slash);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push({ full, label: slash === -1 ? rel : rel.slice(slash + 1) });
  }

  const orderedKeys = Array.from(groups.keys()).sort((a, b) => {
    if (a === "root") return -1;
    if (b === "root") return 1;
    return a.localeCompare(b);
  });

  for (const groupName of orderedKeys) {
    const wrap = document.createElement("div");
    wrap.className = "knl-group";
    const heading = document.createElement("div");
    heading.className = "knl-group-title";
    heading.textContent = groupName === "root" ? `${knlDir}/` : `${knlDir}/${groupName}/`;
    wrap.appendChild(heading);

    for (const item of groups.get(groupName)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "knl-file-btn" + (item.full === knlSelectedPath ? " is-active" : "");
      btn.textContent = item.label;
      btn.title = item.full;
      btn.addEventListener("click", () => openKnowledgeFile(item.full));
      wrap.appendChild(btn);
    }
    listEl.appendChild(wrap);
  }
}

async function openKnowledgeFile(filePath) {
  if (!currentWs || !filePath) return;
  knlSelectedPath = filePath;
  renderKnowledgeFileList();

  const res = await api.get(
    `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/knowledges/file?path=${encodeURIComponent(filePath)}`,
  );
  if (!res.ok) {
    renderKnowledgeEmpty(errMsg(res.data, `Failed to read ${filePath}`));
    return;
  }
  const d = res.data?.data || {};
  knlSelectedPath = d.path || filePath;
  knlCurrentContent = String(d.content || "");

  const empty = $("knl-doc-empty");
  const body = $("knl-doc-body");
  if (empty) empty.hidden = true;
  if (body) body.hidden = false;

  const pathEl = $("knl-doc-path");
  if (pathEl) pathEl.textContent = knlSelectedPath;
  const metaEl = $("knl-doc-meta");
  if (metaEl) {
    const linesCount = knlCurrentContent ? knlCurrentContent.split("\n").length : 0;
    metaEl.textContent = `Read-only · ${d.bytes ?? knlCurrentContent.length} bytes · ${linesCount} lines`;
  }

  const rawEl = $("knl-doc-raw");
  if (rawEl) rawEl.textContent = knlCurrentContent;
  const prevEl = $("knl-doc-preview");
  if (prevEl) {
    if (knlSelectedPath.toLowerCase().endsWith(".md")) {
      renderMarkdownSafe(prevEl, knlCurrentContent);
    } else {
      prevEl.textContent = "";
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      code.textContent = knlCurrentContent;
      pre.appendChild(code);
      prevEl.appendChild(pre);
    }
  }
  setKnowledgeViewMode(knlViewMode);
  renderKnowledgeFileList();
}

async function loadWorkspaceKnowledges(preferredPath = null) {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/knowledges`);
  if (!res.ok) return;
  const d = res.data?.data || {};
  knlDir = d.knowledge_dir || currentWs.knowledge_dir || ".knowledges";
  const dirHeading = $("knl-dir-heading");
  if (dirHeading) dirHeading.textContent = `${knlDir}/`;
  const nonDotWarn = $("knl-nondot-warn");
  if (nonDotWarn) {
    const warnMsg = d.knowledge_dir_warning || knowledgeDirWarningText(knlDir);
    nonDotWarn.textContent = warnMsg || "";
    nonDotWarn.hidden = !warnMsg;
  }

  const modeBadge = $("knl-mode-badge");
  if (modeBadge) {
    const mode = d.project_mode || "greenfield";
    modeBadge.textContent = mode;
    modeBadge.className = mode === "brownfield" ? "badge badge-sky" : "badge badge-slate";
  }
  const profBadge = $("knl-profile-badge");
  if (profBadge) {
    const ok = Boolean(d.project_profile_ready);
    profBadge.textContent = ok ? "Profile: Ready" : "Profile: Missing";
    profBadge.className = ok ? "badge badge-emerald" : "badge badge-amber";
  }
  const t1Badge = $("knl-tier1-badge");
  if (t1Badge) {
    const ok = Boolean(d.tier1_ready);
    t1Badge.textContent = ok ? "Tier 1: Ready" : "Tier 1: Missing";
    t1Badge.className = ok ? "badge badge-emerald" : "badge badge-slate";
  }

  knlFiles = Array.isArray(d.files) ? d.files : [];
  renderKnowledgeFileList();

  if (!knlFiles.length) {
    knlSelectedPath = null;
    knlCurrentContent = "";
    renderKnowledgeEmpty(`No ${knlDir}/ files found in this workspace yet.`);
    return;
  }

  const defaultProfile = `${knlDir}/project-profile.md`;
  const target =
    (preferredPath && knlFiles.includes(preferredPath) ? preferredPath : null) ||
    (knlSelectedPath && knlFiles.includes(knlSelectedPath) ? knlSelectedPath : null) ||
    (knlFiles.includes(defaultProfile) ? defaultProfile : null) ||
    knlFiles[0];

  if (target) {
    await openKnowledgeFile(target);
  }
}

function normalizeKnowledgeDirPreview(raw) {
  let s = String(raw || "").trim();
  if (!s) return ".knowledges";
  while (s.startsWith("./")) s = s.slice(2);
  while (s.endsWith("/")) s = s.slice(0, -1);
  return s || ".knowledges";
}

function knowledgeDirWarningText(raw) {
  const norm = normalizeKnowledgeDirPreview(raw);
  if (!norm || norm.startsWith(".")) return "";
  const lower = norm.toLowerCase();
  if (lower === "docs" || lower.startsWith("docs/")) {
    return `Warning: "${norm}/" does not start with a dot. The "docs/" folder is commonly used for end-user and API documentation, which may collide with internal AI planning docs. Using ".knowledges" (or ".specs") is strongly recommended.`;
  }
  return `Warning: "${norm}/" does not start with a dot. You can still use it, but a dot-prefixed folder like ".knowledges" or ".specs" is recommended to keep internal AI specs separate from end-user documentation.`;
}

function updateKnowledgeDirInlineWarning(raw) {
  const box = $("ws-kdir-warn");
  if (!box) return;
  const msg = knowledgeDirWarningText(raw);
  box.textContent = msg;
  box.hidden = !msg;
}

function openKnowledgeDirWarningModal(normDir, body) {
  pendingWsEditBody = body;
  const modal = $("modal-kdir-warn");
  const msgBox = $("kdir-warn-modal-body");
  if (msgBox) {
    msgBox.textContent = knowledgeDirWarningText(normDir);
  }
  if (modal) modal.hidden = false;
}

function closeKnowledgeDirWarningModal() {
  pendingWsEditBody = null;
  const modal = $("modal-kdir-warn");
  if (modal) modal.hidden = true;
}

async function submitWorkspaceSettingsPatch(body) {
  if (!currentWs) return;
  const res = await api.patch(`/api/v1/workspaces/${currentWs.id}`, body, api.csrf);
  if (res.ok) {
    const warn = res.data?.data?.knowledge_dir_warning;
    toast(warn ? "Workspace settings saved (non-dot knowledge_dir active)" : "Workspace settings saved", true);
    await refreshWorkspaces();
    await openWorkspace(currentWs.id, "listener", false);
  } else {
    toast(errMsg(res.data, "Failed to save settings"), false);
  }
}

function fillGeneralForm(d) {
  const f = $("ws-edit-form");
  f.title.value = d.title || "";
  f.description.value = d.description || "";
  f.project_dir.value = d.project_dir || "";
  f.host.value = d.host || "127.0.0.1";
  f.preferred_port.value = d.preferred_port || "";
  f.symbol_source.value = d.symbol_source || "auto";
  if (f.knowledge_dir) {
    f.knowledge_dir.value = d.knowledge_dir || ".knowledges";
    updateKnowledgeDirInlineWarning(f.knowledge_dir.value);
  }
  if (f.ignored_paths) {
    f.ignored_paths.value = Array.isArray(d.ignored_paths) ? d.ignored_paths.join("\n") : "";
  }
  f.auto_start.checked = Boolean(d.auto_start);
}

// ---------------------------------------------------------------- workspace sub-loaders

async function loadTokens() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tokens`);
  const list = $("token-list");
  list.textContent = "";
  if (!res.ok) return;
  if (!res.data.data.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No API tokens yet.";
    list.appendChild(li);
    return;
  }
  for (const t of res.data.data) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${t.prefix}…${t.revoked_at ? " (revoked)" : ""}`;
    const sub = document.createElement("span");
    sub.className = "muted xs";
    sub.textContent = t.scopes.join(", ") || "no scopes";
    main.append(title, sub);
    li.appendChild(main);

    if (!t.revoked_at) {
      const acts = document.createElement("div");
      acts.className = "item-row-actions";

      const rot = document.createElement("button");
      rot.type = "button";
      rot.className = "btn btn-secondary btn-sm";
      rot.textContent = "Rotate";
      rot.addEventListener("click", async () => {
        const r = await api.post(`/api/v1/tokens/${t.id}/rotate`, {}, api.csrf);
        if (r.ok) { showTokenOnce(r.data.data.token); toast("Token rotated", true); }
        else toast(errMsg(r.data, "rotation failed"), false);
        loadTokens();
      });

      const rev = document.createElement("button");
      rev.type = "button";
      rev.className = "btn btn-danger-soft btn-sm";
      rev.textContent = "Revoke";
      rev.addEventListener("click", async () => {
        const r = await api.del(`/api/v1/tokens/${t.id}`, api.csrf);
        toast(r.ok ? "Token revoked" : errMsg(r.data, "failed to revoke"), r.ok);
        loadTokens();
      });

      acts.append(rot, rev);
      li.appendChild(acts);
    }
    list.appendChild(li);
  }
}

function showTokenOnce(tok) {
  const pre = $("token-once");
  pre.textContent = `Save it now (shown only once):\n${tok}`;
  pre.hidden = false;
}

function generateClientId() {
  // Follow MCP Studio's internal key rule (prefix + 16-byte / 128-bit random hex, equivalent to UUIDv4 entropy)
  const bytes = new Uint8Array(16);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `mcs_client_${hex}`;
}

function normalizeIssuerPath(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed || trimmed === "/") return "";
  const stripped = trimmed.replace(/^\/+|\/+$/g, "");
  return stripped ? `/${stripped}` : "";
}

function extractIssuerPath(issuerUrl, host) {
  const raw = (issuerUrl || "").trim();
  if (!raw) return "";
  if (host) {
    const prefix = `https://${host}`;
    if (raw === prefix) return "";
    if (raw.startsWith(`${prefix}/`)) {
      return normalizeIssuerPath(raw.slice(prefix.length));
    }
  }
  try {
    const u = new URL(raw);
    return normalizeIssuerPath(u.pathname);
  } catch {
    return "";
  }
}

function syncOAuthIssuerUI() {
  const f = $("oauth-form");
  const originEl = $("oauth-issuer-origin");
  const previewEl = $("oauth-issuer-preview");
  if (!f || !originEl || !previewEl) return;
  originEl.textContent = savedHostname ? `https://${savedHostname}` : "https://(hostname-not-set)";
  const pathPart = normalizeIssuerPath(f.issuer_path.value);
  if (!savedHostname) {
    previewEl.textContent = "Set the hostname first in the Hostname, Tunnel & CORS tab.";
  } else if (!pathPart || pathPart === "/mcp") {
    const origin = `https://${savedHostname}`;
    previewEl.textContent = `Issuer: ${origin} · Authorization endpoint: ${origin}/oauth/authorize`;
  } else {
    previewEl.textContent = `Issuer URL: https://${savedHostname}${pathPart}`;
  }
}

function normalizeScopesStr(raw) {
  return (raw || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .join(" ");
}

function isOAuthDirty() {
  const f = $("oauth-form");
  if (!f || !savedHostname) return false;
  if (!savedOAuthConfigured) return true;
  const curIssuer = `https://${savedHostname}${normalizeIssuerPath(f.issuer_path.value)}`;
  const curClientId = f.client_id.value.trim();
  const curAudience = f.audience.value.trim();
  const curTtlDays = f.access_token_ttl_days ? f.access_token_ttl_days.value.trim() : "";
  const curScopes = normalizeScopesStr(f.scopes.value);
  return (
    curIssuer !== savedOAuthIssuer ||
    curClientId !== savedOAuthClientId ||
    curAudience !== savedOAuthAudience ||
    curTtlDays !== savedOAuthTtlDays ||
    curScopes !== savedOAuthScopes
  );
}

function syncOAuthClientIdUI() {
  const f = $("oauth-form");
  const badge = $("oauth-client-id-badge");
  const regenBtn = $("btn-regen-client-id");
  const toggleBtn = $("btn-toggle-client-id");
  if (!f || !badge || !regenBtn || !toggleBtn) return;

  const canEdit = publicHealthy && !oauthHealthChecking;
  if (clientIdCustomMode) {
    f.client_id.readOnly = false;
    badge.className = "badge badge-amber";
    badge.textContent = "Custom";
    regenBtn.hidden = false;
    regenBtn.disabled = !canEdit;
    toggleBtn.textContent = "Auto";
  } else {
    f.client_id.readOnly = true;
    if (!f.client_id.value.trim()) {
      f.client_id.value = generateClientId();
    }
    badge.className = savedOAuthClientId ? "badge badge-emerald" : "badge badge-slate";
    badge.textContent = savedOAuthClientId ? "Saved" : "Auto";
    regenBtn.hidden = true;
    regenBtn.disabled = true;
    toggleBtn.textContent = "Change";
  }
}

function syncOAuthAccessUI() {
  const f = $("oauth-form");
  const hcBadge = $("oauth-hc-badge");
  const hcNote = $("oauth-hc-note");
  const recheckBtn = $("btn-oauth-recheck");
  const saveBtn = $("btn-save-oauth");
  const modeSaveBtn = $("btn-save-auth-mode");
  if (!f || !hcBadge || !hcNote || !saveBtn) return;

  const canEdit = publicHealthy && !oauthHealthChecking;

  if (oauthHealthChecking) {
    hcBadge.className = "badge badge-slate";
    hcBadge.textContent = "Checking...";
    hcNote.textContent = "Verifying DNS and the public endpoint healthcheck before unlocking the OAuth configuration...";
  } else if (publicHealthy) {
    hcBadge.className = "badge badge-emerald";
    hcBadge.textContent = oauthHealthDetail || "Healthy";
    hcNote.textContent = "The public endpoint is active & healthy. The OAuth form is ready to fill in or update.";
  } else {
    hcBadge.className = oauthHealthStatus === "origin_unreachable" ? "badge badge-amber" : "badge badge-rose";
    hcBadge.textContent = oauthHealthDetail || "Not healthy yet";
    hcNote.textContent =
      "The public healthcheck must pass (Healthy) before filling in or saving OAuth. Make sure the local listener is running and the tunnel/DNS is active.";
  }

  if (recheckBtn) recheckBtn.disabled = oauthHealthChecking || !savedHostname;

  f.issuer_path.disabled = !canEdit;
  f.client_id.disabled = !canEdit;
  f.audience.disabled = !canEdit;
  if (f.access_token_ttl_days) f.access_token_ttl_days.disabled = !canEdit;
  if (oauthScopeBuilder) oauthScopeBuilder.setDisabled(!canEdit);
  $("btn-toggle-client-id").disabled = !canEdit;
  syncOAuthClientIdUI();

  if (!canEdit) {
    saveBtn.hidden = true;
    saveBtn.disabled = true;
  } else {
    const dirty = isOAuthDirty();
    saveBtn.hidden = !dirty;
    saveBtn.disabled = !dirty;
  }

  if (modeSaveBtn) {
    const hasNewOAuth = currentAuthMethods.some((m) => m.method === "oauth" && m.enabled)
      && !savedAuthMethods.some((m) => m.method === "oauth" && m.enabled);
    modeSaveBtn.disabled = currentAuthMethods.length === 0 || (hasNewOAuth && !canEdit);
  }
}

async function loadOAuth() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/oauth`);
  const f = $("oauth-form");
  clientIdCustomMode = false;
  if (!res.ok || !res.data.data) {
    savedOAuthConfigured = false;
    savedOAuthIssuer = "";
    savedOAuthClientId = "";
    savedOAuthAudience = "mcp-studio";
    savedOAuthTtlDays = "";
    savedOAuthScopes = DEFAULT_SCOPES.join(" ");
    f.issuer_path.value = "";
    f.client_id.value = generateClientId();
    f.audience.value = savedOAuthAudience;
    if (f.access_token_ttl_days) f.access_token_ttl_days.value = "";
    if (oauthScopeBuilder) oauthScopeBuilder.setValues(DEFAULT_SCOPES);
    else f.scopes.value = savedOAuthScopes;
    syncOAuthIssuerUI();
    syncOAuthAccessUI();
    loadWsOAuthClients();
    loadWsOAuthRefreshTokens();
    return;
  }
  const c = res.data.data;
  savedOAuthConfigured = true;
  savedOAuthIssuer = (c.issuer || "").trim();
  savedOAuthClientId = (c.client_id || "").trim();
  savedOAuthAudience = (c.audience || "mcp-studio").trim();
  savedOAuthTtlDays = c.access_token_ttl_secs
    ? String(Math.max(1, Math.round(c.access_token_ttl_secs / 86400)))
    : "";
  const loadedScopes = (c.scopes && c.scopes.length ? c.scopes : DEFAULT_SCOPES)
    .map((s) => (s === "tools:write" ? "virtual:write" : s));
  savedOAuthScopes = loadedScopes.join(" ");

  f.issuer_path.value = extractIssuerPath(savedOAuthIssuer, savedHostname);
  f.client_id.value = savedOAuthClientId || generateClientId();
  f.audience.value = savedOAuthAudience;
  if (f.access_token_ttl_days) f.access_token_ttl_days.value = savedOAuthTtlDays;
  if (oauthScopeBuilder) oauthScopeBuilder.setValues(loadedScopes);
  else f.scopes.value = savedOAuthScopes;
  syncOAuthIssuerUI();
  syncOAuthAccessUI();
  loadWsOAuthClients();
  loadWsOAuthRefreshTokens();
}

async function loadWsOAuthClients() {
  const list = $("ws-oauth-client-list");
  if (!list || !currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/clients`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const clients = res.data.data || [];
  if (!clients.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No dynamic OAuth clients registered.";
    list.appendChild(li);
    return;
  }
  for (const c of clients) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = c.client_name ? `${c.client_name} (${c.client_id})` : c.client_id;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    const lastTs = c.last_used_at || c.created_at;
    meta.textContent = `${c.token_endpoint_auth_method || "none"} · ${c.last_used_at ? "used" : "created"} ${new Date(lastTs).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-soft btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/clients/${encodeURIComponent(c.client_id)}`,
        api.csrf,
      );
      toast(r.ok ? "OAuth client deleted" : errMsg(r.data, "Failed to delete OAuth client"), r.ok);
      loadWsOAuthClients();
      loadWsOAuthRefreshTokens();
    });
    acts.appendChild(delBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadWsOAuthRefreshTokens() {
  const list = $("ws-oauth-rt-list");
  if (!list || !currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/refresh-tokens`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const tokens = res.data.data || [];
  if (!tokens.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No active OAuth refresh tokens.";
    list.appendChild(li);
    return;
  }
  for (const rt of tokens) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${rt.client_id} (${String(rt.token_id || "").slice(0, 10)}…)`;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    meta.textContent = `expires ${new Date(rt.expires_at).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const revBtn = document.createElement("button");
    revBtn.type = "button";
    revBtn.className = "btn btn-danger-soft btn-sm";
    revBtn.textContent = "Revoke";
    revBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/refresh-tokens/${encodeURIComponent(rt.token_id)}`,
        api.csrf,
      );
      toast(r.ok ? "Refresh token revoked" : errMsg(r.data, "Failed to revoke refresh token"), r.ok);
      loadWsOAuthRefreshTokens();
    });
    acts.appendChild(revBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadHeaders() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/headers`);
  responseHeaders = (res.ok && res.data.data.response_headers) || {};
  renderHeaders();
}

function renderHeaders() {
  const list = $("header-list");
  list.textContent = "";
  const entries = Object.entries(responseHeaders);
  if (!entries.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No custom response headers yet.";
    list.appendChild(li);
    return;
  }
  for (const [k, v] of entries) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("code");
    main.textContent = `${k}: ${v}`;
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "btn btn-danger-soft btn-sm";
    rm.textContent = "Delete";
    rm.addEventListener("click", async () => {
      delete responseHeaders[k];
      await saveHeaders();
    });
    li.append(main, rm);
    list.appendChild(li);
  }
}

async function saveHeaders() {
  if (!currentWs) return;
  const res = await api.put(
    `/api/v1/workspaces/${currentWs.id}/headers`,
    { response_headers: responseHeaders },
    api.csrf,
  );
  if (res.ok) {
    responseHeaders = res.data.data.response_headers || {};
    toast("Header saved", true);
  } else {
    toast(errMsg(res.data, "failed to save header"), false);
  }
  renderHeaders();
}

const AUTH_METHOD_META = {
  bearer: {
    title: "Bearer API Tokens",
    desc: "Opaque mcs_* tokens scoped per agent or client.",
  },
  oauth: {
    title: "OAuth2 / OIDC Provider",
    desc: "JWT / OIDC access tokens with RFC 9728 discovery.",
  },
  none: {
    title: "No Auth (Loopback Only)",
    desc: "Unauthenticated local development access (locked to Local Only).",
  },
};

async function loadAuthMethods() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/auth`);
  if (!res.ok || !res.data?.data) return;
  const list = Array.isArray(res.data.data.auth_methods) ? res.data.data.auth_methods : [];
  if (list.length > 0) {
    currentAuthMethods = list.map((m) => ({
      method: m.method,
      applies_to: m.method === "none" ? "local_only" : (m.applies_to || "all"),
      enabled: Boolean(m.enabled),
    }));
  } else {
    const fallback = res.data.data.mode || currentWs.auth_mode || "bearer";
    currentAuthMethods = [{
      method: fallback,
      applies_to: fallback === "none" ? "local_only" : "all",
      enabled: true,
    }];
  }
  savedAuthMethods = currentAuthMethods.map((m) => Object.assign({}, m));
  renderAuthMethods();
  syncAuthModeUI();
}

function renderAuthMethods() {
  const listEl = $("auth-methods-list");
  if (!listEl) return;
  listEl.replaceChildren();

  const existing = new Set(currentAuthMethods.map((m) => m.method));
  const addSel = $("add-auth-select");
  const addBtn = $("btn-add-auth");
  if (addSel) {
    const persistedOAuth = savedAuthMethods.some((m) => m.method === "oauth");
    const allowOAuth = domainResolved || persistedOAuth;
    let firstAvailable = null;
    for (const opt of addSel.options) {
      const blocked = existing.has(opt.value) || (opt.value === "oauth" && !allowOAuth);
      opt.disabled = blocked;
      opt.hidden = existing.has(opt.value);
      if (!blocked && !firstAvailable) firstAvailable = opt.value;
    }
    if (firstAvailable && addSel.options[addSel.selectedIndex]?.disabled) {
      addSel.value = firstAvailable;
    }
    if (addBtn) addBtn.disabled = !firstAvailable;
  }

  for (let idx = 0; idx < currentAuthMethods.length; idx += 1) {
    const item = currentAuthMethods[idx];
    const meta = AUTH_METHOD_META[item.method] || { title: item.method, desc: "" };
    const li = document.createElement("li");
    li.className = "item-row";

    const info = document.createElement("div");
    const titleEl = document.createElement("strong");
    titleEl.textContent = meta.title;
    const descEl = document.createElement("div");
    descEl.className = "muted xs";
    descEl.textContent = meta.desc;
    info.appendChild(titleEl);
    info.appendChild(descEl);

    const controls = document.createElement("div");
    controls.className = "item-row-actions";

    const scopeSel = document.createElement("select");
    scopeSel.setAttribute("aria-label", `Applies To for ${meta.title}`);
    const scopeOpts = [
      ["all", "All (Local & Public)"],
      ["local_only", "Local Only"],
      ["public_only", "Public Only"],
    ];
    for (const [val, label] of scopeOpts) {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = label;
      if (item.method === "none" && val !== "local_only") {
        o.disabled = true;
      }
      scopeSel.appendChild(o);
    }
    scopeSel.value = item.method === "none" ? "local_only" : (item.applies_to || "all");
    scopeSel.disabled = item.method === "none";
    scopeSel.addEventListener("change", () => {
      currentAuthMethods[idx].applies_to = scopeSel.value;
      syncAuthModeUI();
    });

    const toggleLbl = document.createElement("label");
    toggleLbl.className = "checkbox-inline xs";
    const toggleCb = document.createElement("input");
    toggleCb.type = "checkbox";
    toggleCb.checked = Boolean(item.enabled);
    toggleCb.addEventListener("change", () => {
      currentAuthMethods[idx].enabled = toggleCb.checked;
      syncAuthModeUI();
    });
    const toggleTxt = document.createElement("span");
    toggleTxt.textContent = item.enabled ? "Enabled" : "Disabled";
    toggleCb.addEventListener("change", () => {
      toggleTxt.textContent = toggleCb.checked ? "Enabled" : "Disabled";
    });
    toggleLbl.appendChild(toggleCb);
    toggleLbl.appendChild(toggleTxt);

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn btn-ghost btn-sm";
    removeBtn.textContent = "Remove";
    removeBtn.disabled = currentAuthMethods.length <= 1;
    removeBtn.addEventListener("click", () => {
      if (currentAuthMethods.length <= 1) return;
      currentAuthMethods.splice(idx, 1);
      renderAuthMethods();
      syncAuthModeUI();
    });

    controls.appendChild(scopeSel);
    controls.appendChild(toggleLbl);
    controls.appendChild(removeBtn);

    li.appendChild(info);
    li.appendChild(controls);
    listEl.appendChild(li);
  }
}

function syncAuthModeUI() {
  const persistedOAuth = savedAuthMethods.some((m) => m.method === "oauth");
  const allowOAuth = domainResolved || persistedOAuth;
  const oauthHint = $("auth-oauth-hint");
  if (oauthHint) oauthHint.hidden = domainResolved;

  const hasBearer = currentAuthMethods.some((m) => m.method === "bearer");
  const hasOAuth = currentAuthMethods.some((m) => m.method === "oauth");
  const hasNone = currentAuthMethods.some((m) => m.method === "none");

  $("sec-panel-bearer").hidden = !hasBearer;
  $("sec-panel-oauth").hidden = !hasOAuth || !allowOAuth;
  $("sec-panel-none").hidden = !hasNone;

  if (hasOAuth && allowOAuth && savedHostname && !publicHealthy && !oauthHealthChecking) {
    runPublicHealthCheck(true);
  }
  renderAuthMethods();
  syncOAuthAccessUI();
}

function syncCustomRoutingUI() {
  const originEl = $("custom-origin-target");
  if (originEl && currentWs) {
    const rt = currentWs.runtime || {};
    const port = rt.actual_port || currentWs.preferred_port || "auto";
    originEl.textContent = `http://${currentWs.host || "127.0.0.1"}:${port}`;
  }
  const hasHost = Boolean(savedHostname);
  const recheckBtn = $("btn-probe-custom");
  if (recheckBtn) recheckBtn.hidden = !hasHost;
  $("tunnel-conn-actions").hidden = false;
  $("tunnel-start").hidden = true;
  $("tunnel-stop").hidden = true;
  const noteEl = $("custom-probe-note");
  if (noteEl && !hasHost) {
    noteEl.textContent =
      "Enter a hostname in the Hostname Settings card next to this, then click Save Hostname to run DNS resolution & healthcheck.";
  }
}

function syncTunnelProviderUI(provider, runProbe = true) {
  const isCf = provider !== "external";
  $("cf-probe-box").hidden = !isCf;
  $("custom-routing-box").hidden = isCf;

  if (isCf) {
    // Hide the token & action buttons until the probe finishes to avoid flicker
    $("tunnel-cf-token-wrap").hidden = true;
    $("tunnel-conn-actions").hidden = true;
    $("tunnel-start").hidden = false;
    $("tunnel-stop").hidden = false;
    if (runProbe) {
      probeCloudflared();
    }
  } else {
    $("tunnel-cf-token-wrap").hidden = true;
    syncCustomRoutingUI();
    if (runProbe && savedHostname) {
      runPublicHealthCheck(true);
    }
  }
}

async function probeCloudflared() {
  const binEl = $("cf-probe-bin");
  const procEl = $("cf-probe-proc");
  const svcEl = $("cf-probe-svc");
  const noteEl = $("cf-probe-note");
  binEl.className = "badge badge-slate";
  binEl.textContent = "Checking...";
  procEl.className = "badge badge-slate";
  procEl.textContent = "Checking...";
  svcEl.className = "badge badge-slate";
  svcEl.textContent = "Checking...";
  noteEl.textContent = "";

  const res = await api.get("/api/v1/tunnel/cloudflared/status");
  if (!res.ok || !res.data || !res.data.data) {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Check failed";
    procEl.textContent = "-";
    svcEl.textContent = "-";
    if ($("tunnel-conn-form").provider.value === "cloudflare") {
      $("tunnel-cf-token-wrap").hidden = false;
      $("tunnel-conn-actions").hidden = false;
    }
    return;
  }
  const p = res.data.data;

  if (p.installed) {
    binEl.className = "badge badge-emerald";
    const ver = p.version ? p.version.replace(/^cloudflared\s+version\s+/i, "") : "installed";
    binEl.textContent = ver;
  } else {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Not found";
  }

  const externalRunning = Boolean(p.service_running || p.cli_running);

  if (p.any_running) {
    procEl.className = "badge badge-emerald";
    const sources = [];
    if (p.service_running) sources.push("service");
    if (p.cli_running) sources.push("CLI");
    if (Array.isArray(p.processes) && p.processes.some((x) => x.source === "mcp_studio")) {
      sources.push("MCP Studio");
    }
    const ports = Array.isArray(p.listening_ports) && p.listening_ports.length
      ? ` · listen :${p.listening_ports.join(", :")}`
      : "";
    procEl.textContent = `Running (${sources.join(" + ") || "active"})${ports}`;
  } else {
    procEl.className = "badge badge-amber";
    procEl.textContent = "Not running";
  }

  const svc = p.startup_service || {};
  if (svc.configured) {
    svcEl.className = svc.enabled || svc.active ? "badge badge-emerald" : "badge badge-amber";
    const modeTxt = svc.run_mode ? ` · ${svc.run_mode}` : "";
    svcEl.textContent = `${svc.manager || "service"} (${svc.enabled ? "enabled" : "disabled"}${modeTxt})`;
  } else {
    svcEl.className = "badge badge-slate";
    svcEl.textContent = "Not set";
  }

  if ($("tunnel-conn-form").provider.value !== "cloudflare") {
    return;
  }

  if (externalRunning) {
    // cloudflared is managed outside MCP Studio (systemd service / CLI):
    // hide the token input & all Save Connection / Start / Stop buttons.
    $("tunnel-cf-token-wrap").hidden = true;
    $("tunnel-conn-actions").hidden = true;
    noteEl.textContent =
      "cloudflared is managed outside MCP Studio (service/CLI). The Save Connection, Start, and Stop controls are hidden automatically.";

    const wsRunning = Boolean(currentWs && currentWs.runtime && currentWs.runtime.status === "running");
    const authNone = Boolean(currentWs && currentWs.auth_mode === "none");
    let rtStatus = "running";
    let statusText = "Connected via external cloudflared (service/CLI).";
    if (authNone) {
      rtStatus = "degraded";
      statusText = "External cloudflared is active, but auth_mode is still 'none' (change it to bearer/oauth).";
    } else if (!wsRunning) {
      rtStatus = "degraded";
      statusText = "External cloudflared is active, waiting for the workspace local listener to start.";
    }
    const rtBadge = $("tunnel-rt-badge");
    rtBadge.className = statusBadgeClass(rtStatus);
    rtBadge.textContent = rtStatus;
    $("tunnel-status").textContent = statusText;

    if (currentWs && savedTunnelProvider !== "cloudflare") {
      savedTunnelProvider = "cloudflare";
      await saveTunnelConfig({ silent: true, skipReload: true });
      await refreshWorkspaces();
    }
  } else {
    // Not running outside MCP Studio -> show the token input & control buttons
    $("tunnel-cf-token-wrap").hidden = false;
    $("tunnel-conn-actions").hidden = false;
    $("tunnel-start").hidden = false;
    $("tunnel-stop").hidden = false;

    if (p.installed) {
      noteEl.textContent =
        "cloudflared is not running outside the system. Paste the TUNNEL_TOKEN from Cloudflare, then click Save Connection & Start so MCP Studio can run it.";
    } else {
      noteEl.textContent =
        "The cloudflared binary was not found in PATH. Install cloudflared or use the external provider.";
    }
  }
}

function syncCorsModeUI(mode) {
  $("cors-custom-fields").hidden = mode !== "custom";
}

async function loadCors() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/cors`);
  const f = $("cors-form");
  const c = (res.ok && res.data.data && res.data.data.cors) || { mode: "auto" };
  f.mode.value = c.mode || "auto";
  syncCorsModeUI(f.mode.value);
  f.allowed_origins.value = Array.isArray(c.allowed_origins) ? c.allowed_origins.join("\n") : "";
  f.allow_credentials.checked = Boolean(c.allow_credentials);
}

function syncHostnameSaveButton() {
  const hf = $("hostname-form");
  const btn = $("btn-save-hostname");
  const preview = $("hostname-url-preview");
  if (!hf || !btn) return;
  const currentVal = hf.hostname.value.trim().toLowerCase();
  if (preview) {
    preview.hidden = !currentVal;
    preview.textContent = currentVal ? `Public endpoint: https://${currentVal}/mcp` : "";
  }
  btn.hidden = savedHostname !== "" && currentVal === savedHostname;
}

function renderHostnameCheck(check) {
  const box = $("hostname-check-box");
  const topDnsBadge = $("tunnel-dns-badge");
  const dnsBadge = $("hc-dns-badge");
  const hcBadge = $("hc-health-badge");
  const noteEl = $("hc-detail-note");
  if (!box || !check) return;

  box.hidden = false;
  const dnsActive = check.dns_status === "active";
  if (topDnsBadge) {
    topDnsBadge.className = dnsActive ? "badge badge-emerald" : "badge badge-slate";
    topDnsBadge.textContent = `DNS: ${check.dns_status || "pending"}`;
  }
  if (dnsBadge) {
    dnsBadge.className = dnsActive ? "badge badge-emerald" : "badge badge-amber";
    const ips = Array.isArray(check.resolved_ips) && check.resolved_ips.length
      ? ` (${check.resolved_ips[0]})`
      : "";
    dnsBadge.textContent = `${check.dns_status || "pending"}${ips}`;
  }
  if (hcBadge) {
    if (check.health_status === "healthy") {
      hcBadge.className = "badge badge-emerald";
      hcBadge.textContent = check.health_detail || "Healthy";
    } else if (check.health_status === "origin_unreachable") {
      hcBadge.className = "badge badge-amber";
      hcBadge.textContent = "Origin not responding yet";
    } else if (check.health_status === "skipped") {
      hcBadge.className = "badge badge-slate";
      hcBadge.textContent = "Waiting for DNS";
    } else {
      hcBadge.className = "badge badge-rose";
      hcBadge.textContent = check.health_detail || "Unreachable";
    }
  }
  if (noteEl) {
    const parts = [];
    if (check.health_detail) parts.push(check.health_detail);
    if (!dnsActive && check.dns_instructions) parts.push(check.dns_instructions);
    noteEl.textContent = parts.join(" · ");
  }

  // Also sync to the Tunnel Connection card in Custom mode (external routing)
  const customDns = $("custom-probe-dns");
  const customHc = $("custom-probe-health");
  const customNote = $("custom-probe-note");
  if (customDns) {
    customDns.className = dnsActive ? "badge badge-emerald" : "badge badge-amber";
    const ips = Array.isArray(check.resolved_ips) && check.resolved_ips.length
      ? ` (${check.resolved_ips.join(", ")})`
      : "";
    customDns.textContent = `${check.dns_status || "pending"}${ips}`;
  }
  if (customHc) {
    if (check.health_status === "healthy") {
      customHc.className = "badge badge-emerald";
      customHc.textContent = check.health_detail || "Healthy";
    } else if (check.health_status === "origin_unreachable") {
      customHc.className = "badge badge-amber";
      customHc.textContent = "Origin not responding yet";
    } else if (check.health_status === "skipped") {
      customHc.className = "badge badge-slate";
      customHc.textContent = "Waiting for DNS";
    } else {
      customHc.className = "badge badge-rose";
      customHc.textContent = check.health_detail || "Unreachable";
    }
  }
  if (customNote) {
    const parts = [];
    if (check.health_detail) parts.push(check.health_detail);
    if (check.dns_instructions) parts.push(check.dns_instructions);
    customNote.textContent = parts.join(" · ");
  }
  if ($("tunnel-conn-form").provider.value === "external") {
    const rtBadge = $("tunnel-rt-badge");
    const statusTextEl = $("tunnel-status");
    const healthy = dnsActive && check.health_status === "healthy";
    if (rtBadge) {
      rtBadge.className = healthy ? "badge badge-emerald" : (dnsActive ? "badge badge-amber" : "badge badge-slate");
      rtBadge.textContent = healthy ? "running" : (dnsActive ? "degraded" : "pending");
    }
    if (statusTextEl) {
      statusTextEl.textContent = healthy
        ? "External routing verified (DNS active & endpoint healthy)."
        : (check.health_detail || "Waiting for DNS & public endpoint healthcheck.");
    }
  }
}

async function runPublicHealthCheck(silent = true) {
  if (!currentWs || !savedHostname) {
    publicHealthy = false;
    oauthHealthChecking = false;
    oauthHealthStatus = "skipped";
    oauthHealthDetail = "Hostname not set";
    syncOAuthAccessUI();
    return;
  }
  oauthHealthChecking = true;
  syncOAuthAccessUI();

  const hcBadge = $("hc-health-badge");
  if (hcBadge && !silent) {
    hcBadge.className = "badge badge-slate";
    hcBadge.textContent = "Checking...";
  }
  const res = await api.post(`/api/v1/workspaces/${currentWs.id}/tunnel/verify`, {}, api.csrf);
  oauthHealthChecking = false;
  if (!res.ok || !res.data || !res.data.data) {
    publicHealthy = false;
    oauthHealthStatus = "unreachable";
    oauthHealthDetail = errMsg(res.data, "Failed to check healthcheck");
    syncOAuthAccessUI();
    if (!silent) toast(oauthHealthDetail, false);
    return;
  }
  const d = res.data.data;
  renderHostnameCheck(d);
  const provider = $("tunnel-conn-form").provider.value;
  domainResolved = provider !== "none" && Boolean(savedHostname) && d.dns_status === "active";
  publicHealthy = domainResolved && d.health_status === "healthy";
  oauthHealthStatus = d.health_status || "unreachable";
  oauthHealthDetail = d.health_detail || d.dns_status || "";
  syncAuthModeUI();
  if (!silent) {
    const ok = d.health_status === "healthy";
    toast(`Healthcheck: ${d.health_detail || d.dns_status}`, ok);
  }
}

async function loadTunnel() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tunnel`);
  if (!res.ok) return;
  const d = res.data.data;
  const cf = $("tunnel-conn-form");
  const hf = $("hostname-form");
  const rawProvider = d.config.provider || "cloudflare";
  const provider = rawProvider === "external" ? "external" : "cloudflare";
  savedTunnelProvider = rawProvider;
  const hostname = (d.config.hostname || "").trim();
  const hasToken = Boolean(d.config.has_token);

  cf.provider.value = provider;
  syncTunnelProviderUI(provider, false);
  cf.token.value = "";
  cf.token.placeholder = hasToken
    ? "Token saved (enter a new one to replace)"
    : "Paste TUNNEL_TOKEN from Cloudflare";
  $("tunnel-token-label").textContent = hasToken
    ? "Tunnel Token (saved)"
    : "Tunnel Token (TUNNEL_TOKEN)";
  $("tunnel-clear-token").hidden = !hasToken;

  savedHostname = hostname.toLowerCase();
  hf.hostname.value = hostname;
  syncHostnameSaveButton();
  if (savedOAuthIssuer) {
    $("oauth-form").issuer_path.value = extractIssuerPath(savedOAuthIssuer, savedHostname);
  }
  syncOAuthIssuerUI();

  const rt = d.runtime || {};
  const rtStatus = rt.runtime_status || "stopped";
  const dnsStatus = rt.dns_status || "pending";
  const rtBadge = $("tunnel-rt-badge");
  rtBadge.className = statusBadgeClass(rtStatus);
  rtBadge.textContent = rtStatus;

  const dnsBadge = $("tunnel-dns-badge");
  dnsBadge.className = dnsStatus === "active" ? "badge badge-emerald" : "badge badge-slate";
  dnsBadge.textContent = `DNS: ${dnsStatus}`;

  $("dns-info-text").textContent = d.dns_instructions || "Just enter the public hostname; the HTTPS URL and healthcheck run automatically when saved.";
  domainResolved = provider !== "none" && Boolean(hostname) && dnsStatus === "active";
  syncAuthModeUI();
  $("tunnel-status").textContent = rt.last_error
    ? `Error: ${rt.last_error}`
    : (rtStatus === "running" ? "Public connection is active and connected to the local listener." : "Public connection is not active yet.");

  $("hostname-check-box").hidden = !hostname;
  if (hostname) {
    runPublicHealthCheck(true);
  }

  if (provider === "cloudflare") {
    await probeCloudflared();
  }
}

async function saveTunnelConfig(options = {}) {
  if (!currentWs) return false;
  const cf = $("tunnel-conn-form");
  const hf = $("hostname-form");
  let provider = cf.provider.value;
  const hostname = hf.hostname.value.trim().toLowerCase() || null;

  if (options.autoPromoteProvider && provider === "none" && hostname) {
    provider = "cloudflare";
    cf.provider.value = provider;
    syncTunnelProviderUI(provider, true);
  }

  const body = {
    provider,
    hostname,
    public_url: null,
    command: null,
  };
  if (Object.prototype.hasOwnProperty.call(options, "token")) {
    body.token = options.token;
  } else {
    const tok = cf.token.value.trim();
    if (provider === "cloudflare" && tok) {
      body.token = tok;
    }
  }
  const res = await api.put(`/api/v1/workspaces/${currentWs.id}/tunnel`, body, api.csrf);
  const check = res.data && res.data.data && res.data.data.check;
  if (!options.silent) {
    if (res.ok && check) {
      toast(`Hostname saved · ${check.health_detail || `DNS ${check.dns_status}`}`, true);
    } else {
      toast(res.ok ? (options.okMsg || "Configuration saved") : errMsg(res.data, "Failed to save configuration"), res.ok);
    }
  }
  if (res.ok) {
    savedTunnelProvider = provider;
    savedHostname = hostname || "";
    syncHostnameSaveButton();
    syncOAuthIssuerUI();
    if (check) {
      domainResolved = provider !== "none" && Boolean(savedHostname) && check.dns_status === "active";
      publicHealthy = domainResolved && check.health_status === "healthy";
      oauthHealthStatus = check.health_status || "skipped";
      oauthHealthDetail = check.health_detail || "";
      syncAuthModeUI();
    } else if (!savedHostname || provider === "none") {
      domainResolved = false;
      publicHealthy = false;
      oauthHealthStatus = "skipped";
      oauthHealthDetail = "Hostname not set";
      syncAuthModeUI();
    }
    if (check) {
      renderHostnameCheck(check);
    }
    if (!options.skipReload) {
      await Promise.all([loadTunnel(), refreshWorkspaces()]);
    }
  }
  return res.ok;
}

// ---------------------------------------------------------------- workspace live logs & HTTP request inspector

const MAX_REQUEST_TRACES = 20;
const LOG_LEVEL_RANK = { debug: 0, info: 1, warn: 2, error: 3 };

function formatBytes(n) {
  const bytes = Number(n) || 0;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function httpStatusBadgeClass(status) {
  const code = Number(status) || 0;
  if (code >= 500) return "badge badge-rose";
  if (code >= 400) return "badge badge-amber";
  if (code >= 300) return "badge badge-slate";
  if (code >= 200) return "badge badge-emerald";
  return "badge badge-slate";
}

function logLevelBadgeClass(level) {
  if (level === "error") return "badge badge-rose";
  if (level === "warn") return "badge badge-amber";
  if (level === "info") return "badge badge-emerald";
  return "badge badge-slate";
}

function syncListenUI() {
  const dot = $("ws-listen-dot");
  const status = $("ws-listen-status");
  const btn = $("btn-ws-listen-toggle");
  if (!dot || !status || !btn) return;
  dot.className = wsListening ? "dot dot-running" : "dot dot-idle";
  status.textContent = wsListening ? "Listening live" : "Paused";
  btn.textContent = "";
  const ico = document.createElement("span");
  ico.className = "ico";
  ico.appendChild(makeIcon(wsListening ? "stop" : "play"));
  const lbl = document.createElement("span");
  lbl.textContent = wsListening ? "Pause Listen" : "Listen Live";
  btn.append(ico, lbl);
}

function renderHeadersDl(dl, headers) {
  dl.textContent = "";
  const list = Array.isArray(headers) ? headers : [];
  if (list.length === 0) {
    const dt = document.createElement("dt");
    dt.textContent = "(none)";
    const dd = document.createElement("dd");
    dd.className = "muted";
    dd.textContent = "No headers";
    dl.append(dt, dd);
    return;
  }
  for (const pair of list) {
    const name = Array.isArray(pair) ? String(pair[0] ?? "") : "";
    const val = Array.isArray(pair) ? String(pair[1] ?? "") : "";
    const dt = document.createElement("dt");
    dt.textContent = name;
    const dd = document.createElement("dd");
    dd.textContent = val;
    dl.append(dt, dd);
  }
}

function renderTraceInspector(trace) {
  const empty = $("req-inspector-empty");
  const body = $("req-inspector-body");
  if (!empty || !body) return;
  if (!trace) {
    empty.hidden = false;
    body.hidden = true;
    return;
  }
  empty.hidden = true;
  body.hidden = false;

  $("insp-method").textContent = trace.method || "GET";
  $("insp-path").textContent = trace.query ? `${trace.path}?${trace.query}` : (trace.path || "/");
  const st = $("insp-status");
  st.className = httpStatusBadgeClass(trace.status);
  st.textContent = String(trace.status ?? "-");

  const rpcEl = $("insp-rpc");
  if (trace.rpc_method) {
    rpcEl.hidden = false;
    rpcEl.textContent = trace.rpc_method;
  } else {
    rpcEl.hidden = true;
    rpcEl.textContent = "";
  }
  $("insp-duration").textContent = `${trace.duration_ms ?? 0} ms`;
  $("insp-time").textContent = trace.ts_ms ? new Date(trace.ts_ms).toLocaleTimeString() : (trace.ts || "-");

  const reqHeaders = Array.isArray(trace.request_headers) ? trace.request_headers : [];
  const respHeaders = Array.isArray(trace.response_headers) ? trace.response_headers : [];
  $("insp-req-meta").textContent = `${reqHeaders.length} headers · ${formatBytes(trace.request_body_bytes)}${trace.request_body_truncated ? " (truncated)" : ""}`;
  $("insp-resp-meta").textContent = `${respHeaders.length} headers · ${formatBytes(trace.response_body_bytes)}${trace.response_body_truncated ? " (truncated)" : ""}`;

  renderHeadersDl($("insp-req-headers"), reqHeaders);
  renderHeadersDl($("insp-resp-headers"), respHeaders);

  $("insp-req-body").textContent = trace.request_body ? trace.request_body : "(empty body)";
  $("insp-resp-body").textContent = trace.response_body ? trace.response_body : "(empty body)";
}

function renderTraceList() {
  const list = $("req-trace-list");
  const count = $("req-trace-count");
  if (!list || !count) return;
  count.textContent = `${wsRequestTraces.length} / ${MAX_REQUEST_TRACES}`;
  list.textContent = "";

  if (wsRequestTraces.length === 0) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No requests captured yet. Send an MCP/OAuth request to this workspace listener.";
    list.appendChild(li);
    return;
  }

  for (const tr of wsRequestTraces) {
    const li = document.createElement("li");
    li.className = tr.id === selectedTraceId ? "trace-row is-selected" : "trace-row";

    const top = document.createElement("div");
    top.className = "trace-row-top";
    const left = document.createElement("div");
    left.className = "meta-row mt-0";
    const mBadge = document.createElement("span");
    mBadge.className = "badge badge-slate";
    mBadge.textContent = tr.method || "GET";
    const sBadge = document.createElement("span");
    sBadge.className = httpStatusBadgeClass(tr.status);
    sBadge.textContent = String(tr.status ?? "-");
    left.append(mBadge, sBadge);
    if (tr.rpc_method) {
      const rpcBadge = document.createElement("span");
      rpcBadge.className = "badge badge-slate";
      rpcBadge.textContent = tr.rpc_method;
      left.appendChild(rpcBadge);
    }
    const dur = document.createElement("span");
    dur.className = "muted xs mono";
    dur.textContent = `${tr.duration_ms ?? 0}ms`;
    top.append(left, dur);

    const pathEl = document.createElement("div");
    pathEl.className = "trace-row-path";
    pathEl.textContent = tr.query ? `${tr.path}?${tr.query}` : (tr.path || "/");

    const meta = document.createElement("div");
    meta.className = "trace-row-meta";
    const hdrCount = Array.isArray(tr.request_headers) ? tr.request_headers.length : 0;
    const info = document.createElement("span");
    info.textContent = `${hdrCount} hdrs · req ${formatBytes(tr.request_body_bytes)} · resp ${formatBytes(tr.response_body_bytes)}`;
    const ts = document.createElement("span");
    ts.className = "mono";
    ts.textContent = tr.ts_ms ? new Date(tr.ts_ms).toLocaleTimeString() : "";
    meta.append(info, ts);

    li.append(top, pathEl, meta);
    li.addEventListener("click", () => {
      selectedTraceId = tr.id;
      renderTraceList();
      renderTraceInspector(tr);
    });
    list.appendChild(li);
  }
}

function renderWsLogs() {
  const list = $("ws-log-list");
  const count = $("ws-log-count");
  if (!list || !count) return;
  const minLevel = ($("ws-log-level") && $("ws-log-level").value) || "";
  const minRank = minLevel && minLevel in LOG_LEVEL_RANK ? LOG_LEVEL_RANK[minLevel] : -1;
  const filtered = minRank >= 0
    ? wsLogEntries.filter((e) => (LOG_LEVEL_RANK[e.level] ?? 0) >= minRank)
    : wsLogEntries;
  count.textContent = String(filtered.length);
  list.textContent = "";

  if (filtered.length === 0) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No workspace logs matching filter.";
    list.appendChild(li);
    return;
  }

  for (const e of filtered) {
    const li = document.createElement("li");
    li.className = "log-row";

    const ts = document.createElement("span");
    ts.className = "muted";
    ts.textContent = e.ts_ms ? new Date(e.ts_ms).toLocaleTimeString() : (e.ts || "-");

    const lvl = document.createElement("span");
    lvl.className = logLevelBadgeClass(e.level);
    lvl.textContent = e.level || "info";

    const msgWrap = document.createElement("span");
    msgWrap.className = "log-msg";
    msgWrap.textContent = e.msg || "";

    const fields = e.fields || {};
    const parts = [];
    for (const [k, v] of Object.entries(fields)) {
      if (k === "workspace_id" || v === "" || v === null || v === undefined) continue;
      parts.push(`${k}=${v}`);
    }
    if (parts.length > 0) {
      const fSpan = document.createElement("span");
      fSpan.className = "log-fields";
      fSpan.textContent = parts.join(" ");
      msgWrap.appendChild(fSpan);
    }

    li.append(ts, lvl, msgWrap);
    list.appendChild(li);
  }
}

async function loadWorkspaceRequests() {
  if (!currentWs) return;
  const wsId = currentWs.id;
  const res = await api.get(`/api/v1/workspaces/${wsId}/requests`);
  if (!res.ok || !currentWs || currentWs.id !== wsId) return;
  wsRequestTraces = (res.data.data || []).slice(0, MAX_REQUEST_TRACES);
  const selected = wsRequestTraces.find((t) => t.id === selectedTraceId) || null;
  if (!selected) {
    selectedTraceId = wsRequestTraces.length > 0 ? wsRequestTraces[0].id : null;
  }
  renderTraceList();
  renderTraceInspector(wsRequestTraces.find((t) => t.id === selectedTraceId) || null);
}

async function loadWorkspaceLogs() {
  if (!currentWs) return;
  const wsId = currentWs.id;
  const level = ($("ws-log-level") && $("ws-log-level").value) || "";
  const qs = level ? `?level=${encodeURIComponent(level)}&limit=100` : "?limit=100";
  const res = await api.get(`/api/v1/workspaces/${wsId}/logs${qs}`);
  if (!res.ok || !currentWs || currentWs.id !== wsId) return;
  wsLogEntries = (res.data.data || []).slice(0, 200);
  renderWsLogs();
}

// ---------------------------------------------------------------- observability, sessions, settings

function renderLiveSnapshot(snap) {
  if (!snap) return;
  const m = snap.metrics || {};
  $("kpi-total").textContent = String(m.tools_total ?? 0);
  $("kpi-ok").textContent = String(m.tools_succeeded ?? 0);
  $("kpi-fail").textContent = String(m.tools_failed ?? 0);
  $("kpi-queue").textContent = String(m.queue_depth ?? 0);
}

function startPollingFallback() {
  if (pollTimer) return;
  $("live-mode").textContent = "Polling (1s)";
  $("nav-live-dot").className = "dot dot-degraded";
  let tickCount = 0;
  const tick = async () => {
    tickCount += 1;
    const res = await api.get("/healthz");
    if (res.ok && res.data) renderLiveSnapshot({ metrics: res.data.metrics });
    if (
      tickCount % 2 === 0 &&
      wsListening &&
      currentWs &&
      currentPage === "ws-detail" &&
      activeWorkspaceTab === "logs"
    ) {
      await Promise.all([loadWorkspaceRequests(), loadWorkspaceLogs()]);
    }
  };
  tick();
  pollTimer = setInterval(tick, 1000);
}

// ---------------------------------------------------------------- Scope Chip Builder (D28 / T-9.8)

function isValidCmdName(name) {
  if (!name || name.length > 64 || name === "." || name === "..") return false;
  return /^[A-Za-z0-9._-]+$/.test(name);
}

function initScopeBuilder(rootEl, hiddenInput, onChange) {
  if (!rootEl || !hiddenInput) return null;
  const chipList = rootEl.querySelector("[data-scope-chips]");
  const cmdInput = rootEl.querySelector("[data-cmd-input]");
  const cmdAddBtn = rootEl.querySelector("[data-cmd-add]");
  let selected = new Set(DEFAULT_SCOPES);
  let disabled = rootEl.classList.contains("is-disabled");

  function orderedValues() {
    const out = [];
    for (const s of OFFICIAL_SCOPES) {
      if (selected.has(s)) out.push(s);
    }
    const cmds = Array.from(selected)
      .filter((s) => s.startsWith("cmd:"))
      .sort();
    return out.concat(cmds);
  }

  function syncHidden() {
    hiddenInput.value = orderedValues().join(" ");
    if (onChange) onChange();
  }

  function render() {
    chipList.textContent = "";
    for (const scope of OFFICIAL_SCOPES) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = selected.has(scope) ? "scope-chip is-selected" : "scope-chip";
      btn.disabled = disabled;
      btn.textContent = scope;
      btn.addEventListener("click", () => {
        if (disabled) return;
        if (selected.has(scope)) selected.delete(scope);
        else selected.add(scope);
        render();
        syncHidden();
      });
      chipList.appendChild(btn);
    }
    const cmds = Array.from(selected)
      .filter((s) => s.startsWith("cmd:"))
      .sort();
    for (const scope of cmds) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scope-chip scope-chip-cmd";
      btn.disabled = disabled;
      btn.title = "Click to remove";
      btn.textContent = `${scope} ×`;
      btn.addEventListener("click", () => {
        if (disabled) return;
        selected.delete(scope);
        render();
        syncHidden();
      });
      chipList.appendChild(btn);
    }
    if (cmdInput) cmdInput.disabled = disabled;
    if (cmdAddBtn) cmdAddBtn.disabled = disabled;
    rootEl.classList.toggle("is-disabled", disabled);
  }

  function addCmd() {
    if (disabled || !cmdInput) return;
    let raw = cmdInput.value.trim();
    if (raw.startsWith("cmd:")) raw = raw.slice(4).trim();
    if (!isValidCmdName(raw)) {
      toast("Invalid command name (use letters, digits, '.', '_', '-')", false);
      return;
    }
    selected.add(`cmd:${raw}`);
    cmdInput.value = "";
    render();
    syncHidden();
  }

  if (cmdAddBtn) cmdAddBtn.addEventListener("click", addCmd);
  if (cmdInput) {
    cmdInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addCmd();
      }
    });
  }

  render();
  syncHidden();

  return {
    setValues(list) {
      selected = new Set(
        (list || [])
          .map((s) => (s === "tools:write" ? "virtual:write" : String(s).trim()))
          .filter(Boolean)
      );
      render();
      syncHidden();
    },
    getValues() {
      return orderedValues();
    },
    setDisabled(next) {
      disabled = Boolean(next);
      render();
    },
  };
}

// ---------------------------------------------------------------- Task Board Tickets (D27 / T-9.8)

function ticketStateBadgeClass(state) {
  if (state === "done") return "badge badge-emerald";
  if (state === "in_progress" || state === "claimed" || state === "review") return "badge badge-sky";
  if (state === "requested" || state === "pending" || state === "unfinished" || state === "blocked") return "badge badge-amber";
  if (state === "emergency" || state === "cancelled") return "badge badge-rose";
  return "badge badge-slate";
}

function ticketTypeBadgeClass(ticketType) {
  if (ticketType === "feature") return "badge badge-emerald";
  if (ticketType === "refactor") return "badge badge-sky";
  if (ticketType === "bugfix") return "badge badge-amber";
  if (ticketType === "cleanup") return "badge badge-rose";
  return "badge badge-slate";
}

function fileOpBadgeClass(op) {
  if (op === "create") return "badge badge-emerald";
  if (op === "delete") return "badge badge-rose";
  return "badge badge-sky";
}

function noteCategoryLabel(cat) {
  if (cat === "scope_wrong") return "Wrong Scope";
  if (cat === "rule_wrong") return "Rule Violation";
  if (cat === "early_action") return "Early Action";
  return "General";
}

function renderTicketDetailEmpty() {
  const empty = $("ticket-detail-empty");
  const body = $("ticket-detail-body");
  if (empty) empty.hidden = false;
  if (body) body.hidden = true;
}

async function loadWsSessions() {
  if (!currentWs) return;
  const list = $("ws-session-list");
  if (!list) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/sessions`);
  const sessions = (res.ok && res.data.data && res.data.data.sessions) || [];
  renderWsSessions(sessions);
}

function renderWsSessions(sessions) {
  const list = $("ws-session-list");
  if (!list) return;
  const count = sessions.length;
  if ($("ws-detail-sessions")) {
    $("ws-detail-sessions").textContent = `${count} session${count === 1 ? "" : "s"}`;
  }
  if ($("ws-tab-sessions-count")) {
    $("ws-tab-sessions-count").textContent = String(count);
    $("ws-tab-sessions-count").className = count > 0 ? "badge badge-emerald" : "badge badge-slate";
  }
  list.textContent = "";
  if (!sessions.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No connected AI sessions in this workspace.";
    list.appendChild(li);
    return;
  }
  for (const s of sessions) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";

    const top = document.createElement("div");
    top.className = "chip-group";
    if (s.alias) {
      const aliasBadge = document.createElement("span");
      aliasBadge.className = "badge badge-emerald";
      aliasBadge.textContent = s.alias;
      top.appendChild(aliasBadge);
    }
    const sidCode = document.createElement("code");
    sidCode.textContent = s.session_id;
    top.appendChild(sidCode);

    const srcBadge = document.createElement("span");
    srcBadge.className = s.session_source === "body_uuid" ? "badge badge-sky" : "badge badge-slate";
    srcBadge.textContent = s.session_source === "body_uuid" ? "body-uuid · 1h" : "mcp-header · 20m";
    top.appendChild(srcBadge);

    const delegated = Boolean(s.knowledge_write_delegated);
    const delBadge = document.createElement("span");
    delBadge.className = delegated ? "badge badge-emerald" : "badge badge-amber";
    delBadge.textContent = delegated ? "knowledge.write: Delegated" : "knowledge.write: Blocked";
    top.appendChild(delBadge);

    const ticketDelegated = Boolean(s.ticket_create_delegated);
    const ticketBadge = document.createElement("span");
    ticketBadge.className = ticketDelegated ? "badge badge-emerald" : "badge badge-amber";
    ticketBadge.textContent = ticketDelegated ? "ticket.create: Delegated" : "ticket.create: Blocked";
    top.appendChild(ticketBadge);

    const sub = document.createElement("span");
    sub.className = "muted xs";
    const agent = s.agent_id || "-";
    const ticketsTxt = `${s.active_tickets || 0} active ticket${s.active_tickets === 1 ? "" : "s"}`;
    sub.textContent = `agent: ${agent} · ${ticketsTxt} · expires ${new Date(s.expires_at).toLocaleTimeString()}`;

    main.append(top, sub);

    const actions = document.createElement("div");
    actions.className = "btn-row";

    const delegateBtn = document.createElement("button");
    delegateBtn.type = "button";
    delegateBtn.className = delegated ? "btn btn-danger-soft btn-sm" : "btn btn-emerald btn-sm";
    delegateBtn.textContent = delegated ? "Revoke knowledge.write" : "Delegate knowledge.write";
    delegateBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const nextState = !delegated;
      const res = await api.patch(
        `/api/v1/workspaces/${currentWs.id}/sessions/${encodeURIComponent(s.session_id)}/knowledge-write`,
        { delegated: nextState },
        api.csrf
      );
      if (res.ok) {
        toast(
          nextState
            ? `Delegated knowledge.write to session ${s.alias || s.session_id}`
            : `Revoked knowledge.write from session ${s.alias || s.session_id}`,
          true
        );
        await loadWsSessions();
      } else {
        toast(errMsg(res.data, "Failed to update knowledge.write delegation"), false);
      }
    });

    const ticketDelegateBtn = document.createElement("button");
    ticketDelegateBtn.type = "button";
    ticketDelegateBtn.className = ticketDelegated ? "btn btn-danger-soft btn-sm" : "btn btn-emerald btn-sm";
    ticketDelegateBtn.textContent = ticketDelegated ? "Revoke ticket.create" : "Delegate ticket.create";
    ticketDelegateBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const nextState = !ticketDelegated;
      const res = await api.patch(
        `/api/v1/workspaces/${currentWs.id}/sessions/${encodeURIComponent(s.session_id)}/ticket-create`,
        { delegated: nextState },
        api.csrf
      );
      if (res.ok) {
        toast(
          nextState
            ? `Delegated ticket.create to session ${s.alias || s.session_id}`
            : `Revoked ticket.create from session ${s.alias || s.session_id}`,
          true
        );
        await loadWsSessions();
      } else {
        toast(errMsg(res.data, "Failed to update ticket.create delegation"), false);
      }
    });

    const renameForm = document.createElement("form");
    renameForm.className = "scope-cmd-row";
    const input = document.createElement("input");
    input.type = "text";
    input.value = s.alias || "";
    input.maxLength = 48;
    input.placeholder = "Session alias (e.g. Sinta)";
    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.className = "btn btn-secondary btn-sm";
    saveBtn.textContent = "Rename";
    renameForm.append(input, saveBtn);
    renameForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!currentWs) return;
      const nextAlias = input.value.trim();
      const res = await api.patch(
        `/api/v1/workspaces/${currentWs.id}/sessions/${encodeURIComponent(s.session_id)}/alias`,
        { alias: nextAlias },
        api.csrf
      );
      if (res.ok) {
        toast(nextAlias ? `Session alias updated to "${nextAlias}"` : "Session alias cleared", true);
        await Promise.all([loadWsSessions(), loadTickets()]);
      } else {
        toast(errMsg(res.data, "Failed to rename session alias"), false);
      }
    });

    actions.append(delegateBtn, ticketDelegateBtn, renameForm);
    li.append(main, actions);
    list.appendChild(li);
  }
}


function planStatusBadgeClass(status) {
  if (status === "completed") return "badge badge-emerald";
  if (status === "promoted" || status === "ready") return "badge badge-sky";
  if (status === "cancelled") return "badge badge-rose";
  return "badge badge-amber";
}

async function loadPlans() {
  if (!currentWs) return;
  const list = $("plan-list");
  if (!list) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/plans`);
  const data = (res.ok && res.data && res.data.data) || {};
  allPlans = Array.isArray(data.plans) ? data.plans : [];
  const cb = $("ws-require-plan-approval");
  if (cb && typeof data.require_plan_approval === "boolean") {
    cb.checked = data.require_plan_approval;
  }
  renderPlanFilterOptions();
  renderPlanList();
}

function renderPlanFilterOptions() {
  const sel = $("ticket-filter-plan");
  if (!sel) return;
  const prev = sel.value || "all";
  sel.textContent = "";
  const allOpt = document.createElement("option");
  allOpt.value = "all";
  allOpt.textContent = "All Plans";
  sel.appendChild(allOpt);
  for (const p of allPlans) {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = `${p.title} (${p.status})`;
    sel.appendChild(opt);
  }
  if (prev === "all" || allPlans.some((p) => p.id === prev)) {
    sel.value = prev;
  }
}

function renderPlanList() {
  const list = $("plan-list");
  if (!list) return;
  list.textContent = "";
  if (!allPlans.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No plans created in this workspace yet. Agents can create multi-ticket sprint/milestone plans via plan.create.";
    list.appendChild(li);
    return;
  }
  for (const p of allPlans) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";

    const top = document.createElement("div");
    top.className = "chip-group";
    const title = document.createElement("strong");
    title.textContent = p.title;
    const kindBadge = document.createElement("span");
    kindBadge.className = "badge badge-slate";
    kindBadge.textContent = p.kind;
    const stBadge = document.createElement("span");
    stBadge.className = planStatusBadgeClass(p.status);
    stBadge.textContent = p.status;
    top.append(title, kindBadge, stBadge);
    if (p.approved) {
      const appBadge = document.createElement("span");
      appBadge.className = "badge badge-emerald";
      appBadge.textContent = `Approved by ${p.approved_by || "operator"}`;
      top.appendChild(appBadge);
    }

    const sub = document.createElement("span");
    sub.className = "muted xs";
    const prog = p.progress || { total: 0, done: 0 };
    const msCount = Array.isArray(p.milestones) ? p.milestones.length : 0;
    const progressTxt = prog.total > 0
      ? `${prog.done}/${prog.total} tickets done`
      : `${p.draft_ticket_count || 0} draft tickets`;
    sub.textContent = `${p.id} · ${msCount} milestone${msCount === 1 ? "" : "s"} · ${progressTxt}${p.goal ? ` · ${p.goal}` : ""}`;
    main.append(top, sub);

    const actions = document.createElement("div");
    actions.className = "btn-row";

    if (p.status === "draft" || p.status === "ready") {
      if (!p.approved) {
        const approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.className = "btn btn-emerald btn-sm";
        approveBtn.textContent = "Approve";
        approveBtn.addEventListener("click", async () => {
          if (!currentWs) return;
          const res = await api.post(
            `/api/v1/workspaces/${currentWs.id}/plans/${encodeURIComponent(p.id)}/approve`,
            {},
            api.csrf
          );
          if (res.ok) {
            toast(`Plan "${p.title}" approved`, true);
            await loadPlans();
          } else {
            toast(errMsg(res.data, "Failed to approve plan"), false);
          }
        });
        actions.appendChild(approveBtn);
      }
      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn btn-danger-soft btn-sm";
      rejectBtn.textContent = "Return to Draft";
      rejectBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const res = await api.post(
          `/api/v1/workspaces/${currentWs.id}/plans/${encodeURIComponent(p.id)}/reject`,
          { reason: "Returned to draft from Dashboard" },
          api.csrf
        );
        if (res.ok) {
          toast(`Plan "${p.title}" returned to draft`, true);
          await loadPlans();
        } else {
          toast(errMsg(res.data, "Failed to return plan to draft"), false);
        }
      });
      actions.appendChild(rejectBtn);
    } else {
      const filterBtn = document.createElement("button");
      filterBtn.type = "button";
      filterBtn.className = "btn btn-secondary btn-sm";
      filterBtn.textContent = "Filter Tickets";
      filterBtn.addEventListener("click", () => {
        const sel = $("ticket-filter-plan");
        if (sel) {
          sel.value = p.id;
          renderTicketList();
        }
      });
      actions.appendChild(filterBtn);
    }

    li.append(main, actions);
    list.appendChild(li);
  }
}

async function loadTickets() {
  if (!currentWs) return;
  const filterEl = $("ticket-filter-state");
  const st = filterEl ? filterEl.value : "all";
  const qs = st && st !== "all" ? `?state=${encodeURIComponent(st)}` : "";
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tickets${qs}`);
  allTickets = (res.ok && res.data.data && res.data.data.tickets) || [];
  renderTicketList();
  if (selectedTicketId) {
    if (allTickets.some((t) => t.id === selectedTicketId)) {
      await loadTicketDetail(selectedTicketId);
    } else {
      selectedTicketId = null;
      renderTicketDetailEmpty();
    }
  }
}

function renderTicketList() {
  const list = $("ticket-list");
  if (!list) return;
  list.textContent = "";
  if (!allTickets.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No tickets in this workspace yet.";
    list.appendChild(li);
    return;
  }
  const planFilterEl = $("ticket-filter-plan");
  const planFilter = planFilterEl ? planFilterEl.value : "all";
  const visibleTickets = planFilter && planFilter !== "all"
    ? allTickets.filter((t) => t.plan_id === planFilter)
    : allTickets;
  if (!visibleTickets.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No tickets match the selected filter.";
    list.appendChild(li);
    return;
  }
  for (const t of visibleTickets) {
    const li = document.createElement("li");
    li.className = t.id === selectedTicketId ? "item-row ticket-row is-selected" : "item-row ticket-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = t.title;
    const sub = document.createElement("span");
    sub.className = "muted xs";
    const who = t.session_alias
      ? `${t.session_alias} (${(t.mcp_session_id || "").slice(0, 8)})`
      : (t.mcp_session_id ? `session:${t.mcp_session_id.slice(0, 8)}` : (t.owner_agent ? `owner: ${t.owner_agent}` : "unassigned"));
    sub.textContent = `${t.id} · ${who} · v${t.plan_version}`;
    main.append(title, sub);

    const badges = document.createElement("div");
    badges.className = "chip-group";
    if (t.ticket_type) {
      const typeBadge = document.createElement("span");
      typeBadge.className = ticketTypeBadgeClass(t.ticket_type);
      typeBadge.textContent = t.ticket_type;
      badges.appendChild(typeBadge);
    }
    if (t.milestone) {
      const msBadge = document.createElement("span");
      msBadge.className = "badge badge-sky";
      msBadge.textContent = t.milestone;
      badges.appendChild(msBadge);
    }
    const stBadge = document.createElement("span");
    stBadge.className = ticketStateBadgeClass(t.state);
    stBadge.textContent = t.state;
    badges.appendChild(stBadge);
    if (t.pending_notes > 0) {
      const noteBadge = document.createElement("span");
      noteBadge.className = "badge badge-amber";
      noteBadge.textContent = `${t.pending_notes} note${t.pending_notes > 1 ? "s" : ""}`;
      badges.appendChild(noteBadge);
    }
    li.append(main, badges);
    li.addEventListener("click", () => selectTicket(t.id));
    list.appendChild(li);
  }
}

async function selectTicket(ticketId) {
  selectedTicketId = ticketId;
  renderTicketList();
  await loadTicketDetail(ticketId);
}

async function loadTicketDetail(ticketId) {
  if (!currentWs || !ticketId) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(ticketId)}`);
  if (!res.ok || !res.data.data) {
    renderTicketDetailEmpty();
    return;
  }
  renderTicketDetail(res.data.data);
}

function renderTicketDetail(detail) {
  const t = detail.ticket;
  $("ticket-detail-empty").hidden = true;
  $("ticket-detail-body").hidden = false;
  $("td-title").textContent = t.title;
  $("td-id").textContent = t.id;
  const typeEl = $("td-type");
  if (typeEl) {
    if (t.ticket_type) {
      typeEl.hidden = false;
      typeEl.className = ticketTypeBadgeClass(t.ticket_type);
      typeEl.textContent = t.ticket_type;
    } else {
      typeEl.hidden = true;
    }
  }
  const msEl = $("td-milestone");
  if (msEl) {
    if (t.milestone) {
      msEl.hidden = false;
      msEl.textContent = t.milestone;
    } else {
      msEl.hidden = true;
    }
  }
  const stEl = $("td-state");
  stEl.className = ticketStateBadgeClass(t.state);
  stEl.textContent = t.state;
  const pendEl = $("td-pending-reason");
  if (t.state === "pending" && t.pending_reason) {
    pendEl.hidden = false;
    pendEl.textContent = t.pending_reason;
  } else {
    pendEl.hidden = true;
  }
  $("td-owner").textContent = t.owner_agent ? `Owner: ${t.owner_agent}` : "Unassigned";
  const aliasEl = $("td-session-alias");
  if (aliasEl) {
    if (t.session_alias) {
      aliasEl.hidden = false;
      aliasEl.textContent = `Session: ${t.session_alias}`;
    } else {
      aliasEl.hidden = true;
    }
  }
  const sidEl = $("td-session-id");
  if (sidEl) {
    if (t.mcp_session_id) {
      sidEl.hidden = false;
      sidEl.textContent = t.mcp_session_id;
    } else {
      sidEl.hidden = true;
    }
  }
  $("td-plan-ver").textContent = `Plan v${t.plan_version}`;
  $("td-desc").textContent = t.description || "No description.";

  const reqPanel = $("td-request-panel");
  if (reqPanel) {
    const isReq = t.state === "requested" || t.state === "emergency" || Boolean(t.created_by_session_id) || Boolean(t.request_reason);
    reqPanel.hidden = !isReq;
    if (isReq) {
      const urgEl = $("td-req-urgency");
      const urg = t.request_urgency || "normal";
      urgEl.textContent = `urgency: ${urg}`;
      urgEl.className = urg === "emergency" ? "badge badge-rose" : "badge badge-slate";

      const cdEl = $("td-req-countdown");
      if (t.state === "requested" && t.emergency_at) {
        const remSec = Math.max(0, Math.ceil((t.emergency_at - Date.now()) / 1000));
        cdEl.hidden = false;
        cdEl.textContent = remSec > 0 ? `Escalates in ${remSec}s` : "Escalation due";
      } else {
        cdEl.hidden = true;
      }

      const creatorEl = $("td-req-creator");
      if (t.created_by_session_id) {
        const label = t.created_by_alias
          ? `${t.created_by_alias} (${t.created_by_session_id.slice(0, 8)})`
          : t.created_by_session_id;
        creatorEl.textContent = `Creator session: ${label}`;
      } else {
        creatorEl.textContent = "Creator ownership: Open to all workers";
      }

      const blockedEl = $("td-req-blocked");
      if (t.blocked_ticket_id) {
        blockedEl.hidden = false;
        blockedEl.textContent = `Blocks: ${t.blocked_ticket_id}`;
      } else {
        blockedEl.hidden = true;
      }

      $("td-req-reason").textContent = t.request_reason ? `Reason: ${t.request_reason}` : "";
      const evEl = $("td-req-evidence");
      if (t.request_evidence) {
        evEl.hidden = false;
        evEl.textContent = t.request_evidence;
      } else {
        evEl.hidden = true;
      }

      $("btn-td-approve-creator").hidden = t.state !== "requested";
      $("btn-td-approve-open").hidden = t.state !== "requested";
      $("btn-td-reject-request").hidden = t.state !== "requested";
      $("btn-td-release-ownership").hidden = !t.created_by_session_id;
    }
  }

  const scopeWrap = $("td-scope");
  scopeWrap.textContent = "";
  const files = Array.isArray(t.files) ? t.files : [];
  const scopes = Array.isArray(t.scope) ? t.scope : [];
  if (files.length) {
    for (const f of files) {
      const chip = document.createElement("span");
      chip.className = "manifest-chip";
      const opBadge = document.createElement("span");
      opBadge.className = fileOpBadgeClass(f.op);
      opBadge.textContent = String(f.op || "update").toUpperCase();
      const pathCode = document.createElement("code");
      pathCode.textContent = f.symbol ? `${f.path}#${f.symbol}` : String(f.path || "");
      chip.append(opBadge, pathCode);
      scopeWrap.appendChild(chip);
    }
  } else if (!scopes.length) {
    const s = document.createElement("span");
    s.className = "muted xs";
    s.textContent = "(empty manifest)";
    scopeWrap.appendChild(s);
  } else {
    for (const p of scopes) {
      const chip = document.createElement("code");
      chip.className = "meta-chip";
      chip.textContent = String(p);
      scopeWrap.appendChild(chip);
    }
  }

  const krefsWrap = $("td-krefs");
  const delPreview = $("td-delete-preview");
  krefsWrap.textContent = "";
  delPreview.textContent = "";
  const krefs = Array.isArray(t.knowledge_refs) ? t.knowledge_refs : [];
  if (!krefs.length) {
    const s = document.createElement("span");
    s.className = "muted xs";
    s.textContent = "None";
    krefsWrap.appendChild(s);
  } else {
    for (const k of krefs) {
      const refPath = String(k);
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "meta-chip meta-chip-btn";
      chip.textContent = refPath;
      chip.title = `Open ${refPath} in Knowledges viewer`;
      chip.addEventListener("click", () => {
        switchTab("knowledges");
        loadWorkspaceKnowledges(refPath);
      });
      krefsWrap.appendChild(chip);

      const pChip = document.createElement("code");
      pChip.className = "meta-chip";
      pChip.textContent = String(k);
      delPreview.appendChild(pChip);
    }
  }
  const histChip = document.createElement("code");
  histChip.className = "meta-chip";
  histChip.textContent = `${(currentWs && currentWs.knowledge_dir) || ".knowledges"}/ticket-history.md`;
  delPreview.appendChild(histChip);

  const locksWrap = $("td-locks");
  locksWrap.textContent = "";
  const locks = detail.locks || [];
  if (!locks.length) {
    const s = document.createElement("span");
    s.className = "muted xs";
    s.textContent = "No active locks";
    locksWrap.appendChild(s);
  } else {
    for (const l of locks) {
      const chip = document.createElement("code");
      chip.className = "meta-chip";
      chip.textContent = l.symbol ? `${l.path}#${l.symbol}` : l.path;
      locksWrap.appendChild(chip);
    }
  }

  const contractsList = $("td-contracts");
  contractsList.textContent = "";
  const contracts = detail.contracts || [];
  if (!contracts.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No symbol contracts registered.";
    contractsList.appendChild(li);
  } else {
    for (const c of contracts) {
      const li = document.createElement("li");
      li.className = "item-row";
      const left = document.createElement("div");
      left.className = "item-row-main";
      const sym = document.createElement("code");
      sym.textContent = c.symbol;
      const meta = document.createElement("span");
      meta.className = "muted xs";
      meta.textContent = `${c.kind} · v${c.version}`;
      left.append(sym, meta);
      li.appendChild(left);
      contractsList.appendChild(li);
    }
  }

  const notesList = $("td-notes");
  notesList.textContent = "";
  const notes = detail.notes || [];
  if (!notes.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No operator notes yet.";
    notesList.appendChild(li);
  } else {
    for (const n of notes) {
      const li = document.createElement("li");
      li.className = "note-item";
      const head = document.createElement("div");
      head.className = "note-item-head";
      const cat = document.createElement("span");
      cat.className = "badge badge-slate";
      cat.textContent = noteCategoryLabel(n.category);
      const ack = document.createElement("span");
      if (n.acked_at) {
        ack.className = "badge badge-emerald";
        ack.textContent = `Read by ${n.acked_by_agent || "AI"}`;
      } else {
        ack.className = "badge badge-amber";
        ack.textContent = "Pending AI";
      }
      head.append(cat, ack);
      const bodyP = document.createElement("p");
      bodyP.className = "xs";
      bodyP.textContent = n.note;
      const foot = document.createElement("span");
      foot.className = "muted xs";
      foot.textContent = `By ${n.author} · ${new Date(n.created_at).toLocaleString()}`;
      li.append(head, bodyP, foot);
      notesList.appendChild(li);
    }
  }
}

function startLiveStream() {
  if (liveSource) { liveSource.close(); liveSource = null; }
  if (typeof EventSource === "undefined") { startPollingFallback(); return; }
  $("live-mode").textContent = "SSE Live";
  $("nav-live-dot").className = "dot dot-running";
  liveSource = new EventSource("/api/v1/events", { withCredentials: true });
  const handleSseEvent = (eventName, e, handler) => {
    try {
      handler(JSON.parse(e.data));
    } catch (err) {
      console.warn("[sse] failed to process live event", {
        event: eventName,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };
  const onData = (e) => {
    handleSseEvent(e.type || "snapshot", e, (payload) => renderLiveSnapshot(payload));
  };
  liveSource.addEventListener("status", onData);
  liveSource.addEventListener("metric", onData);
  liveSource.addEventListener("ticket.note_added", (e) => {
    handleSseEvent("ticket.note_added", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadTickets();
      }
    });
  });
  const onTicketSse = (e) => {
    handleSseEvent(e.type || "ticket", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadTickets();
      }
    });
  };
  liveSource.addEventListener("ticket.requested", onTicketSse);
  liveSource.addEventListener("ticket.emergency", onTicketSse);
  liveSource.addEventListener("ticket.updated", onTicketSse);
  liveSource.addEventListener("plan.updated", (e) => {
    handleSseEvent("plan.updated", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadPlans();
      }
    });
  });
  liveSource.addEventListener("workspace.trace", (e) => {
    handleSseEvent("workspace.trace", e, (ev) => {
      if (!wsListening || !currentWs || ev.workspace_id !== currentWs.id || !ev.trace) return;
      wsRequestTraces = [ev.trace, ...wsRequestTraces.filter((t) => t.id !== ev.trace.id)].slice(
        0,
        MAX_REQUEST_TRACES
      );
      if (selectedTraceId === null || !wsRequestTraces.some((t) => t.id === selectedTraceId)) {
        selectedTraceId = ev.trace.id;
      }
      renderTraceList();
      renderTraceInspector(wsRequestTraces.find((t) => t.id === selectedTraceId) || null);
    });
  });
  liveSource.addEventListener("workspace.log", (e) => {
    handleSseEvent("workspace.log", e, (ev) => {
      if (!wsListening || !currentWs || ev.workspace_id !== currentWs.id || !ev.entry) return;
      wsLogEntries = [ev.entry, ...wsLogEntries].slice(0, 200);
      renderWsLogs();
    });
  });
  liveSource.addEventListener("workspace.session_updated", (e) => {
    handleSseEvent("workspace.session_updated", e, (ev) => {
      refreshWorkspaces();
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadWsSessions();
      }
    });
  });
  liveSource.onerror = () => {
    if (liveSource) { liveSource.close(); liveSource = null; }
    startPollingFallback();
  };
}

async function refreshAudit() {
  const res = await api.get("/api/v1/audit?limit=25");
  const list = $("audit-list");
  list.textContent = "";
  if (!res.ok) return;
  for (const a of res.data.data) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const act = document.createElement("strong");
    act.textContent = a.action;
    const sub = document.createElement("span");
    sub.className = "muted xs";
    const tgt = a.target_type ? ` → ${a.target_type}:${a.target_id || "-"}` : "";
    sub.textContent = `${a.actor_type}:${a.actor_id || "-"}${tgt}`;
    main.append(act, sub);
    const ts = document.createElement("span");
    ts.className = "muted xs mono";
    ts.textContent = new Date(a.created_at).toLocaleTimeString();
    li.append(main, ts);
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
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const id = document.createElement("code");
    id.textContent = `${s.id_hash_hex.slice(0, 14)}…`;
    const sub = document.createElement("span");
    sub.className = "muted xs";
    sub.textContent = `Expires ${new Date(s.expires_at).toLocaleString()}`;
    main.append(id, sub);
    li.appendChild(main);
    if (s.current) {
      const b = document.createElement("span");
      b.className = "badge badge-emerald";
      b.textContent = "This session";
      li.appendChild(b);
    }
    list.appendChild(li);
  }
}

async function refreshMfaStatus() {
  const badge = $("mfa-status-badge");
  if (!badge) return;
  const res = await api.get("/api/v1/account/mfa");
  if (!res.ok) return;
  const st = res.data.data;
  badge.textContent = st.enabled ? "Enabled" : "Disabled";
  badge.className = st.enabled ? "badge badge-emerald" : "badge";
  const desc = $("mfa-status-desc");
  if (desc) {
    desc.textContent = st.enabled
      ? `TOTP MFA active. Recovery codes remaining: ${st.recovery_codes_remaining}.`
      : "Protect dashboard sign-in with an RFC 6238 authenticator app.";
  }
  $("mfa-disabled-actions").hidden = st.enabled;
  $("mfa-disable-form").hidden = !st.enabled;
  if (st.enabled) {
    $("mfa-enroll-box").hidden = true;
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

// ---------------------------------------------------------------- folder picker modal

async function openFolderPicker(targetInput) {
  folderTargetInput = targetInput;
  $("modal-folder").hidden = false;
  await browseFolder(targetInput.value.trim());
}

async function browseFolder(path) {
  const qs = path ? `?path=${encodeURIComponent(path)}` : "";
  const res = await api.get(`/api/v1/fs/browse${qs}`);
  if (!res.ok) {
    if (path) { await browseFolder(""); return; }
    toast(errMsg(res.data, "failed to open directory"), false);
    return;
  }
  const d = res.data.data;
  folderCurrentPath = d.current || "";
  folderParentPath = d.parent;
  $("folder-current").textContent = folderCurrentPath || "Choose a trusted root";
  $("folder-up").disabled = folderParentPath === null || folderParentPath === undefined;
  $("btn-select-folder").disabled = !folderCurrentPath;
  $("folder-scope-badge").textContent = d.restricted ? "Trusted dir only" : "All directories";

  const list = $("folder-list");
  list.textContent = "";
  if (!d.entries.length) {
    const li = document.createElement("li");
    li.className = "folder-item is-hidden-dir";
    li.textContent = "(No subfolders)";
    list.appendChild(li);
    return;
  }
  for (const entry of d.entries) {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `folder-item ${entry.hidden ? "is-hidden-dir" : ""}`;
    btn.append(makeIcon("folder"));
    const span = document.createElement("span");
    span.textContent = entry.name;
    btn.append(span);
    btn.addEventListener("click", () => browseFolder(entry.path));
    li.appendChild(btn);
    list.appendChild(li);
  }
}

// ---------------------------------------------------------------- bindings

function bind() {
  window.addEventListener("hashchange", () => {
    if (!$("view-dashboard").hidden) applyHashRoute();
  });

  // Theme toggle (in-memory)
  $("theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    const ico = $("theme-toggle").querySelector(".ico");
    ico.textContent = "";
    ico.appendChild(makeIcon(next === "dark" ? "sun" : "moon"));
  });

  // Sidebar collapse toggle (in-memory)
  const sidebarToggle = $("sidebar-toggle");
  if (sidebarToggle) {
    sidebarToggle.addEventListener("click", () => {
      const shell = $("view-dashboard");
      const collapsed = shell.classList.toggle("is-sidebar-collapsed");
      sidebarToggle.setAttribute("aria-expanded", String(!collapsed));
      const label = collapsed ? "Expand sidebar" : "Collapse sidebar";
      sidebarToggle.title = label;
      sidebarToggle.setAttribute("aria-label", label);
    });
  }

  // Sidebar nav
  for (const btn of document.querySelectorAll("[data-nav]")) {
    btn.addEventListener("click", async () => {
      const target = btn.getAttribute("data-nav");
      navigate(target);
      if (target === "workspaces") await refreshWorkspaces();
      if (target === "proxy-hub") await loadProxyHub();
      if (target === "observability") await refreshAudit();
      if (target === "settings") await Promise.all([refreshSessions(), refreshSettings(), refreshMfaStatus()]);
    });
  }

  // Workspace tabs
  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  }

  // Global settings sub-tabs
  for (const btn of document.querySelectorAll("[data-settings-tab]")) {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-settings-tab");
      for (const b of document.querySelectorAll("[data-settings-tab]")) {
        b.classList.toggle("is-active", b.getAttribute("data-settings-tab") === target);
      }
      for (const t of ["account", "instance"]) {
        const panel = $(`settings-tab-${t}`);
        if (panel) panel.hidden = t !== target;
      }
    });
  }

  $("btn-back-ws").addEventListener("click", () => {
    selectedWsId = null;
    navigate("workspaces");
    refreshWorkspaces();
  });

  $("ws-copy-id").addEventListener("click", async () => {
    if (!currentWs) return;
    try {
      await navigator.clipboard.writeText(currentWs.id);
      toast(`Workspace ID copied: ${currentWs.id}`, true);
    } catch {
      toast("Failed to copy ID", false);
    }
  });

  // Setup & Login
  $("setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await api.post(
      "/api/v1/setup",
      {
        username: f.username.value,
        display_name: f.display_name.value,
        password: f.password.value,
      },
      undefined,
      { "X-Setup-Token": f.setup_token.value.trim() },
    );
    if (res.ok) { f.reset(); await loadDashboard(); toast("Operator account created successfully", true); }
    else $("setup-msg").textContent = errMsg(res.data, "Setup failed");
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const payload = {
      username: f.username.value,
      password: f.password.value,
    };
    const otpVal = f.otp ? f.otp.value.trim() : "";
    const rcVal = f.recovery_code ? f.recovery_code.value.trim() : "";
    if (otpVal) payload.otp = otpVal;
    if (rcVal) payload.recovery_code = rcVal;
    const res = await api.post("/api/v1/auth/login", payload);
    if (res.ok) {
      f.reset();
      if ($("login-mfa-fields")) $("login-mfa-fields").hidden = true;
      $("login-msg").textContent = "";
      await loadDashboard();
    } else if (res.data?.error?.code === "mfa_required") {
      if ($("login-mfa-fields")) {
        $("login-mfa-fields").hidden = false;
        f.otp?.focus();
      }
      $("login-msg").textContent = "Enter your 6-digit authenticator code or a recovery code.";
    } else {
      $("login-msg").textContent = errMsg(res.data, "Login failed");
    }
  });

  $("mfa-enroll-btn")?.addEventListener("click", async () => {
    const res = await api.post("/api/v1/account/mfa/enroll", {}, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to start MFA enrollment"), false);
      return;
    }
    $("mfa-secret-out").value = res.data.data.secret_base32;
    $("mfa-uri-out").value = res.data.data.otpauth_uri;
    $("mfa-enroll-box").hidden = false;
    $("mfa-recovery-box").hidden = true;
  });

  $("mfa-confirm-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await api.post("/api/v1/account/mfa/confirm", { code: f.code.value.trim() }, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Invalid verification code"), false);
      return;
    }
    f.reset();
    $("mfa-enroll-box").hidden = true;
    $("mfa-recovery-list").textContent = (res.data.data.recovery_codes || []).join("\n");
    $("mfa-recovery-box").hidden = false;
    toast("TOTP MFA enabled. Save your recovery codes now.", true);
    await refreshMfaStatus();
  });

  $("mfa-disable-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const raw = f.otp.value.trim();
    const body = { current_password: f.current_password.value };
    if (/^\d{6}$/.test(raw.replace(/[\s-]/g, ""))) body.otp = raw;
    else body.recovery_code = raw;
    const res = await api.post("/api/v1/account/mfa/disable", body, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to disable MFA"), false);
      return;
    }
    f.reset();
    $("mfa-recovery-box").hidden = true;
    toast("TOTP MFA disabled", true);
    await refreshMfaStatus();
  });

  // Account & Password
  $("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api.patch("/api/v1/account", { display_name: e.target.display_name.value }, api.csrf);
    toast(res.ok ? "Profile updated" : errMsg(res.data, "Failed to update profile"), res.ok);
  });

  // Read-only .knowledges/ viewer controls
  const btnRefreshKnl = $("btn-refresh-knowledges");
  if (btnRefreshKnl) {
    btnRefreshKnl.addEventListener("click", () => loadWorkspaceKnowledges());
  }
  const knlFilter = $("knl-filter");
  if (knlFilter) {
    knlFilter.addEventListener("input", () => renderKnowledgeFileList());
  }
  const btnKnlCopyPath = $("btn-knl-copy-path");
  if (btnKnlCopyPath) {
    btnKnlCopyPath.addEventListener("click", async () => {
      if (!knlSelectedPath) return;
      try {
        await navigator.clipboard.writeText(knlSelectedPath);
        toast(`Copied path: ${knlSelectedPath}`, true);
      } catch {
        toast("Clipboard unavailable", false);
      }
    });
  }
  const btnKnlPreview = $("btn-knl-mode-preview");
  if (btnKnlPreview) {
    btnKnlPreview.addEventListener("click", () => setKnowledgeViewMode("preview"));
  }
  const btnKnlRaw = $("btn-knl-mode-raw");
  if (btnKnlRaw) {
    btnKnlRaw.addEventListener("click", () => setKnowledgeViewMode("raw"));
  }

  $("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const res = await api.patch("/api/v1/account/password", {
      current_password: f.current_password.value,
      new_password: f.new_password.value,
    }, api.csrf);
    if (res.ok) { f.reset(); toast("Password updated; other sessions revoked", true); refreshSessions(); }
    else toast(errMsg(res.data, "Failed to update password"), false);
  });

  $("logout").addEventListener("click", async () => {
    await api.post("/api/v1/auth/logout", {}, api.csrf);
    api.csrf = "";
    showView("view-login");
  });

  $("logout-all").addEventListener("click", async () => {
    await api.post("/api/v1/auth/logout-all", {}, api.csrf);
    api.csrf = "";
    showView("view-login");
  });

  const FORBIDDEN_WORKSPACE_NAMES = new Set([
    "mcp",
    "mpc",
    "pcm",
    "mpc studio",
    "mcp studio",
    "studio mcp",
    "stio mcp",
    "mcp stio",
  ]);
  const FORBIDDEN_WORKSPACE_COMPACT = new Set(
    [...FORBIDDEN_WORKSPACE_NAMES].map((s) => s.replaceAll(" ", ""))
  );

  function validateWorkspaceName(raw) {
    const title = raw.trim();
    const spaced = title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, " ")
      .trim();
    const compact = spaced.replaceAll(" ", "");
    if (
      spaced &&
      (FORBIDDEN_WORKSPACE_NAMES.has(spaced) || FORBIDDEN_WORKSPACE_COMPACT.has(compact))
    ) {
      return "Workspace name is reserved and not allowed (mcp, mpc, pcm, mpc-studio, mcp-studio, mcp studio, studio mcp, stio mcp, mcp stio)";
    }
    if (Array.from(title).length < 5) {
      return "Workspace name must be at least 5 characters";
    }
    return null;
  }

  // Quick Create Workspace: ONLY Name + Create Button
  $("ws-quick-create").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const title = f.title.value.trim();
    const nameErr = validateWorkspaceName(title);
    if (nameErr) {
      toast(nameErr, false);
      return;
    }
    const res = await api.post("/api/v1/workspaces", { title }, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to create workspace"), false);
      return;
    }
    const created = res.data.data;
    f.reset();
    toast(`Workspace "${created.title}" created (${created.id})`, true);
    await refreshWorkspaces();
    await openWorkspace(created.id, "listener");
  });

  // Standalone MCP Proxy Hub & Detail (F25 / T-25.5)
  $("btn-open-new-proxy").addEventListener("click", () => {
    $("modal-new-proxy").hidden = false;
    $("proxy-create-form").title.focus();
  });
  const closeNewProxyModal = () => {
    $("modal-new-proxy").hidden = true;
    $("proxy-create-form").reset();
  };
  $("btn-close-new-proxy").addEventListener("click", closeNewProxyModal);
  $("btn-cancel-new-proxy").addEventListener("click", closeNewProxyModal);
  $("proxy-create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { title: f.title.value.trim() };
    if (f.target_url.value.trim()) body.target_url = f.target_url.value.trim();
    const res = await api.post("/api/v1/proxies", body, api.csrf);
    if (!res.ok || !res.data || !res.data.proxy) {
      toast(errMsg(res.data, "Failed to create proxy"), false);
      return;
    }
    const created = res.data.proxy;
    closeNewProxyModal();
    toast(`Proxy "${created.title}" created`, true);
    await loadProxyHub();
    await openProxy(created.id, "listener");
  });

  $("btn-back-proxy").addEventListener("click", async () => {
    selectedProxyId = null;
    currentProxy = null;
    navigate("proxy-hub");
    await loadProxyHub();
  });
  for (const btn of document.querySelectorAll("[data-proxy-tab]")) {
    btn.addEventListener("click", () => switchProxyTab(btn.getAttribute("data-proxy-tab")));
  }
  $("px-copy-id").addEventListener("click", async () => {
    if (!currentProxy) return;
    try {
      await navigator.clipboard.writeText(currentProxy.id);
      toast("Proxy ID copied", true);
    } catch {
      toast("Failed to copy Proxy ID", false);
    }
  });
  $("px-btn-start").addEventListener("click", () => currentProxy && doProxyAction(currentProxy.id, "start", { port_fallback: true }));
  $("px-btn-stop").addEventListener("click", () => currentProxy && doProxyAction(currentProxy.id, "stop"));
  $("px-btn-restart").addEventListener("click", () => currentProxy && doProxyAction(currentProxy.id, "restart", { port_fallback: true, keep_port: true }));

  $("px-btn-reset-port").addEventListener("click", async () => {
    if (!currentProxy) return;
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, { preferred_port: null }, api.csrf);
    toast(res.ok ? "Port reset — a new port will be locked on next Listen" : errMsg(res.data, "Failed to reset port"), res.ok);
    if (res.ok && res.data.proxy) renderProxyDetail(res.data.proxy);
  });

  $("px-listener-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const portRaw = f.preferred_port.value.trim();
    const body = {
      title: f.title.value.trim(),
      description: f.description.value.trim(),
      host: f.host.value.trim(),
      preferred_port: portRaw ? Number(portRaw) : null,
      auto_start: f.auto_start.checked,
      enabled: f.enabled.checked,
    };
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, body, api.csrf);
    toast(res.ok ? "Listener settings saved" : errMsg(res.data, "Failed to save listener settings"), res.ok);
    if (res.ok && res.data.proxy) {
      renderProxyDetail(res.data.proxy);
      loadProxyHub();
    }
  });

  $("px-tunnel-form").provider.addEventListener("change", (e) => {
    syncProxyTunnelProviderUI(e.target.value, true);
  });
  $("px-btn-probe-cf").addEventListener("click", () => {
    probeProxyCloudflared();
    const tun = (currentProxy && currentProxy.tunnel) || {};
    if (tun.provider === "cloudflare" && tun.hostname) {
      verifyProxyTunnel(false);
    }
  });

  $("px-tunnel-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const isNone = f.provider.value === "none";
    const body = {
      provider: f.provider.value,
      hostname: isNone ? null : (f.hostname.value.trim() || null),
      tunnel_id: isNone ? null : (f.tunnel_id.value.trim() || null),
      clear_tunnel_token: f.clear_tunnel_token.checked,
      confirm_target_handles_auth: isNone ? false : f.confirm_target_handles_auth.checked,
    };
    if (!isNone && f.tunnel_token.value.trim()) body.tunnel_token = f.tunnel_token.value.trim();
    const res = await api.put(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel`, body, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to save tunnel"), false);
      return;
    }
    const verify = res.data && res.data.verify;
    skipNextProxyTunnelAutoVerify = Boolean(verify);
    await openProxy(currentProxy.id, "network", false);
    if (verify) {
      renderProxyTunnelVerify(verify);
      toast(`Tunnel saved · ${verify.health_detail || `DNS ${verify.dns_status}`}`, true);
    } else {
      toast("Tunnel settings saved", true);
    }
  });
  $("px-btn-tunnel-start").addEventListener("click", async () => {
    if (!currentProxy) return;
    const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/actions/start`, {}, api.csrf);
    toast(res.ok ? "Proxy tunnel started" : errMsg(res.data, "Failed to start tunnel"), res.ok);
    if (res.ok) await openProxy(currentProxy.id, "network", false);
  });
  $("px-btn-tunnel-stop").addEventListener("click", async () => {
    if (!currentProxy) return;
    const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/actions/stop`, {}, api.csrf);
    toast(res.ok ? "Proxy tunnel stopped" : errMsg(res.data, "Failed to stop tunnel"), res.ok);
    if (res.ok) await openProxy(currentProxy.id, "network", false);
  });
  $("px-btn-tunnel-verify").addEventListener("click", () => verifyProxyTunnel(false));
  $("px-btn-probe-custom")?.addEventListener("click", () => verifyProxyTunnel(false));

  $("px-cors-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const origins = f.origins.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const res = await api.put(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/cors`, { mode: f.mode.value, origins }, api.csrf);
    toast(res.ok ? "CORS policy saved" : errMsg(res.data, "Failed to save CORS"), res.ok);
    if (res.ok) await openProxy(currentProxy.id, "network", false);
  });

  const runProxyTargetTest = async (customPath = "") => {
    if (!currentProxy) return;
    const label = customPath || "/mcp (default)";
    $("px-test-result").textContent = `Probing upstream target (${label})…`;
    const payload = customPath ? { path: customPath } : {};
    const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/test-target`, payload, api.csrf);
    if (res.ok && res.data && res.data.result) {
      const r = res.data.result;
      const pathWrap = $("px-test-path-wrap");
      const pathInput = $("px-test-path-input");
      if (r.reachable) {
        if (pathWrap) pathWrap.hidden = true;
        $("px-test-result").textContent = `OK · ${r.detail} (${r.probed_url}) · ${r.latency_ms}ms`;
        toast(`Upstream reachable (${r.tested_path})`, true);
      } else {
        if (pathWrap) pathWrap.hidden = false;
        if (pathInput) pathInput.focus();
        $("px-test-result").textContent = `FAILED · ${r.detail} (${r.probed_url}) · ${r.latency_ms}ms`;
        toast(`Target probe failed: ${r.detail}`, false);
      }
    } else {
      const msg = errMsg(res.data, "Target probe failed");
      $("px-test-result").textContent = msg;
      toast(msg, false);
    }
  };

  $("px-target-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const body = {
      target_url: f.target_url.value.trim(),
      timeout_ms: Number(f.timeout_ms.value) || 30000,
      allow_localhost_target: f.allow_localhost_target.checked,
    };
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, body, api.csrf);
    toast(res.ok ? "Target settings saved" : errMsg(res.data, "Failed to save target settings"), res.ok);
    if (res.ok && res.data.proxy) renderProxyDetail(res.data.proxy);
  });
  $("px-btn-test-target").addEventListener("click", () => runProxyTargetTest(""));
  $("px-btn-retest-path").addEventListener("click", () => {
    const customPath = $("px-test-path-input").value.trim();
    runProxyTargetTest(customPath);
  });
  $("px-test-path-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runProxyTargetTest(e.target.value.trim());
    }
  });

  $("px-plain-header-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const name = f.name.value.trim();
    const value = f.value.value.trim();
    if (!name) return;
    const next = { ...(currentProxy.forwarded_headers || {}), [name]: value };
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, { forwarded_headers: next }, api.csrf);
    toast(res.ok ? `Saved header ${name}` : errMsg(res.data, "Failed to save header"), res.ok);
    if (res.ok && res.data.proxy) {
      f.reset();
      renderProxyDetail(res.data.proxy);
    }
  });

  $("px-secret-header-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const name = f.name.value.trim();
    const value = f.value.value;
    if (!name || !value) return;
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, { set_secret_headers: { [name]: value } }, api.csrf);
    toast(res.ok ? `Encrypted secret header ${name} stored` : errMsg(res.data, "Failed to store secret header"), res.ok);
    if (res.ok && res.data.proxy) {
      f.reset();
      renderProxyDetail(res.data.proxy);
    }
  });

  $("px-auth-add-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target;
    const method = f.method.value;
    const applies_to = f.applies_to.value || "all";
    const existing = currentProxyAuthMethods.find((m) => m.method === method);
    if (existing) {
      existing.applies_to = applies_to;
      existing.enabled = true;
    } else {
      currentProxyAuthMethods.push({ method, applies_to, enabled: true });
    }
    renderProxyAuthMethods();
    if (method === "bearer" && currentProxy) {
      loadProxyTokens(currentProxy.id);
    }
  });

  $("px-btn-save-auth").addEventListener("click", async () => {
    if (!currentProxy) return;
    if (!currentProxyAuthMethods.length) {
      toast("Add at least one auth method", false);
      return;
    }
    const res = await api.put(
      `/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/auth`,
      { methods: currentProxyAuthMethods },
      api.csrf,
    );
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to save auth policy"), false);
      return;
    }
    const autoTok = res.data && res.data.default_token && res.data.default_token.plaintext;
    await openProxy(currentProxy.id, "auth", false);
    if (autoTok) {
      showProxyTokenOnce(autoTok);
      toast("Auth policy saved & default Bearer token auto-generated", true);
    } else {
      toast("Proxy auth policy saved", true);
    }
  });

  $("px-oauth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const f = e.target;
    const ttlDaysRaw = f.access_token_ttl_days ? f.access_token_ttl_days.value.trim() : "";
    const ttlDays = ttlDaysRaw ? parseInt(ttlDaysRaw, 10) : 0;
    const body = {
      issuer: f.issuer.value.trim(),
      client_id: f.client_id.value.trim() || null,
      audience: f.audience.value.trim() || null,
      resource: f.resource.value.trim() || null,
      access_token_ttl_secs: ttlDays > 0 ? ttlDays * 86400 : null,
    };
    const res = await api.put(
      `/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/oauth`,
      body,
      api.csrf,
    );
    if (res.ok) {
      toast("Proxy OAuth settings saved", true);
      await openProxy(currentProxy.id, "auth", false);
    } else {
      toast(errMsg(res.data, "Failed to save OAuth settings"), false);
    }
  });

  $("px-btn-goto-tunnel")?.addEventListener("click", () => {
    switchProxyTab("network");
    const tf = $("px-tunnel-form");
    if (tf) {
      if (tf.provider.value === "none") {
        tf.provider.value = "cloudflare";
        syncProxyTunnelProviderUI("cloudflare", true);
      }
      tf.hostname.focus();
    }
  });

  $("px-btn-copy-oauth-issuer")?.addEventListener("click", async () => {
    const val = $("px-oauth-resolved-issuer")?.textContent || "";
    if (!val || val === "-") return;
    try {
      await navigator.clipboard.writeText(val);
      toast("OAuth Issuer URL copied", true);
    } catch {
      toast("Failed to copy Issuer URL", false);
    }
  });

  $("px-btn-delete-oauth").addEventListener("click", async () => {
    if (!currentProxy) return;
    const res = await api.del(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/oauth`, api.csrf);
    toast(res.ok ? "Reset to built-in OAuth 2.1 defaults" : errMsg(res.data, "Failed to reset OAuth"), res.ok);
    if (res.ok) await openProxy(currentProxy.id, "auth", false);
  });

  $("px-token-create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const daysRaw = e.target.expires_in_days.value.trim();
    const body = daysRaw ? { expires_in_days: Number(daysRaw) } : {};
    const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tokens`, body, api.csrf);
    if (res.ok && res.data && res.data.plaintext) {
      showProxyTokenOnce(res.data.plaintext);
      e.target.reset();
      toast("New proxy token created", true);
      loadProxyTokens(currentProxy.id);
    } else {
      toast(errMsg(res.data, "Failed to create token"), false);
    }
  });



  $("px-btn-refresh-traces").addEventListener("click", () => currentProxy && loadProxyTraces(currentProxy.id));
  $("px-btn-clear-traces").addEventListener("click", async () => {
    if (!currentProxy) return;
    const res = await api.del(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/requests`, api.csrf);
    toast(res.ok ? "Traces cleared" : errMsg(res.data, "Failed to clear traces"), res.ok);
    if (res.ok) loadProxyTraces(currentProxy.id);
  });

  $("px-delete-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const typed = e.target.confirm_slug.value.trim();
    if (typed !== currentProxy.slug) {
      toast(`Type "${currentProxy.slug}" to confirm deletion`, false);
      return;
    }
    const res = await api.del(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, api.csrf);
    if (res.ok) {
      toast(`Proxy "${currentProxy.title}" deleted`, true);
      e.target.reset();
      selectedProxyId = null;
      currentProxy = null;
      navigate("proxy-hub");
      await loadProxyHub();
    } else {
      toast(errMsg(res.data, "Failed to delete proxy"), false);
    }
  });

  // Folder Picker & Reset Port
  $("btn-pick-edit-dir").addEventListener("click", () => openFolderPicker($("ws-edit-form").project_dir));
  $("btn-reset-port").addEventListener("click", async () => {
    if (!currentWs) return;
    const isRunning = Boolean(currentWs.runtime && currentWs.runtime.status === "running");
    if (isRunning) {
      openRestartModal("new");
      return;
    }
    const res = await api.patch(`/api/v1/workspaces/${currentWs.id}`, { preferred_port: null }, api.csrf);
    if (res.ok) {
      toast("Port reset — a new port will be locked on the next Listen", true);
      await refreshWorkspaces();
      await openWorkspace(currentWs.id, "listener", false);
    } else {
      toast(errMsg(res.data, "Failed to reset port"), false);
    }
  });
  const closeFolder = () => { $("modal-folder").hidden = true; };
  $("btn-close-folder").addEventListener("click", closeFolder);
  $("btn-cancel-folder").addEventListener("click", closeFolder);
  $("folder-up").addEventListener("click", () => {
    if (folderParentPath !== null && folderParentPath !== undefined) browseFolder(folderParentPath);
  });
  $("btn-select-folder").addEventListener("click", () => {
    if (folderTargetInput && folderCurrentPath) folderTargetInput.value = folderCurrentPath;
    closeFolder();
  });

  // Workspace hero Listen / Restart / Stop
  $("ws-btn-start").addEventListener("click", () => currentWs && doWorkspaceAction(currentWs.id, currentWs.slug, "start"));
  $("ws-btn-restart").addEventListener("click", () => currentWs && openRestartModal());
  $("ws-btn-stop").addEventListener("click", () => currentWs && doWorkspaceAction(currentWs.id, currentWs.slug, "stop"));

  // Restart modal bindings (strict manual SURE! verification, no paste/autocomplete)
  $("btn-close-restart").addEventListener("click", closeRestartModal);
  $("btn-cancel-restart").addEventListener("click", closeRestartModal);
  for (const radio of document.querySelectorAll('#restart-form input[name="port_policy"]')) {
    radio.addEventListener("change", updateRestartModalSummary);
  }
  $("restart-form").port_fallback.addEventListener("change", updateRestartModalSummary);

  const restartConfirmInput = $("restart-confirm-input");
  restartConfirmInput.addEventListener("paste", (e) => {
    e.preventDefault();
    toast("Type SURE! manually (paste is not allowed)", false);
  });
  restartConfirmInput.addEventListener("drop", (e) => {
    e.preventDefault();
  });
  restartConfirmInput.addEventListener("beforeinput", (e) => {
    if (
      e.inputType === "insertFromPaste" ||
      e.inputType === "insertFromDrop" ||
      e.inputType === "insertFromYank"
    ) {
      e.preventDefault();
      toast("Type SURE! manually (paste is not allowed)", false);
    }
  });
  restartConfirmInput.addEventListener("input", () => {
    $("btn-confirm-restart").disabled = restartConfirmInput.value !== "SURE!";
  });

  $("restart-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    if ($("restart-confirm-input").value !== "SURE!") {
      toast("Type SURE! exactly to confirm the restart", false);
      return;
    }
    const form = e.target;
    const policyEl = form.querySelector('input[name="port_policy"]:checked');
    const policy = policyEl ? policyEl.value : "keep";
    const payload = {
      port_fallback: form.port_fallback.checked,
      keep_port: policy === "keep",
      force_new_port: policy === "new",
    };
    const targetWs = currentWs;
    closeRestartModal();
    await doWorkspaceAction(targetWs.id, targetWs.slug, "restart", payload);
  });

  // Live warning on non-dot knowledge_dir + confirmation modal
  const wsEditForm = $("ws-edit-form");
  if (wsEditForm && wsEditForm.knowledge_dir) {
    wsEditForm.knowledge_dir.addEventListener("input", () => {
      updateKnowledgeDirInlineWarning(wsEditForm.knowledge_dir.value);
    });
  }
  const closeKdirModalBtn = $("btn-close-kdir-warn");
  if (closeKdirModalBtn) closeKdirModalBtn.addEventListener("click", closeKnowledgeDirWarningModal);
  const cancelKdirModalBtn = $("btn-cancel-kdir-warn");
  if (cancelKdirModalBtn) cancelKdirModalBtn.addEventListener("click", closeKnowledgeDirWarningModal);
  const useDefaultKdirBtn = $("btn-kdir-use-default");
  if (useDefaultKdirBtn) {
    useDefaultKdirBtn.addEventListener("click", () => {
      if (wsEditForm && wsEditForm.knowledge_dir) {
        wsEditForm.knowledge_dir.value = ".knowledges";
        updateKnowledgeDirInlineWarning(".knowledges");
      }
      closeKnowledgeDirWarningModal();
    });
  }
  const confirmKdirBtn = $("btn-confirm-kdir-warn");
  if (confirmKdirBtn) {
    confirmKdirBtn.addEventListener("click", async () => {
      const body = pendingWsEditBody;
      closeKnowledgeDirWarningModal();
      if (body) await submitWorkspaceSettingsPatch(body);
    });
  }

  // Workspace Listener & Path Edit
  $("ws-edit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const f = e.target;
    const title = f.title.value.trim();
    const nameErr = validateWorkspaceName(title);
    if (nameErr) {
      toast(nameErr, false);
      return;
    }
    const portVal = f.preferred_port.value.trim();
    const rawKdir = f.knowledge_dir ? f.knowledge_dir.value.trim() : "";
    const normKdir = normalizeKnowledgeDirPreview(rawKdir);
    const body = {
      title,
      description: f.description.value.trim(),
      project_dir: f.project_dir.value.trim(),
      host: f.host.value.trim(),
      preferred_port: portVal ? parseInt(portVal, 10) : null,
      symbol_source: f.symbol_source.value,
      knowledge_dir: f.knowledge_dir ? rawKdir : undefined,
      ignored_paths: f.ignored_paths
        ? f.ignored_paths.value.split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean)
        : undefined,
      auto_start: f.auto_start.checked,
    };
    if (f.knowledge_dir && !normKdir.startsWith(".")) {
      openKnowledgeDirWarningModal(normKdir, body);
      return;
    }
    await submitWorkspaceSettingsPatch(body);
  });

  // Workspace Delete
  $("ws-delete-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const res = await api.del(`/api/v1/workspaces/${currentWs.id}`, api.csrf, {
      confirm_slug: e.target.confirm_slug.value.trim(),
    });
    if (res.ok) {
      toast(`Workspace ${currentWs.slug} deleted`, true);
      selectedWsId = null;
      currentWs = null;
      navigate("workspaces");
      await refreshWorkspaces();
    } else {
      toast(errMsg(res.data, "Failed to delete workspace"), false);
    }
  });

  // Security: Multi-Auth (+ Add Auth), OAuth, Tokens
  const addAuthBtn = $("btn-add-auth");
  if (addAuthBtn) {
    addAuthBtn.addEventListener("click", () => {
      const sel = $("add-auth-select");
      if (!sel || !sel.value) return;
      const method = sel.value;
      if (currentAuthMethods.some((m) => m.method === method)) return;
      currentAuthMethods.push({
        method,
        applies_to: method === "none" ? "local_only" : "all",
        enabled: true,
      });
      renderAuthMethods();
      syncAuthModeUI();
    });
  }

  const saveAuthBtn = $("btn-save-auth-mode");
  if (saveAuthBtn) {
    saveAuthBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const res = await api.put(
        `/api/v1/workspaces/${currentWs.id}/auth`,
        { auth_methods: currentAuthMethods },
        api.csrf,
      );
      toast(res.ok ? "Auth methods saved" : errMsg(res.data, "Failed to save auth methods"), res.ok);
      if (res.ok) {
        await Promise.all([loadAuthMethods(), refreshWorkspaces()]);
      }
    });
  }

  $("btn-oauth-recheck").addEventListener("click", () => {
    runPublicHealthCheck(false);
  });

  $("oauth-form").issuer_path.addEventListener("input", () => {
    syncOAuthIssuerUI();
    syncOAuthAccessUI();
  });
  $("oauth-form").client_id.addEventListener("input", () => {
    syncOAuthAccessUI();
  });
  $("oauth-form").audience.addEventListener("input", () => {
    syncOAuthAccessUI();
  });
  $("oauth-form").access_token_ttl_days?.addEventListener("input", () => {
    syncOAuthAccessUI();
  });
  // Scope builders trigger syncOAuthAccessUI via onChange callback.

  $("btn-toggle-client-id").addEventListener("click", () => {
    const f = $("oauth-form");
    clientIdCustomMode = !clientIdCustomMode;
    if (!clientIdCustomMode) {
      f.client_id.value = savedOAuthClientId || generateClientId();
    }
    syncOAuthAccessUI();
    if (clientIdCustomMode) {
      f.client_id.focus();
      f.client_id.select();
    }
  });

  $("btn-regen-client-id").addEventListener("click", () => {
    const f = $("oauth-form");
    f.client_id.value = generateClientId();
    syncOAuthAccessUI();
    f.client_id.focus();
    f.client_id.select();
  });

  $("oauth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    if (!savedHostname) {
      toast("Set the hostname first in the Hostname, Tunnel & CORS tab", false);
      return;
    }
    if (!publicHealthy) {
      toast("The public endpoint has not passed the healthcheck; make sure the tunnel & listener are active", false);
      return;
    }
    const f = e.target;
    const pathPart = normalizeIssuerPath(f.issuer_path.value);
    const fullIssuer = `https://${savedHostname}${pathPart}`;
    const clientId = f.client_id.value.trim() || generateClientId();
    f.client_id.value = clientId;
    const audience = f.audience.value.trim();
    const ttlDaysRaw = f.access_token_ttl_days ? f.access_token_ttl_days.value.trim() : "";
    const ttlDays = ttlDaysRaw ? parseInt(ttlDaysRaw, 10) : 0;
    const scopes = normalizeScopesStr(f.scopes.value)
      .split(" ")
      .filter(Boolean);
    const res = await api.put(`/api/v1/workspaces/${currentWs.id}/oauth`, {
      issuer: fullIssuer,
      client_id: clientId,
      audience: audience || null,
      scopes,
      access_token_ttl_secs: ttlDays > 0 ? ttlDays * 86400 : null,
    }, api.csrf);
    if (res.ok) {
      savedOAuthConfigured = true;
      savedOAuthIssuer = fullIssuer;
      savedOAuthClientId = clientId;
      savedOAuthAudience = audience;
      savedOAuthTtlDays = ttlDays > 0 ? String(ttlDays) : "";
      savedOAuthScopes = scopes.join(" ");
      clientIdCustomMode = false;
      syncOAuthIssuerUI();
      syncOAuthAccessUI();
      toast(`OAuth configuration saved (${fullIssuer})`, true);
    } else {
      toast(errMsg(res.data, "Failed to save OAuth"), false);
    }
  });

  $("token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const scopes = e.target.scopes.value.trim().split(/\s+/).filter(Boolean);
    const days = parseInt(e.target.days.value, 10);
    const body = { scopes };
    if (days > 0) body.expires_in_days = days;
    const res = await api.post(`/api/v1/workspaces/${currentWs.id}/tokens`, body, api.csrf);
    if (res.ok) {
      showTokenOnce(res.data.data.token);
      toast("New token created", true);
      loadTokens();
    } else {
      toast(errMsg(res.data, "Failed to create token"), false);
    }
  });

  // Network: Tunnel Connection, Hostname, Headers, CORS
  $("tunnel-conn-form").provider.addEventListener("change", async (e) => {
    const nextProvider = e.target.value;
    syncTunnelProviderUI(nextProvider, true);
    if (currentWs && savedTunnelProvider !== nextProvider) {
      await saveTunnelConfig({ silent: true, skipReload: true });
      await refreshWorkspaces();
    }
  });

  $("btn-probe-cf").addEventListener("click", () => {
    probeCloudflared();
  });

  $("btn-probe-custom").addEventListener("click", () => {
    runPublicHealthCheck(false);
  });

  $("cors-form").mode.addEventListener("change", (e) => {
    syncCorsModeUI(e.target.value);
  });

  $("tunnel-conn-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await saveTunnelConfig({ okMsg: "Tunnel connection saved" });
  });

  $("hostname-form").hostname.addEventListener("input", () => {
    syncHostnameSaveButton();
  });

  $("hostname-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await saveTunnelConfig({ autoPromoteProvider: true, okMsg: "Hostname saved & checked" });
  });

  $("btn-recheck-health").addEventListener("click", () => {
    runPublicHealthCheck(false);
  });

  $("tunnel-clear-token").addEventListener("click", async () => {
    await saveTunnelConfig({ token: "", okMsg: "Tunnel token removed" });
  });

  $("tunnel-start").addEventListener("click", async () => {
    if (!currentWs) return;
    const res = await api.post(`/api/v1/workspaces/${currentWs.id}/tunnel/actions/start`, {}, api.csrf);
    const d = res.data && res.data.data;
    if (res.ok && d && d.state === "succeeded") {
      toast(`Tunnel active (${d.runtime_status})`, true);
    } else {
      toast((d && d.error_message) || errMsg(res.data, "Failed to start tunnel"), false);
    }
    await loadTunnel();
  });

  $("tunnel-stop").addEventListener("click", async () => {
    if (!currentWs) return;
    const res = await api.post(`/api/v1/workspaces/${currentWs.id}/tunnel/actions/stop`, {}, api.csrf);
    toast(res.ok ? "Tunnel stopped" : errMsg(res.data, "Failed to stop tunnel"), res.ok);
    loadTunnel();
  });

  $("header-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const k = e.target.name.value.trim();
    const v = e.target.value.value;
    if (!k) return;
    responseHeaders[k] = v;
    e.target.reset();
    await saveHeaders();
  });

  $("cors-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const f = e.target;
    const origins = f.allowed_origins.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const body = {
      mode: f.mode.value,
      allowed_origins: origins,
      allow_credentials: f.allow_credentials.checked,
    };
    const res = await api.put(`/api/v1/workspaces/${currentWs.id}/cors`, body, api.csrf);
    toast(res.ok ? "CORS policy saved" : errMsg(res.data, "Failed to save CORS"), res.ok);
  });

  // Workspace Live Logs & HTTP Request Inspector
  $("btn-ws-listen-toggle").addEventListener("click", async () => {
    wsListening = !wsListening;
    syncListenUI();
    if (wsListening && currentWs) {
      await Promise.all([loadWorkspaceRequests(), loadWorkspaceLogs()]);
    }
  });

  $("btn-ws-logs-refresh").addEventListener("click", async () => {
    if (!currentWs) return;
    await Promise.all([loadWorkspaceRequests(), loadWorkspaceLogs()]);
  });

  $("ws-log-level").addEventListener("change", () => {
    if (currentWs) loadWorkspaceLogs();
  });

  $("btn-req-clear").addEventListener("click", async () => {
    if (!currentWs) return;
    const res = await api.del(`/api/v1/workspaces/${currentWs.id}/requests`, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to clear requests"), false);
      return;
    }
    wsRequestTraces = [];
    selectedTraceId = null;
    renderTraceList();
    renderTraceInspector(null);
  });

  $("btn-copy-req-body").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("insp-req-body").textContent);
      toast("Request body copied", true);
    } catch {
      toast("Failed to copy request body", false);
    }
  });

  $("btn-copy-resp-body").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("insp-resp-body").textContent);
      toast("Response body copied", true);
    } catch {
      toast("Failed to copy response body", false);
    }
  });

  $("btn-refresh-audit").addEventListener("click", refreshAudit);

  // Task Board Plans, Tickets & Active AI Sessions (D27–D32)
  $("btn-refresh-plans").addEventListener("click", () => loadPlans());
  $("ws-require-plan-approval").addEventListener("change", async (e) => {
    if (!currentWs) return;
    const enabled = Boolean(e.target.checked);
    const res = await api.patch(
      `/api/v1/workspaces/${currentWs.id}`,
      { require_plan_approval: enabled },
      api.csrf
    );
    if (res.ok) {
      toast(
        enabled
          ? "Operator approval is now required before plan.promote"
          : "Operator approval requirement disabled for plan.promote",
        true
      );
      await loadPlans();
    } else {
      e.target.checked = !enabled;
      toast(errMsg(res.data, "Failed to update plan approval policy"), false);
    }
  });
  $("btn-refresh-tickets").addEventListener("click", () => Promise.all([loadPlans(), loadTickets(), loadWsSessions()]));
  $("btn-refresh-ws-sessions").addEventListener("click", () => loadWsSessions());
  $("ticket-filter-state").addEventListener("change", () => loadTickets());
  $("ticket-filter-plan").addEventListener("change", () => renderTicketList());

  $("ticket-note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs || !selectedTicketId) return;
    const f = e.target;
    const category = f.category.value;
    const note = f.note.value.trim();
    if (!note) {
      toast("Note message is required", false);
      return;
    }
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/notes`,
      { category, note },
      api.csrf
    );
    if (res.ok) {
      f.note.value = "";
      toast("Early-action note sent to AI", true);
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to send note"), false);
    }
  });

  const approveTicketReq = async (openToOthers) => {
    if (!currentWs || !selectedTicketId) return;
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/approve-request`,
      { open_to_others: openToOthers },
      api.csrf
    );
    if (res.ok) {
      toast(openToOthers ? "Request approved (open to all workers)" : "Request approved (creator ownership kept)", true);
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to approve request"), false);
    }
  };
  $("btn-td-approve-creator").addEventListener("click", () => approveTicketReq(false));
  $("btn-td-approve-open").addEventListener("click", () => approveTicketReq(true));
  $("btn-td-reject-request").addEventListener("click", async () => {
    if (!currentWs || !selectedTicketId) return;
    const reason = window.prompt("Reason for rejecting this bugfix request:");
    if (!reason || !reason.trim()) return;
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/reject-request`,
      { reason: reason.trim() },
      api.csrf
    );
    if (res.ok) {
      toast("Request rejected", true);
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to reject request"), false);
    }
  });
  $("btn-td-release-ownership").addEventListener("click", async () => {
    if (!currentWs || !selectedTicketId) return;
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/release-ownership`,
      { reason: "released from dashboard" },
      api.csrf
    );
    if (res.ok) {
      toast("Creator ownership released; ticket is now open to all workers", true);
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to release ownership"), false);
    }
  });

  $("ticket-delete-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs || !selectedTicketId) return;
    const f = e.target;
    const reason = f.reason.value.trim();
    if (!reason) {
      toast("Deletion reason is required", false);
      return;
    }
    const res = await api.del(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}`,
      api.csrf,
      { reason }
    );
    if (res.ok) {
      f.reason.value = "";
      selectedTicketId = null;
      renderTicketDetailEmpty();
      toast("Ticket deleted and synced to .knowledges/", true);
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to delete ticket"), false);
    }
  });
}

async function boot() {
  hydrateIcons();
  tokenScopeBuilder = initScopeBuilder($("token-scope-builder"), $("token-form").scopes, null);
  oauthScopeBuilder = initScopeBuilder($("oauth-scope-builder"), $("oauth-form").scopes, () => {
    syncOAuthAccessUI();
  });
  syncAuthModeUI();
  syncTunnelProviderUI($("tunnel-conn-form").provider.value, false);
  syncCorsModeUI($("cors-form").mode.value);
  bind();
  const status = await api.get("/api/v1/setup/status");
  const d = status.ok ? status.data.data : { setup_required: false };
  if (d.setup_required) { showView("view-setup"); return; }
  await loadDashboard();
}

boot();
