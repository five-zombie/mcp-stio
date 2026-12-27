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
  "book-open": [
    ["path", { d: "M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z" }],
    ["path", { d: "M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z" }],
  ],
  image: [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "2", ry: "2" }],
    ["circle", { cx: "8.5", cy: "8.5", r: "1.5" }],
    ["polyline", { points: "21 15 16 10 5 21" }],
  ],
  upload: [
    ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
    ["polyline", { points: "17 8 12 3 7 8" }],
    ["line", { x1: "12", y1: "3", x2: "12", y2: "15" }],
  ],
  download: [
    ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
    ["polyline", { points: "7 10 12 15 17 10" }],
    ["line", { x1: "12", y1: "15", x2: "12", y2: "3" }],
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
  for (const v of ["view-boot", "view-setup", "view-login", "view-consent", "view-dashboard"]) {
    const el = $(v);
    if (el) el.hidden = v !== which;
  }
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
let currentProxyCfSyncStatus = "never";
let currentProxyAuthMethods = [];
let activeWorkspaceTab = "listener";
let wsListening = true;
let wsRequestTraces = [];
let selectedTraceId = null;
let wsLogEntries = [];

// Folder picker & stack detection state
let folderTargetInput = null;
let folderCurrentPath = "";
let folderParentPath = null;
let folderTrustedRoot = "";
let folderDetectedStack = null;
let folderBootstrapping = false;
let workspaceDetectedStack = null;
let folderRestricted = false;
let folderCreating = false;

// Connect MCP Client drawer state (F31 / T-31.2)
let connectClientState = null;
let connectClientEphemeralToken = "";
let connectClientMinting = false;

function closeConnectClientDrawer() {
  const modal = $("modal-connect-client");
  if (modal) modal.hidden = true;
  connectClientState = null;
  connectClientEphemeralToken = "";
  connectClientMinting = false;
}

function connectClientAppliesToContext(methods, routeKind) {
  const enabled = Array.isArray(methods) ? methods.filter((m) => m && m.enabled) : [];
  if (!enabled.length) return [];
  const wanted = routeKind === "public" ? "public_only" : "local_only";
  return enabled.filter((m) => m.applies_to === "all" || m.applies_to === wanted);
}

function renderConnectClientDrawer() {
  const cfg = connectClientState;
  if (!cfg) return;

  const targetSel = $("connect-client-target");
  const routeSel = $("connect-client-route");
  const transportSel = $("connect-client-transport");
  const badgesEl = $("connect-client-badges");
  const noteEl = $("connect-client-route-note");
  const langTag = $("connect-client-lang-tag");
  const snippetEl = $("connect-client-snippet");
  const mintBox = $("connect-client-mint-box");
  const scopeWrap = $("connect-client-scope-wrap");
  if (!targetSel || !routeSel || !transportSel || !snippetEl) return;

  const hasPublic = Boolean(cfg.public && cfg.public.base_url);
  const publicOpt = routeSel.querySelector('option[value="public"]');
  if (publicOpt) {
    publicOpt.disabled = !hasPublic;
    publicOpt.textContent = hasPublic
      ? `Public Tunnel (${cfg.public.base_url})`
      : "Public Tunnel (not configured)";
  }
  if (!hasPublic && routeSel.value === "public") {
    routeSel.value = "local";
  }

  const routeKind = routeSel.value === "public" && hasPublic ? "public" : "local";
  const transportKind = transportSel.value === "sse" ? "sse" : "streamable";
  const targetKind = targetSel.value || "mcp-servers";

  const endpointObj = routeKind === "public" ? cfg.public : cfg.local;
  const endpointUrl =
    transportKind === "sse" ? endpointObj.sse_url : endpointObj.streamable_url;

  const authInfo = cfg.auth || {};
  const activeMethods = connectClientAppliesToContext(authInfo.methods, routeKind);
  const methodNames = activeMethods.map((m) => m.method);
  const hasBearer = methodNames.includes("bearer");
  const hasOAuth = methodNames.includes("oauth");
  const isNoAuth =
    methodNames.length === 1 && (methodNames[0] === "none" || methodNames[0] === "passthrough");

  if (badgesEl) {
    badgesEl.textContent = "";
    const statusBadge = document.createElement("span");
    statusBadge.className = cfg.listener_running ? "badge badge-emerald" : "badge badge-amber";
    statusBadge.textContent = cfg.listener_running
      ? `Listener running (port ${cfg.effective_port || "auto"})`
      : "Listener stopped";
    badgesEl.appendChild(statusBadge);

    const authBadge = document.createElement("span");
    authBadge.className = "badge badge-slate";
    authBadge.textContent = methodNames.length
      ? `Auth (${routeKind}): ${methodNames.join(" + ")}`
      : `Auth (${routeKind}): ${authInfo.summary_mode || "none"}`;
    badgesEl.appendChild(authBadge);

    if (hasBearer) {
      const tokBadge = document.createElement("span");
      tokBadge.className = connectClientEphemeralToken ? "badge badge-emerald" : "badge badge-sky";
      tokBadge.textContent = connectClientEphemeralToken
        ? "Using newly minted token (session-only)"
        : `${authInfo.active_token_count || 0} active token(s)`;
      badgesEl.appendChild(tokBadge);
    }
  }

  if (mintBox) {
    mintBox.hidden = !hasBearer;
  }
  if (scopeWrap) {
    scopeWrap.hidden = cfg.target_type !== "workspace";
  }

  if (noteEl) {
    const notes = [];
    if (!cfg.listener_running && routeKind === "local") {
      notes.push("Start the listener first so the local port is active.");
    }
    if (transportKind === "sse") {
      notes.push("SSE endpoint (/sse) uses legacy HTTP+SSE transport; Streamable HTTP (/mcp) is recommended for modern MCP clients.");
    }
    if (routeKind === "public" && !hasOAuth && !hasBearer && cfg.target_type === "workspace") {
      notes.push("Enable Bearer or OAuth 2.1 in Access & Network before connecting over a public tunnel.");
    }
    noteEl.textContent = notes.join(" ");
  }

  const placeholder = authInfo.token_placeholder || "<PASTE_YOUR_MCS_TOKEN>";
  const bearerValue = connectClientEphemeralToken || placeholder;
  const includeAuthHeader = hasBearer || (!isNoAuth && !hasOAuth);
  const serverKey = cfg.slug || "mcp-studio";

  let langLabel = "JSON";
  let snippetText = "";

  if (targetKind === "oauth-web") {
    langLabel = "OAUTH 2.1";
    const oauthMeta = authInfo.oauth || null;
    const lines = [
      `MCP Server URL: ${endpointUrl}`,
      `Transport: ${transportKind === "sse" ? "HTTP+SSE (/sse)" : "Streamable HTTP (/mcp)"}`,
    ];
    if (oauthMeta) {
      lines.push(`OAuth Issuer: ${oauthMeta.issuer}`);
      lines.push(`AS Metadata: ${oauthMeta.authorization_server_metadata}`);
      lines.push(`PRM Metadata: ${oauthMeta.protected_resource_metadata}`);
      if (oauthMeta.client_id) {
        lines.push(`Client ID: ${oauthMeta.client_id}`);
      } else {
        lines.push("Client Registration: Dynamic Client Registration (RFC 7591 DCR)");
      }
    } else if (hasOAuth) {
      lines.push("OAuth 2.1: Enabled (save OAuth settings in Security/Auth tab to resolve metadata URLs)");
    } else {
      lines.push("Note: OAuth 2.1 is not enabled on this route yet. Enable OAuth 2.1 for cloud web connectors such as Gemini Web.");
    }
    snippetText = lines.join(String.fromCharCode(10));
  } else if (targetKind === "opencode") {
    langLabel = "JSON (opencode.json)";
    const entry = {
      type: "remote",
      url: endpointUrl,
      enabled: true,
    };
    if (includeAuthHeader) {
      entry.headers = { Authorization: `Bearer ${bearerValue}` };
    }
    snippetText = JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        mcp: {
          [serverKey]: entry,
        },
      },
      null,
      2,
    );
  } else if (targetKind === "claude-cli") {
    langLabel = "SHELL (CLI)";
    const trFlag = transportKind === "sse" ? "sse" : "http";
    if (includeAuthHeader) {
      snippetText = `claude mcp add --transport ${trFlag} ${serverKey} ${endpointUrl} --header "Authorization: Bearer ${bearerValue}"`;
    } else {
      snippetText = `claude mcp add --transport ${trFlag} ${serverKey} ${endpointUrl}`;
    }
  } else if (targetKind === "http-headers") {
    langLabel = "HTTP";
    const hdrs =
      transportKind === "sse"
        ? ["Accept: text/event-stream"]
        : ["Content-Type: application/json", "Accept: application/json, text/event-stream"];
    if (includeAuthHeader) {
      hdrs.push(`Authorization: Bearer ${bearerValue}`);
    }
    snippetText = [`URL: ${endpointUrl}`, ...hdrs].join(String.fromCharCode(10));
  } else {
    langLabel = "JSON (mcpServers)";
    const serverEntry =
      transportKind === "sse"
        ? { url: endpointUrl }
        : { serverUrl: endpointUrl, url: endpointUrl };
    if (includeAuthHeader) {
      serverEntry.headers = { Authorization: `Bearer ${bearerValue}` };
    }
    snippetText = JSON.stringify({ mcpServers: { [serverKey]: serverEntry } }, null, 2);
  }

  if (langTag) langTag.textContent = langLabel;
  snippetEl.textContent = snippetText;
}

async function openConnectClientDrawer(kind, targetId) {
  if (!targetId) return;
  const modal = $("modal-connect-client");
  const titleEl = $("modal-connect-client-title");
  const subEl = $("connect-client-subtitle");
  if (!modal) return;

  connectClientEphemeralToken = "";
  connectClientMinting = false;
  const endpoint =
    kind === "proxy"
      ? `/api/v1/proxies/${encodeURIComponent(targetId)}/client-config`
      : `/api/v1/workspaces/${encodeURIComponent(targetId)}/client-config`;

  const res = await api.get(endpoint);
  if (!res.ok || !res.data || !res.data.data) {
    toast(errMsg(res.data, "Failed to load client configuration"), false);
    return;
  }

  connectClientState = res.data.data;
  if (titleEl) {
    titleEl.textContent = `Connect Client — ${connectClientState.title || connectClientState.slug}`;
  }
  if (subEl) {
    subEl.textContent =
      kind === "proxy"
        ? "Transparent proxy endpoints and edge auth snippets (stored tokens remain write-only)."
        : "Workspace MCP endpoints and auth snippets (stored tokens remain write-only).";
  }

  const routeSel = $("connect-client-route");
  const targetSel = $("connect-client-target");
  const transportSel = $("connect-client-transport");
  if (transportSel) transportSel.value = "streamable";
  if (routeSel) {
    routeSel.value = connectClientState.public ? "public" : "local";
  }
  if (targetSel) {
    const methods = (connectClientState.auth && connectClientState.auth.methods) || [];
    const hasOAuth = methods.some((m) => m && m.enabled && m.method === "oauth");
    const hasBearer = methods.some((m) => m && m.enabled && m.method === "bearer");
    if (hasOAuth && !hasBearer && connectClientState.public) {
      targetSel.value = "oauth-web";
    } else {
      targetSel.value = "mcp-servers";
    }
  }

  renderConnectClientDrawer();
  modal.hidden = false;
}

async function mintConnectClientToken() {
  const cfg = connectClientState;
  if (!cfg || connectClientMinting) return;
  const btn = $("btn-connect-client-mint");
  connectClientMinting = true;
  if (btn) btn.disabled = true;

  let res;
  if (cfg.target_type === "proxy") {
    res = await api.post(
      `/api/v1/proxies/${encodeURIComponent(cfg.id)}/tokens`,
      {},
      api.csrf,
    );
  } else {
    const preset = $("connect-client-scope-preset")?.value || "standard";
    let scopes = ["tools:read", "virtual:write", "tickets:read", "tickets:write"];
    if (preset === "readonly") {
      scopes = ["tools:read", "tickets:read", "knowledges:read"];
    } else if (preset === "fulldev") {
      scopes = [
        "tools:read",
        "virtual:write",
        "tickets:read",
        "tickets:write",
        "knowledges:read",
        "knowledges:write",
        "tools:job",
        "git:read",
        "git:write",
      ];
    }
    res = await api.post(
      `/api/v1/workspaces/${encodeURIComponent(cfg.id)}/tokens`,
      { name: "connect-client-drawer", scopes },
      api.csrf,
    );
  }

  connectClientMinting = false;
  if (btn) btn.disabled = false;

  const minted =
    res.ok && res.data
      ? (res.data.data && res.data.data.token) || res.data.plaintext || ""
      : "";
  if (!minted) {
    toast(errMsg(res.data, "Failed to generate token"), false);
    return;
  }

  connectClientEphemeralToken = minted;
  if (cfg.auth) {
    cfg.auth.active_token_count = (Number(cfg.auth.active_token_count) || 0) + 1;
  }
  renderConnectClientDrawer();
  toast("New show-once token generated and filled into snippet", true);

  if (cfg.target_type === "proxy" && typeof loadProxyTokens === "function") {
    await loadProxyTokens(cfg.id);
  } else if (cfg.target_type === "workspace" && typeof loadTokens === "function") {
    await loadTokens();
  }
}

async function copyConnectClientSnippet() {
  const text = $("connect-client-snippet")?.textContent || "";
  const lbl = $("btn-copy-client-snippet-label");
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (lbl) lbl.textContent = "Copied";
    toast("Client configuration copied", true);
    setTimeout(() => {
      if (lbl) lbl.textContent = "Copy Config";
    }, 1800);
  } catch {
    toast("Clipboard unavailable", false);
  }
}

// ---------------------------------------------------------------- navigation & hash routing

function setHash(hash) {
  if (window.location.hash !== hash) {
    window.history.replaceState(null, "", hash);
  }
}

function navigate(page, updateHash = true) {
  currentPage = page;
  for (const p of ["workspaces", "proxy-hub", "proxy-detail", "ws-detail", "observability", "tunnel-hosts", "orphan-dirs", "settings", "docs"]) {
    const el = $(`page-${p}`);
    if (el) el.hidden = p !== page;
  }
  const mainArea = document.querySelector(".main-area");
  if (mainArea) mainArea.classList.toggle("is-docs-wide", page === "docs");
  const activeNav = page === "ws-detail" ? "workspaces" : (page === "proxy-detail" ? "proxy-hub" : page);
  for (const btn of document.querySelectorAll("[data-nav]")) {
    btn.classList.toggle("is-active", btn.getAttribute("data-nav") === activeNav);
  }
  if (updateHash && page !== "ws-detail" && page !== "proxy-detail" && page !== "docs") {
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
  for (const t of ["listener", "commands", "tickets", "knowledges", "raw-assets", "network", "logs"]) {
    const el = $(`tab-${t}`);
    if (el) el.hidden = t !== normalized;
  }
  if (normalized === "commands" && currentWs) {
    loadWorkspaceCommands();
  }
  if (normalized === "knowledges" && currentWs) {
    loadWorkspaceKnowledges();
  }
  if (normalized === "raw-assets" && currentWs && typeof loadWorkspaceRawAssets === "function") {
    loadWorkspaceRawAssets();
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
  if (h === "#tunnel-hosts") {
    navigate("tunnel-hosts", false);
    await loadTunnelHosts();
    return;
  }
  if (h === "#orphan-dirs") {
    navigate("orphan-dirs", false);
    await loadOrphanDirs();
    return;
  }
  if (h === "#docs" || h.startsWith("#docs/")) {
    openDocsRoute(h, false);
    return;
  }
  if (h === "#settings/updates") {
    if (typeof openUpdatesSettingsTab === "function") {
      await openUpdatesSettingsTab();
    } else {
      navigate("settings", false);
    }
    return;
  }
  if (h === "#settings") {
    navigate("settings", false);
    await Promise.all([refreshSessions(), refreshSettings(), refreshSystemInfoForUpdates(), refreshMfaStatus(), refreshWebauthnList(), loadGlobalCfSettings(), loadAgentSupportSettings()]);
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
  const singleSessionInput = $("consent-single-session");
  const rememberInput = $("consent-remember");
  if (singleSessionInput) singleSessionInput.checked = false;
  if (rememberInput) rememberInput.checked = false;
  form.hidden = false;
  form.onsubmit = async (event) => {
    event.preventDefault();
    const action = event.submitter?.value;
    if (action !== "allow" && action !== "deny") return;
    const payload = action === "allow"
      ? {
          action,
          single_session: Boolean(singleSessionInput?.checked),
          remember: Boolean(rememberInput?.checked),
        }
      : { action };
    form.hidden = true;
    try {
      const result = await api.post(path, payload, api.csrf);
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
    loadTunnelHosts(),
    refreshSessions(),
    refreshMfaStatus(),
    refreshSettings(),
    refreshSystemInfoForUpdates(),
    loadGlobalCfSettings(),
    loadAgentSupportSettings(),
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

