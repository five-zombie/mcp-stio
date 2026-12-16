// MCP Studio Control Plane UI — Standalone MCP Proxy Hub module.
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
    if (px.mcp_mode === "coordinated") {
      const modeBadge = document.createElement("span");
      modeBadge.className = "badge badge-indigo";
      modeBadge.textContent = "coordinated";
      sub.append(modeBadge);
    }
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
  currentProxyCfSyncStatus = "never";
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
  const isCoordinated = px.mcp_mode === "coordinated";
  const guardWarnEl = $("px-tunnel-guard-warn");
  if (guardWarnEl) {
    guardWarnEl.hidden = prov === "none" || Boolean(px.allows_public_tunnel);
    guardWarnEl.textContent = isCoordinated
      ? "Coordinated MCP mode forbids public passthrough. Enable Edge Auth (OAuth 2.1 or Bearer Token) and disable public passthrough in Security & Headers."
      : "Public tunnel with passthrough access requires confirming that the upstream server handles its own authentication, or enable OAuth / Bearer Token in Security & Headers.";
  }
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
  if (tgf.mcp_mode) {
    tgf.mcp_mode.value = px.mcp_mode || "transparent";
    syncProxyMcpModeHint(tgf.mcp_mode.value);
  }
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
    if (of.scopes) {
      of.scopes.value = oauth && Array.isArray(oauth.scopes) ? oauth.scopes.join(", ") : "";
    }
  }
  const tokForm = $("px-token-create-form");
  if (tokForm && tokForm.grant_agent_support) {
    tokForm.grant_agent_support.checked = isCoordinated;
  }
  renderProxyAuthMethods();

  // Tab 4: Danger placeholder
  $("px-delete-form").confirm_slug.placeholder = px.slug;
}

function syncProxyMcpModeHint(mode) {
  const hint = $("px-mcp-mode-hint");
  if (!hint) return;
  hint.textContent = mode === "coordinated"
    ? "Coordinated MCP: merges local agent_support.create_issue into tools/list (when Agent Support is enabled and caller has gh:write / agent_support:write) and executes it locally. Public exposure requires Edge Auth (Bearer or OAuth) without public passthrough."
    : "Forward Only: passes all HTTP/SSE and JSON-RPC traffic directly to the upstream target without MCP inspection.";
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

  const isCoordinated = Boolean(currentProxy && currentProxy.mcp_mode === "coordinated");
  if (hostField) hostField.hidden = isNone;
  if (confirmWrap) confirmWrap.hidden = isNone || isCoordinated;
  if (guardWarn) {
    guardWarn.hidden = isNone || Boolean(currentProxy && currentProxy.allows_public_tunnel);
  }
  probeBox.hidden = !isCf;
  const pxCfRemoteCard = $("px-cf-remote-card");
  if (pxCfRemoteCard) pxCfRemoteCard.hidden = !isCf;
  if (customBox) customBox.hidden = !isExternal;
  credWrap.hidden = true;
  startBtn.hidden = true;
  stopBtn.hidden = true;
  if (verifyBtn) verifyBtn.hidden = isNone;

  const tun = (currentProxy && currentProxy.tunnel) || {};
  if (isCf) {
    if (runProbe) {
      probeProxyCloudflared();
      loadProxyCfRemote().then(() => {
        const latestTun = (currentProxy && currentProxy.tunnel) || {};
        if (
          !skipVerify &&
          latestTun.provider === "cloudflare" &&
          latestTun.hostname &&
          currentProxyCfSyncStatus === "synced"
        ) {
          verifyProxyTunnel(true);
        } else if (
          latestTun.provider === "cloudflare" &&
          currentProxyCfSyncStatus !== "synced"
        ) {
          setProxyCfWaitingForSyncUI(latestTun.hostname || "");
        }
      });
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

function setProxyCfWaitingForSyncUI(hostname) {
  const statusLine = $("px-tunnel-status-line");
  if (statusLine) {
    statusLine.textContent = hostname
      ? 'Tunnel: pending sync · Waiting for "Sync to Cloudflare Now" before verifying DNS & /health.'
      : "Tunnel: waiting for Cloudflare Remote Tunnel setup & sync.";
  }
  const dnsBadge = $("px-cf-probe-dns");
  if (dnsBadge) {
    dnsBadge.className = "badge badge-slate";
    dnsBadge.textContent = "Waiting for sync";
  }
  const hcBadge = $("px-cf-probe-health");
  if (hcBadge) {
    hcBadge.className = "badge badge-slate";
    hcBadge.textContent = "Waiting for sync";
  }
  const cfHcNote = $("px-cf-health-note");
  if (cfHcNote) {
    cfHcNote.textContent =
      'Click "Sync to Cloudflare Now" in the Cloudflare Remote Tunnel API card above before verifying DNS & /health.';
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
    const expText = t.expires_at ? `expires ${new Date(t.expires_at).toLocaleDateString()}` : "permanent";
    const scopeText = Array.isArray(t.scopes) && t.scopes.length ? ` · scopes: ${t.scopes.join(", ")}` : "";
    meta.textContent = `${expText}${scopeText}`;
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

