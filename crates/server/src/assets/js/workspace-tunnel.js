// MCP Studio Control Plane UI — Workspace tunnel, routing, CORS, and healthcheck module.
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
  const cfRemoteCard = $("ws-cf-remote-card");
  if (cfRemoteCard) cfRemoteCard.hidden = !isCf;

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
  applyHostnameVerifyResult(d);
  if (!silent) {
    const ok = d.health_status === "healthy";
    toast(`Healthcheck: ${d.health_detail || d.dns_status}`, ok);
  }
}

function applyHostnameVerifyResult(check) {
  renderHostnameCheck(check);
  const provider = $("tunnel-conn-form").provider.value;
  domainResolved = provider !== "none" && Boolean(savedHostname) && check.dns_status === "active";
  publicHealthy = domainResolved && check.health_status === "healthy";
  oauthHealthStatus = check.health_status || "unreachable";
  oauthHealthDetail = check.health_detail || check.dns_status || "";
  syncAuthModeUI();
}

async function loadTunnel(options = {}) {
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
  if (options.verifyCheck) {
    applyHostnameVerifyResult(options.verifyCheck);
  } else if (hostname && !options.skipVerify) {
    runPublicHealthCheck(true);
  }

  if (provider === "cloudflare" && (!options.skipCfRemoteReload || !options.skipProbe)) {
    const tasks = [];
    if (!options.skipProbe) tasks.push(probeCloudflared());
    if (!options.skipCfRemoteReload) tasks.push(loadWorkspaceCfRemote());
    await Promise.all(tasks);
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
    } else if (provider === "cloudflare") {
      await loadWorkspaceCfRemote();
    }
  }
  return res.ok;
}

