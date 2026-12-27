// MCP Studio Control Plane UI — DOM event bindings module.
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
      if (target === "tunnel-hosts") await loadTunnelHosts();
      if (target === "orphan-dirs") await loadOrphanDirs();
      if (target === "docs") {
        openDocsRoute(window.location.hash.startsWith("#docs") ? window.location.hash : "#docs", true);
      }
      if (target === "settings") {
        await Promise.all([refreshSessions(), refreshSettings(), refreshSystemInfoForUpdates(), refreshMfaStatus(), refreshWebauthnList(), loadGlobalCfSettings(), loadAgentSupportSettings()]);
      }
    });
  }

  // Documentation blog search, i18n switcher, and filter reset
  $("docs-search")?.addEventListener("input", (e) => {
    docsSearchQuery = e.target.value || "";
    renderDocumentationPage(false);
  });
  for (const btn of document.querySelectorAll("[data-docs-lang]")) {
    btn.addEventListener("click", () => {
      setDocsLanguage(btn.getAttribute("data-docs-lang"), true);
    });
  }
  $("btn-docs-reset-filters")?.addEventListener("click", () => {
    docsSearchQuery = "";
    docsSelectedCategory = "";
    renderDocumentationPage(false);
  });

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
      for (const t of ["account", "cloudflare", "agent-support", "updates", "instance"]) {
        const panel = $(`settings-tab-${t}`);
        if (panel) panel.hidden = t !== target;
      }
      if (target === "updates" && typeof loadUpdatesTab === "function") {
        loadUpdatesTab(false);
      }
    });
  }

  $("global-cf-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await saveGlobalCfSettings();
  });
  $("global-cf-btn-clear-token")?.addEventListener("click", async () => {
    await saveGlobalCfSettings({ clear_api_token: true });
  });
  $("global-cf-btn-verify")?.addEventListener("click", async () => {
    await verifyGlobalCfSettings();
  });

  $("agent-support-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await saveAgentSupportSettings();
  });
  $("agent-support-btn-clear-key")?.addEventListener("click", async () => {
    await saveAgentSupportSettings({ clear_private_key: true });
  });
  $("agent-support-btn-test")?.addEventListener("click", async () => {
    await testAgentSupportConnection();
  });
  $("agent-support-btn-open-docs")?.addEventListener("click", () => {
    openDocsRoute("#docs/agent-support-github-app", true);
  });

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
    const submitBtn = f.querySelector('button[type="submit"]');
    if (submitBtn?.disabled) return;
    const msgEl = $("login-msg");
    if (msgEl) msgEl.textContent = "";
    const username = f.username.value;
    const password = f.password.value;
    setAuthButtonBusy(submitBtn, true, "Signing in…");
    try {
      const res = await api.post("/api/v1/auth/login", { username, password });
      if (res.ok) {
        resetLoginFlow();
        await loadDashboard();
      } else if (res.data?.error?.code === "mfa_required") {
        showLoginMfaCard(username, password);
      } else {
        if (msgEl) msgEl.textContent = errMsg(res.data, "Login failed");
      }
    } catch {
      if (msgEl) msgEl.textContent = "Network error. Please try again.";
    } finally {
      setAuthButtonBusy(submitBtn, false);
    }
  });

  $("login-mfa-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const submitBtn = f.querySelector('button[type="submit"]');
    const passkeyBtn = $("login-webauthn-btn");
    if (submitBtn?.disabled) return;
    if (!pendingLoginCreds || !pendingLoginCreds.username || !pendingLoginCreds.password) {
      resetLoginFlow();
      const loginMsg = $("login-msg");
      if (loginMsg) loginMsg.textContent = "Session expired. Please sign in again.";
      return;
    }
    const msgEl = $("login-mfa-msg");
    if (msgEl) msgEl.textContent = "";
    const otpVal = f.otp ? f.otp.value.trim() : "";
    const rcVal = f.recovery_code ? f.recovery_code.value.trim() : "";
    if (!otpVal && !rcVal) {
      if (msgEl) msgEl.textContent = "Enter a 6-digit authenticator code, a recovery code, or verify with a passkey.";
      return;
    }
    const payload = {
      username: pendingLoginCreds.username,
      password: pendingLoginCreds.password,
      remember_mfa: Boolean(f.remember_mfa && f.remember_mfa.checked),
    };
    if (otpVal) payload.otp = otpVal;
    if (rcVal) payload.recovery_code = rcVal;
    setAuthButtonBusy(submitBtn, true, "Verifying…");
    if (passkeyBtn) passkeyBtn.disabled = true;
    try {
      const res = await api.post("/api/v1/auth/login", payload);
      if (res.ok) {
        resetLoginFlow();
        await loadDashboard();
      } else if (res.data?.error?.code === "invalid_credentials") {
        resetLoginFlow();
        const loginMsg = $("login-msg");
        if (loginMsg) loginMsg.textContent = errMsg(res.data, "Invalid username or password.");
      } else {
        if (msgEl) msgEl.textContent = errMsg(res.data, "Verification failed");
      }
    } catch {
      if (msgEl) msgEl.textContent = "Network error. Please try again.";
    } finally {
      setAuthButtonBusy(submitBtn, false);
      if (passkeyBtn) passkeyBtn.disabled = false;
    }
  });

  $("mfa-enroll-btn")?.addEventListener("click", async () => {
    const res = await api.post("/api/v1/account/mfa/enroll", {}, api.csrf);
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to start MFA enrollment"), false);
      return;
    }
    const d = (res.data && res.data.data) || {};
    $("mfa-secret-out").value = d.secret_base32 || "";
    $("mfa-uri-out").value = d.otpauth_uri || "";
    const qrImg = $("mfa-qr-img");
    if (qrImg) {
      if (d.qr_svg_data_uri) qrImg.src = d.qr_svg_data_uri;
      else qrImg.removeAttribute("src");
    }
    const uriOpen = $("mfa-uri-open");
    if (uriOpen) {
      uriOpen.setAttribute("href", d.otpauth_uri || "#");
    }
    $("mfa-enroll-box").hidden = false;
    $("mfa-recovery-box").hidden = true;
  });

  $("mfa-copy-secret-btn")?.addEventListener("click", async () => {
    const val = $("mfa-secret-out")?.value || "";
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      toast("TOTP secret copied", true);
    } catch (err) {
      toast(`Failed to copy secret: ${String(err)}`, false);
    }
  });

  $("mfa-copy-uri-btn")?.addEventListener("click", async () => {
    const val = $("mfa-uri-out")?.value || "";
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      toast("otpauth URI copied", true);
    } catch (err) {
      toast(`Failed to copy URI: ${String(err)}`, false);
    }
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
    $("mfa-secret-out").value = "";
    $("mfa-uri-out").value = "";
    $("mfa-qr-img")?.removeAttribute("src");
    $("mfa-uri-open")?.setAttribute("href", "#");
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
    resetLoginFlow();
    showView("view-login");
  });

  $("logout-all").addEventListener("click", async () => {
    await api.post("/api/v1/auth/logout-all", {}, api.csrf);
    api.csrf = "";
    resetLoginFlow();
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

  // Proxy Cloudflare Remote Tunnel API controls (F36)
  $("px-cf-remote-form")?.manage_dns.addEventListener("change", () => syncCfRemoteDnsFields("px-cf"));
  $("px-cf-remote-form")?.subdomain.addEventListener("input", () => syncCfHostnamePreview("px-cf"));
  $("px-cf-remote-form")?.zone_id.addEventListener("change", () => syncCfHostnamePreview("px-cf"));
  bindCfOriginRequestBadges($("px-cf-remote-form"));
  $("px-cf-routes-filter")?.addEventListener("change", () => renderCfDiscoveredRoutes("px-cf"));
  $("px-cf-btn-load-zones")?.addEventListener("click", async () => {
    if (!currentProxy) return;
    await loadCfZones(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/cloudflare`, "px-cf");
  });
  $("px-cf-remote-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentProxy) return;
    const saved = await saveCfRemotePanel(
      `/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/cloudflare`,
      "px-cf",
    );
    if (saved) {
      await openProxy(currentProxy.id, "network", false);
    }
  });
  $("px-cf-btn-open-global")?.addEventListener("click", async () => {
    navigate("settings");
    await loadGlobalCfSettings();
    document.querySelector('[data-settings-tab="cloudflare"]')?.click();
  });
  $("px-cf-btn-sync")?.addEventListener("click", async () => {
    if (!currentProxy) return;
    const syncResult = await runCfRemoteSync(
      `/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/cloudflare`,
      "px-cf",
      async () => {
        const tf = $("px-tunnel-form");
        const curHost = (currentProxy.tunnel && currentProxy.tunnel.hostname) || "";
        const typedHost = tf.hostname.value.trim();
        if (tf.provider.value === "cloudflare" && typedHost && typedHost !== curHost) {
          const body = {
            provider: "cloudflare",
            hostname: typedHost,
            tunnel_id: tf.tunnel_id.value.trim() || null,
            clear_tunnel_token: false,
            confirm_target_handles_auth: tf.confirm_target_handles_auth.checked,
          };
          if (tf.tunnel_token.value.trim()) body.tunnel_token = tf.tunnel_token.value.trim();
          const res = await api.put(
            `/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel`,
            body,
            api.csrf,
          );
          if (!res.ok) {
            const msg = errMsg(res.data, "Failed to save proxy tunnel hostname.");
            setCfRemoteMsg("px-cf", msg, "error");
            toast(msg, false);
            return false;
          }
          await openProxy(currentProxy.id, "network", false);
        }
        return true;
      },
    );
    await openProxy(currentProxy.id, "network", false);
    if (syncResult && syncResult.verify) {
      renderProxyTunnelVerify(syncResult.verify);
    } else if (currentProxyCfSyncStatus === "synced") {
      await verifyProxyTunnel(true);
    }
  });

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
      mcp_mode: f.mcp_mode ? f.mcp_mode.value : "transparent",
      timeout_ms: Number(f.timeout_ms.value) || 30000,
      allow_localhost_target: f.allow_localhost_target.checked,
    };
    const res = await api.patch(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}`, body, api.csrf);
    toast(res.ok ? "Target settings saved" : errMsg(res.data, "Failed to save target settings"), res.ok);
    if (res.ok && res.data.proxy) renderProxyDetail(res.data.proxy);
  });
  $("px-target-form").mcp_mode?.addEventListener("change", (e) => {
    syncProxyMcpModeHint(e.target.value);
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
    const scopesRaw = f.scopes ? f.scopes.value.trim() : "";
    const scopes = scopesRaw
      ? scopesRaw.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
      : [];
    const body = {
      issuer: f.issuer.value.trim(),
      client_id: f.client_id.value.trim() || null,
      audience: f.audience.value.trim() || null,
      resource: f.resource.value.trim() || null,
      access_token_ttl_secs: ttlDays > 0 ? ttlDays * 86400 : null,
      scopes,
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
    const grantAgentSupport = Boolean(e.target.grant_agent_support && e.target.grant_agent_support.checked);
    const body = {
      ...(daysRaw ? { expires_in_days: Number(daysRaw) } : {}),
      scopes: grantAgentSupport ? ["gh:write"] : [],
    };
    const res = await api.post(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tokens`, body, api.csrf);
    if (res.ok && res.data && res.data.plaintext) {
      showProxyTokenOnce(res.data.plaintext);
      e.target.reset();
      if (e.target.grant_agent_support) {
        e.target.grant_agent_support.checked = currentProxy.mcp_mode === "coordinated";
      }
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
      const cfClean = res.data && res.data.cloudflare_cleanup;
      let delMsg = `Proxy "${currentProxy.title}" deleted`;
      if (cfClean && cfClean.status === "ok") {
        delMsg += ` (Cloudflare route '${cfClean.hostname}' cleaned up)`;
      } else if (cfClean && cfClean.status === "error") {
        delMsg += ` (Cloudflare cleanup warning: ${cfClean.message || cfClean.code})`;
      }
      toast(delMsg, true);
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
  $("btn-close-folder").addEventListener("click", closeFolderPicker);
  $("btn-cancel-folder").addEventListener("click", closeFolderPicker);
  $("folder-up").addEventListener("click", () => {
    if (folderParentPath !== null && folderParentPath !== undefined) browseFolder(folderParentPath);
  });
  $("btn-select-folder").addEventListener("click", async () => {
    if (folderTargetInput && folderCurrentPath) {
      const chosenPath = folderCurrentPath;
      const chosenStack = folderDetectedStack;
      const shouldApply = Boolean($("folder-apply-stack-defaults")?.checked);
      folderTargetInput.value = chosenPath;
      closeFolderPicker();
      if (shouldApply && chosenStack) {
        applyDetectedStackToWorkspaceForm(chosenStack, false);
      }
      await detectWorkspaceFormStack(chosenPath, true);
      return;
    }
    closeFolderPicker();
  });
  $("btn-bootstrap-folder")?.addEventListener("click", async () => {
    await bootstrapCurrentFolder();
  });
  $("btn-ws-detect-stack")?.addEventListener("click", async () => {
    const dirVal = $("ws-edit-form")?.project_dir?.value || "";
    await detectWorkspaceFormStack(dirVal, false);
  });
  $("btn-ws-apply-stack")?.addEventListener("click", () => {
    if (workspaceDetectedStack) {
      applyDetectedStackToWorkspaceForm(workspaceDetectedStack, false);
    }
  });
  $("folder-create-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await createProjectFolderInTrustedRoot();
  });
  $("folder-create-name")?.addEventListener("input", () => {
    if ($("folder-create-msg")?.classList.contains("is-error")) {
      setFolderCreateMsg("", false);
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("modal-folder").hidden) {
      e.preventDefault();
      closeFolderPicker();
    }
    if (e.key === "Escape" && $("modal-connect-client") && !$("modal-connect-client").hidden) {
      e.preventDefault();
      closeConnectClientDrawer();
    }
    if (e.key === "Escape" && $("modal-tunnel-host") && !$("modal-tunnel-host").hidden) {
      e.preventDefault();
      closeTunnelHostModal();
    }
    if (e.key === "Escape" && $("modal-tunnel-host-delete") && !$("modal-tunnel-host-delete").hidden) {
      e.preventDefault();
      closeDeleteTunnelHostModal();
    }
  });

  // Connect MCP Client drawer bindings (F31 / T-31.2)
  $("ws-btn-connect-client")?.addEventListener("click", () => {
    if (currentWs) openConnectClientDrawer("workspace", currentWs.id);
  });
  $("px-btn-connect-client")?.addEventListener("click", () => {
    if (currentProxy) openConnectClientDrawer("proxy", currentProxy.id);
  });
  $("btn-close-connect-client")?.addEventListener("click", closeConnectClientDrawer);
  $("btn-done-connect-client")?.addEventListener("click", closeConnectClientDrawer);
  $("connect-client-target")?.addEventListener("change", renderConnectClientDrawer);
  $("connect-client-route")?.addEventListener("change", renderConnectClientDrawer);
  $("connect-client-transport")?.addEventListener("change", renderConnectClientDrawer);
  $("btn-copy-client-snippet")?.addEventListener("click", copyConnectClientSnippet);
  $("btn-connect-client-mint")?.addEventListener("click", mintConnectClientToken);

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

  // Live warning on non-dot knowledge_dir + MCP Tool List Mode summary
  const wsEditForm = $("ws-edit-form");
  if (wsEditForm && wsEditForm.knowledge_dir) {
    wsEditForm.knowledge_dir.addEventListener("input", () => {
      updateKnowledgeDirInlineWarning(wsEditForm.knowledge_dir.value);
    });
  }
  if (wsEditForm && wsEditForm.tool_list_mode) {
    wsEditForm.tool_list_mode.addEventListener("change", () => {
      updateToolListModeSummary(wsEditForm.tool_list_mode.value);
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

  $("ws-srp-gate-mode")?.addEventListener("change", (e) => {
    updateSrpGateSummary(e.target.value, "");
  });
  for (const gateId of [
    "ws-gate-commit-parity",
    "ws-gate-lsp-diag",
    "ws-gate-verification",
  ]) {
    $(gateId)?.addEventListener("change", () => {
      updateSrpGateSummary($("ws-srp-gate-mode")?.value || "balanced", "");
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
    const gitName = f.git_name ? f.git_name.value.trim() : "";
    const gitEmail = f.git_email ? f.git_email.value.trim() : "";
    const gitOrganisation = f.git_organisation ? f.git_organisation.value.trim() : "";
    if (!gitName) {
      toast("Git Name is required before saving settings", false);
      f.git_name?.focus();
      return;
    }
    if (!gitEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(gitEmail)) {
      toast("A valid Git Email is required before saving settings", false);
      f.git_email?.focus();
      return;
    }
    const portVal = f.preferred_port.value.trim();
    const rawKdir = f.knowledge_dir ? f.knowledge_dir.value.trim() : "";
    const normKdir = normalizeKnowledgeDirPreview(rawKdir);
    const srpMode = f.srp_gate_mode ? f.srp_gate_mode.value : undefined;
    const gatesPatch = {};
    if (srpMode) gatesPatch.srp_gate = srpMode;
    if (f.commit_parity_gate) gatesPatch.commit_parity_gate = Boolean(f.commit_parity_gate.checked);
    if (f.lsp_diagnostic_gate) gatesPatch.lsp_diagnostic_gate = Boolean(f.lsp_diagnostic_gate.checked);
    if (f.verification_gate) gatesPatch.verification_gate = Boolean(f.verification_gate.checked);
    const body = {
      title,
      description: f.description.value.trim(),
      project_dir: f.project_dir.value.trim(),
      host: f.host.value.trim(),
      preferred_port: portVal ? parseInt(portVal, 10) : null,
      symbol_source: f.symbol_source.value,
      tool_list_mode: f.tool_list_mode ? f.tool_list_mode.value : undefined,
      srp_gate_mode: srpMode,
      gates: Object.keys(gatesPatch).length ? gatesPatch : undefined,
      knowledge_dir: f.knowledge_dir ? rawKdir : undefined,
      ignored_paths: f.ignored_paths
        ? f.ignored_paths.value.split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean)
        : undefined,
      extra_raw_extensions: f.extra_raw_extensions
        ? f.extra_raw_extensions.value
            .split(/[\r\n,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined,
      auto_start: f.auto_start.checked,
      git_name: gitName,
      git_email: gitEmail,
      git_organisation: gitOrganisation,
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

  // Workspace Cloudflare Remote Tunnel API controls (F36)
  $("ws-cf-remote-form")?.manage_dns.addEventListener("change", () => syncCfRemoteDnsFields("ws-cf"));
  $("ws-cf-remote-form")?.subdomain.addEventListener("input", () => syncCfHostnamePreview("ws-cf"));
  $("ws-cf-remote-form")?.zone_id.addEventListener("change", () => syncCfHostnamePreview("ws-cf"));
  bindCfOriginRequestBadges($("ws-cf-remote-form"));
  $("ws-cf-routes-filter")?.addEventListener("change", () => renderCfDiscoveredRoutes("ws-cf"));
  $("ws-cf-btn-load-zones")?.addEventListener("click", async () => {
    if (!currentWs) return;
    await loadCfZones(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/tunnel/cloudflare`, "ws-cf");
  });
  $("ws-cf-remote-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const saved = await saveCfRemotePanel(
      `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/tunnel/cloudflare`,
      "ws-cf",
    );
    if (saved) {
      await loadTunnel({ skipCfRemoteReload: true, skipProbe: true });
    }
  });
  $("ws-cf-btn-open-global")?.addEventListener("click", async () => {
    navigate("settings");
    await loadGlobalCfSettings();
    document.querySelector('[data-settings-tab="cloudflare"]')?.click();
  });
  $("ws-cf-btn-sync")?.addEventListener("click", async () => {
    if (!currentWs) return;
    let savedDuringSync = false;
    const syncResult = await runCfRemoteSync(
      `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/tunnel/cloudflare`,
      "ws-cf",
      async () => {
        const typedHost = $("hostname-form")?.hostname.value.trim().toLowerCase() || "";
        const typedTok = $("tunnel-conn-form")?.token.value.trim() || "";
        if ((typedHost && typedHost !== savedHostname) || typedTok) {
          return await saveTunnelConfig({
            autoPromoteProvider: true,
            silent: true,
            skipReload: true,
          });
        }
        return true;
      },
      () => {
        savedDuringSync = true;
      },
    );
    if (syncResult) {
      await loadTunnel({
        skipCfRemoteReload: true,
        skipProbe: true,
        verifyCheck: syncResult.verify || null,
      });
    } else if (savedDuringSync) {
      await loadTunnel({
        skipCfRemoteReload: true,
        skipProbe: true,
        skipVerify: true,
      });
    }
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
  $("btn-refresh-tickets").addEventListener("click", () => Promise.all([loadPlans(), loadTickets(), loadContractWatchers(), loadDisputes(), loadCapabilityPolicy(), loadCapabilityProbes(), loadWsSessions()]));
  $("btn-refresh-contract-watchers")?.addEventListener("click", () => loadContractWatchers());
  $("btn-refresh-disputes")?.addEventListener("click", () => loadDisputes());
  $("dispute-filter-state")?.addEventListener("change", () => loadDisputes());
  $("btn-refresh-cap-policy")?.addEventListener("click", () => loadCapabilityPolicy());
  $("btn-reset-cap-policy")?.addEventListener("click", () => {
    if (capabilityPolicyDefaults) {
      populateCapabilityPolicyForm(capabilityPolicyDefaults);
      toast("Defaults loaded into form — click Save Policy to apply", true);
    } else {
      loadCapabilityPolicy();
    }
  });
  $("ws-capability-policy-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const f = e.target;
    const body = {
      on_prem_providers: parseAllowlistText(f.on_prem_providers.value),
      on_prem_endpoint_prefixes: parseAllowlistText(f.on_prem_endpoint_prefixes.value),
      on_prem_credential_tags: parseAllowlistText(f.on_prem_credential_tags.value),
      xs_claim_window_ms: Number(f.xs_claim_window_ms.value),
      s_claim_window_ms: Number(f.s_claim_window_ms.value),
      m_claim_window_ms: Number(f.m_claim_window_ms.value),
      m_max_claim_extends: Number(f.m_max_claim_extends.value),
      allow_self_claim_effort_l: Boolean(f.allow_self_claim_effort_l.checked),
      reputation_decay_days: Number(f.reputation_decay_days.value),
      reputation_cold_start_rate: Number(f.reputation_cold_start_rate.value),
      reputation_min_samples: Number(f.reputation_min_samples.value),
      dispute_voting_window_ms: Number(f.dispute_voting_window_ms.value),
      dispute_quorum_min_voters: Number(f.dispute_quorum_min_voters.value),
      disputes_per_wave_cap: Number(f.disputes_per_wave_cap.value),
    };
    const res = await api.put(
      `/api/v1/workspaces/${currentWs.id}/capability-policy`,
      body,
      api.csrf
    );
    if (res.ok && res.data && res.data.data) {
      if (res.data.data.defaults) capabilityPolicyDefaults = res.data.data.defaults;
      populateCapabilityPolicyForm(res.data.data.policy);
      toast("Capability policy saved", true);
    } else {
      toast(errMsg(res.data, "Failed to save capability policy"), false);
    }
  });
  $("btn-refresh-cap-probes")?.addEventListener("click", () => loadCapabilityProbes());
  $("ws-cap-probe-cancel-edit")?.addEventListener("click", () => resetProbeForm());
  $("ws-capability-probe-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const f = e.target;
    const payload = {
      probe_key: f.probe_key.value.trim(),
      command_id: f.command_id.value,
      min_reasoning: f.min_reasoning.value,
      reputation_bypass_rate: Number(f.reputation_bypass_rate.value),
      reputation_bypass_min_samples: Number(f.reputation_bypass_min_samples.value),
      ttl_ms: Number(f.ttl_ms.value),
      description: f.description.value.trim(),
      enabled: Boolean(f.enabled.checked),
    };
    if (!payload.probe_key || !payload.command_id) {
      toast("Probe key and workspace command are required", false);
      return;
    }
    const res = editingProbeId
      ? await api.patch(
          `/api/v1/workspaces/${currentWs.id}/capability-probes/${encodeURIComponent(editingProbeId)}`,
          payload,
          api.csrf
        )
      : await api.post(
          `/api/v1/workspaces/${currentWs.id}/capability-probes`,
          payload,
          api.csrf
        );
    if (res.ok) {
      toast(editingProbeId ? "Capability probe updated" : "Capability probe created", true);
      resetProbeForm();
      await loadCapabilityProbes();
    } else {
      toast(errMsg(res.data, "Failed to save capability probe"), false);
    }
  });
  $("cw-watch-kind")?.addEventListener("change", (e) => {
    const symInput = $("cw-target-symbol");
    if (!symInput) return;
    const isFile = e.target.value === "file";
    symInput.disabled = isFile;
    if (isFile) symInput.value = "";
  });
  $("ws-contract-watcher-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs) return;
    const f = e.target;
    const provider_workspace_id = f.provider_workspace_id.value.trim();
    const watch_kind = f.watch_kind.value;
    const target_path = f.target_path.value.trim();
    const target_symbol = watch_kind === "symbol" ? f.target_symbol.value.trim() : "";
    const auto_request_ticket = Boolean(f.auto_request_ticket.checked);
    if (!provider_workspace_id || !target_path) {
      toast("Provider workspace and target path are required", false);
      return;
    }
    if (watch_kind === "symbol" && !target_symbol) {
      toast("Target symbol is required for AST symbol watches", false);
      return;
    }
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/contract-watchers`,
      {
        provider_workspace_id,
        watch_kind,
        target_path,
        target_symbol,
        auto_request_ticket,
        enabled: true,
      },
      api.csrf
    );
    if (res.ok) {
      toast("Contract watcher added", true);
      f.target_path.value = "";
      f.target_symbol.value = "";
      await loadContractWatchers();
    } else {
      toast(errMsg(res.data, "Failed to add contract watcher"), false);
    }
  });
  $("btn-td-refresh-diff")?.addEventListener("click", () => {
    if (selectedTicketId) loadTicketDiff(selectedTicketId);
  });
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

  $("ticket-parity-review-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
  });
  const submitParityReview = async (decision) => {
    if (!currentWs || !selectedTicketId) return;
    const form = $("ticket-parity-review-form");
    const note = form && form.note ? form.note.value.trim() : "";
    if (decision === "reject" && !note) {
      toast("Operator note is required when rejecting a commit parity review", false);
      if (form && form.note) form.note.focus();
      return;
    }
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/parity-review`,
      { decision, note },
      api.csrf
    );
    if (res.ok) {
      if (form && form.note) form.note.value = "";
      toast(
        decision === "approve"
          ? "Commit parity approved (single-use SHA-256 token bound; ticket thawed)"
          : "Commit parity rejected and operator note sent to AI",
        true
      );
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to submit commit parity review"), false);
    }
  };
  $("btn-td-parity-approve")?.addEventListener("click", () => submitParityReview("approve"));
  $("btn-td-parity-reject")?.addEventListener("click", () => submitParityReview("reject"));

  $("ticket-override-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentWs || !selectedTicketId) return;
    const f = e.target;
    const reason = f.reason.value.trim();
    if (!reason) {
      toast("Override reason is required", false);
      return;
    }
    const markDone = Boolean(f.mark_done && f.mark_done.checked);
    const res = await api.post(
      `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(selectedTicketId)}/override-verification`,
      { reason, mark_done: markDone },
      api.csrf
    );
    if (res.ok) {
      f.reason.value = "";
      toast(
        markDone
          ? "Verification gate overridden and ticket marked done"
          : "Verification gate override recorded in audit log",
        true
      );
      await loadTickets();
    } else {
      toast(errMsg(res.data, "Failed to override verification gate"), false);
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

  bindWorkspaceCommands();
  bindRawAssets();
  if (typeof initOrphanDirs === "function") initOrphanDirs();
  if (typeof initWebauthn === "function") initWebauthn();
  bindTunnelHosts();
  if (typeof bindUpdates === "function") bindUpdates();
}

