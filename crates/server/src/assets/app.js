// MCP Studio Control Plane UI — Entrypoint (loads after /assets/js/*.js; Zero CDN, CSP-safe).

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
  try {
    const status = await api.get("/api/v1/setup/status");
    const d = status.ok ? status.data.data : { setup_required: false };
    if (d.setup_required) { showView("view-setup"); return; }
    await loadDashboard();
  } catch {
    showView("view-login");
    const msgEl = $("login-msg");
    if (msgEl) msgEl.textContent = "Unable to reach the server. Please try again.";
  }
}

boot();
