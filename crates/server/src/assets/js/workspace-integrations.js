// MCP Studio Control Plane UI — Cloudflare Remote Tunnel and Agent Support settings module.
// ---------------------------------------------------------------- Cloudflare Remote Tunnel API UI (F36)

function setCfRemoteMsg(prefix, text, tone = "neutral") {
  const el = $(`${prefix}-msg`);
  if (!el) return;
  el.textContent = text || "";
  el.hidden = !text;
  el.classList.toggle("is-error", Boolean(text && tone === "error"));
  el.classList.toggle("is-ok", Boolean(text && tone === "ok"));
}

function syncCfRemoteDnsFields(prefix) {
  const form = $(`${prefix}-remote-form`);
  const dnsWrap = $(`${prefix}-dns-fields`);
  if (!form) return;
  const manage = form.manage_dns.checked;
  if (dnsWrap) dnsWrap.hidden = !manage;
}

function renderCfRemoteView(prefix, payload) {
  const form = $(`${prefix}-remote-form`);
  if (!form || !payload) return;
  const cfg = payload.config || {};
  const res = payload.resolved || {};
  if (prefix === "px-cf") {
    currentProxyCfSyncStatus = cfg.last_sync_status || "never";
  }

  const tokBadge = $(`${prefix}-global-token-badge`);
  if (tokBadge) {
    if (res.api_token_source && res.api_token_source !== "none") {
      tokBadge.className = "badge badge-emerald";
      tokBadge.textContent = res.api_token_source === "override" ? "Token Saved (Override)" : "Token Ready (Global)";
    } else {
      tokBadge.className = "badge badge-amber";
      tokBadge.textContent = "Token not set";
    }
  }
  const accOut = $(`${prefix}-global-account`);
  if (accOut) {
    accOut.textContent = res.account_id
      ? `${res.account_id} (${res.account_id_source})`
      : "Not set — configure in Global Settings";
  }
  const tunOut = $(`${prefix}-global-tunnel`);
  if (tunOut) {
    tunOut.textContent = res.tunnel_id
      ? `${res.tunnel_id} (${res.tunnel_id_source})`
      : "Not set — configure in Global Settings";
  }

  setCfZoneOptions(form, [], cfg.zone_id || "", cfg.zone_name || "");
  form.subdomain.value = cfg.subdomain || "";
  form.origin_scheme.value = cfg.origin_scheme || "http";
  const host = cfg.origin_host === "[::1]" ? "::1" : (cfg.origin_host || "127.0.0.1");
  form.origin_host.value = ["127.0.0.1", "localhost", "::1"].includes(host) ? host : "127.0.0.1";
  form.dataset.savedHostname = res.hostname || "";
  form.origin_port_override.value =
    cfg.origin_port_override != null ? String(cfg.origin_port_override) : "";
  form.auto_sync_port.checked = cfg.auto_sync_port !== false;
  form.manage_dns.checked = cfg.manage_dns !== false;

  applyCfOriginRequestFields(form, cfg);

  syncCfRemoteDnsFields(prefix);

  const effOrigin = $(`${prefix}-effective-origin`);
  if (effOrigin) {
    effOrigin.textContent =
      res.effective_service_url || "(start listener or set preferred/override port)";
  }
  syncCfHostnamePreview(prefix);

  const syncBadge = $(`${prefix}-sync-badge`);
  const summary = $(`${prefix}-sync-summary`);
  if (cfg.last_sync_status === "synced") {
    if (syncBadge) {
      syncBadge.className = "badge badge-emerald";
      syncBadge.textContent = "Synced";
    }
    if (summary) {
      const target =
        cfg.last_synced_service && cfg.last_synced_hostname
          ? `${cfg.last_synced_service} -> ${cfg.last_synced_hostname}`
          : "Remote ingress and DNS synced";
      summary.textContent = `Last synced: ${target}`;
    }
  } else if (cfg.last_sync_status === "error") {
    if (syncBadge) {
      syncBadge.className = "badge badge-rose";
      syncBadge.textContent = "Sync error";
    }
    if (summary) {
      summary.textContent = cfg.last_sync_error
        ? `Last sync failed: ${cfg.last_sync_error}`
        : "Last Cloudflare API sync failed.";
    }
  } else {
    if (syncBadge) {
      syncBadge.className = "badge badge-slate";
      syncBadge.textContent = "Not synced";
    }
    if (summary) {
      summary.textContent =
        "Push public domain DNS CNAME, localhost listener port, TTL, and originRequest timeouts directly via Cloudflare API v4.";
    }
  }
}

function cfOptionalInt(input) {
  if (!input) return null;
  const raw = String(input.value || "").trim();
  if (!raw) return null;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

const CF_ORIGIN_FIELD_GROUPS = {
  http: ["http_host_header"],
  tls: ["tls_timeout_secs", "no_tls_verify"],
  connection: [
    "connect_timeout_secs",
    "keep_alive_timeout_secs",
    "keep_alive_connections",
    "tcp_keep_alive_secs",
    "no_happy_eyeballs",
  ],
};

function updateCfOriginRequestBadges(form) {
  if (!form) return;
  let total = 0;
  for (const [group, names] of Object.entries(CF_ORIGIN_FIELD_GROUPS)) {
    let count = 0;
    for (const name of names) {
      const ctrl = form[name];
      if (!ctrl) continue;
      if (ctrl.type === "checkbox") {
        if (ctrl.checked) count += 1;
      } else if (String(ctrl.value || "").trim() !== "") {
        count += 1;
      }
    }
    total += count;
    const badge = form.querySelector(`[data-cf-origin-group="${group}"] [data-cf-origin-badge]`);
    if (badge) {
      badge.className = count > 0 ? "badge badge-accent" : "badge badge-slate";
      badge.textContent = count > 0 ? `${count} customized` : "Using defaults";
    }
  }
  const totalBadge = form.querySelector("[data-cf-origin-total-badge]");
  if (totalBadge) {
    totalBadge.className = total > 0 ? "badge badge-accent" : "badge badge-slate";
    totalBadge.textContent = total > 0 ? `${total} customized` : "Using defaults";
  }
}

function applyCfOriginRequestFields(form, cfg = {}) {
  if (!form) return;
  for (const name of [
    "connect_timeout_secs",
    "tls_timeout_secs",
    "tcp_keep_alive_secs",
    "keep_alive_timeout_secs",
    "keep_alive_connections",
  ]) {
    if (form[name]) {
      form[name].value = cfg[name] != null ? String(cfg[name]) : "";
    }
  }
  if (form.http_host_header) form.http_host_header.value = cfg.http_host_header || "";
  if (form.no_tls_verify) form.no_tls_verify.checked = Boolean(cfg.no_tls_verify);
  if (form.no_happy_eyeballs) form.no_happy_eyeballs.checked = Boolean(cfg.no_happy_eyeballs);
  updateCfOriginRequestBadges(form);
}

function collectCfOriginRequestFields(form) {
  return {
    connect_timeout_secs: cfOptionalInt(form.connect_timeout_secs),
    tls_timeout_secs: cfOptionalInt(form.tls_timeout_secs),
    tcp_keep_alive_secs: cfOptionalInt(form.tcp_keep_alive_secs),
    keep_alive_timeout_secs: cfOptionalInt(form.keep_alive_timeout_secs),
    keep_alive_connections: cfOptionalInt(form.keep_alive_connections),
    http_host_header: form.http_host_header.value.trim() || null,
    no_tls_verify: Boolean(form.no_tls_verify.checked),
    no_happy_eyeballs: Boolean(form.no_happy_eyeballs.checked),
  };
}

function bindCfOriginRequestBadges(form) {
  if (!form) return;
  for (const names of Object.values(CF_ORIGIN_FIELD_GROUPS)) {
    for (const name of names) {
      const ctrl = form[name];
      if (!ctrl) continue;
      ctrl.addEventListener("input", () => updateCfOriginRequestBadges(form));
      ctrl.addEventListener("change", () => updateCfOriginRequestBadges(form));
    }
  }
  updateCfOriginRequestBadges(form);
}

function collectCfRemoteBody(prefix, extra = {}) {
  const f = $(`${prefix}-remote-form`);
  const portRaw = f.origin_port_override.value.trim();
  return {
    zone_id: f.zone_id.value.trim() || null,
    zone_name: selectedCfZoneName(f) || null,
    subdomain: f.subdomain.value.trim().toLowerCase() || null,
    origin_scheme: f.origin_scheme.value || "http",
    origin_host: f.origin_host.value || "127.0.0.1",
    origin_port_override: portRaw ? parseInt(portRaw, 10) : null,
    auto_sync_port: f.auto_sync_port.checked,
    manage_dns: f.manage_dns.checked,
    dns_proxied: true,
    dns_ttl: 1,
    ...collectCfOriginRequestFields(f),
    ...extra,
  };
}

function selectedCfZoneName(form) {
  const opt = form.zone_id.options[form.zone_id.selectedIndex];
  return (opt && opt.value && opt.dataset.zoneName) || "";
}

function setCfZoneOptions(form, zones, selectedId, selectedName) {
  const sel = form.zone_id;
  sel.replaceChildren();
  const list = zones.slice();
  if (selectedId && selectedName && !list.some((z) => z.id === selectedId)) {
    list.unshift({ id: selectedId, name: selectedName, external_count: 0, managed_count: 0 });
  }
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = list.length ? "Select a domain" : "Load domains first";
  sel.appendChild(placeholder);
  for (const z of list) {
    const o = document.createElement("option");
    o.value = z.id;
    o.dataset.zoneName = z.name;
    const ext = Number(z.external_count || 0);
    o.textContent = ext > 0 ? `${z.name} (${ext} external)` : z.name;
    sel.appendChild(o);
  }
  sel.value = list.some((z) => z.id === selectedId) ? selectedId : "";
}

function renderCfDiscoveredRoutes(prefix, routes) {
  const form = $(`${prefix}-remote-form`);
  const box = $(`${prefix}-routes-box`);
  const countEl = $(`${prefix}-routes-count`);
  const listEl = $(`${prefix}-routes-list`);
  const filterSel = $(`${prefix}-routes-filter`);
  if (!box || !listEl) return;
  const allItems = Array.isArray(routes)
    ? routes
    : (Array.isArray(form?._cfDiscoveredRoutes) ? form._cfDiscoveredRoutes : []);
  if (!allItems.length) {
    box.hidden = true;
    listEl.replaceChildren();
    return;
  }
  box.hidden = false;
  const mode = filterSel ? filterSel.value : "all";
  const items = mode === "managed"
    ? allItems.filter((r) => r.ownership !== "external")
    : allItems;
  if (countEl) {
    countEl.textContent = mode === "managed"
      ? `${items.length} / ${allItems.length}`
      : String(allItems.length);
  }
  listEl.replaceChildren();
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "item-row";
    const empty = document.createElement("span");
    empty.className = "muted xs";
    empty.textContent = "No MCP Studio managed routes found yet.";
    li.appendChild(empty);
    listEl.appendChild(li);
    return;
  }
  for (const r of items) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const hostEl = document.createElement("code");
    hostEl.textContent = r.hostname;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    const targetPart = r.target ? ` -> ${r.target}` : "";
    const typePart = r.record_type ? ` (${r.record_type})` : "";
    meta.textContent = `${r.owner_label}${typePart}${targetPart}`;
    main.append(hostEl, meta);

    const actions = document.createElement("div");
    actions.className = "item-row-actions";
    const badge = document.createElement("span");
    if (r.ownership === "external") {
      badge.className = "badge badge-rose";
      badge.textContent = "External";
    } else if (r.ownership === "self") {
      badge.className = "badge badge-emerald";
      badge.textContent = "This Service";
    } else if (r.ownership === "mcp_studio_orphan") {
      badge.className = "badge badge-amber";
      badge.textContent = "Orphaned";
    } else {
      badge.className = "badge badge-slate";
      badge.textContent = r.owner_label;
    }
    actions.appendChild(badge);
    if (r.ownership === "mcp_studio_orphan" && form?._cfApiPath) {
      const cleanBtn = document.createElement("button");
      cleanBtn.type = "button";
      cleanBtn.className = "btn btn-danger-soft btn-xs";
      cleanBtn.textContent = "Clean Up";
      cleanBtn.addEventListener("click", async () => {
        cleanBtn.disabled = true;
        cleanBtn.textContent = "Cleaning...";
        try {
          const res = await api.post(
            `${form._cfApiPath}/cleanup-orphan`,
            { hostname: r.hostname, zone_id: r.zone_id || null },
            api.csrf,
          );
          if (!res.ok || !res.data || !res.data.data) {
            const msg = errMsg(res.data, `Failed to clean up '${r.hostname}'.`);
            setCfRemoteMsg(prefix, msg, "error");
            toast(msg, false);
            return;
          }
          const d = res.data.data;
          const summary = `Cleaned up orphaned route '${d.hostname}' (ingress: ${d.ingress_action}, DNS: ${d.dns_action}).`;
          toast(summary, true);
          await loadCfZones(form._cfApiPath, prefix);
          setCfRemoteMsg(prefix, summary, "ok");
        } finally {
          cleanBtn.disabled = false;
          cleanBtn.textContent = "Clean Up";
        }
      });
      actions.appendChild(cleanBtn);
    }
    li.append(main, actions);
    listEl.appendChild(li);
  }
}

function syncCfHostnamePreview(prefix) {
  const form = $(`${prefix}-remote-form`);
  const effHost = $(`${prefix}-effective-hostname`);
  const warnEl = $(`${prefix}-external-warn`);
  const syncBtn = $(`${prefix}-btn-sync`);
  const saveBtn = form?.querySelector('button[type="submit"]');
  if (!form || !effHost) return;
  const sub = form.subdomain.value.trim().toLowerCase();
  const zone = selectedCfZoneName(form);
  const candidate = sub && zone ? `${sub}.${zone}` : "";

  const routes = Array.isArray(form._cfDiscoveredRoutes) ? form._cfDiscoveredRoutes : [];
  const conflict = candidate
    ? routes.find((r) => r.hostname === candidate && r.ownership !== "self")
    : null;

  if (conflict) {
    const isExternal = conflict.ownership === "external";
    const isOrphan = conflict.ownership === "mcp_studio_orphan";
    effHost.textContent = `${candidate} — ${
      isExternal ? "External (Rejected)" : isOrphan ? "Orphaned (Clean Up Required)" : `${conflict.owner_label} (In Use)`
    }`;
    if (warnEl) {
      warnEl.hidden = false;
      warnEl.textContent = isExternal
        ? `Rejected: '${candidate}' is marked External (already used by another project outside MCP Studio). Choose a dedicated subdomain.`
        : isOrphan
          ? `Rejected: '${candidate}' belongs to a deleted MCP Studio service (${conflict.owner_label}). Click "Clean Up" in the route list below to remove it first.`
          : `Rejected: '${candidate}' is already assigned to ${conflict.owner_label}. Choose a dedicated subdomain.`;
    }
    if (saveBtn) saveBtn.disabled = true;
    if (syncBtn) syncBtn.disabled = true;
    return;
  }

  if (warnEl) {
    warnEl.hidden = true;
    warnEl.textContent = "";
  }
  if (saveBtn) saveBtn.disabled = false;
  if (syncBtn) syncBtn.disabled = false;

  if (candidate) {
    effHost.textContent = `${candidate} (CNAME locked)`;
  } else {
    effHost.textContent = form.dataset.savedHostname || "(enter a subdomain and select a domain)";
  }
}

async function loadCfZones(apiPath, prefix) {
  const form = $(`${prefix}-remote-form`);
  const btn = $(`${prefix}-btn-load-zones`);
  if (!form) return;
  form._cfApiPath = apiPath;
  if (btn) btn.disabled = true;
  try {
    const res = await api.get(`${apiPath}/zones`);
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, "Failed to load Cloudflare domains.");
      setCfRemoteMsg(prefix, msg, "error");
      toast(msg, false);
      return;
    }
    const zones = Array.isArray(res.data.data.zones) ? res.data.data.zones : [];
    const routes = Array.isArray(res.data.data.routes) ? res.data.data.routes : [];
    form._cfDiscoveredRoutes = routes;
    setCfZoneOptions(form, zones, form.zone_id.value, selectedCfZoneName(form));
    renderCfDiscoveredRoutes(prefix, routes);
    syncCfHostnamePreview(prefix);
    const extCount = routes.filter((r) => r.ownership === "external").length;
    const orphanCount = routes.filter((r) => r.ownership === "mcp_studio_orphan").length;
    const notes = [];
    if (extCount) notes.push(`${extCount} external route(s) protected`);
    if (orphanCount) notes.push(`${orphanCount} orphaned route(s) ready to clean up`);
    const summaryNote = zones.length
      ? `${zones.length} authorized domain(s) loaded${notes.length ? ` (${notes.join(", ")})` : ""}.`
      : "No active domains are available for this token.";
    setCfRemoteMsg(prefix, summaryNote, zones.length ? "ok" : "error");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadCfRemotePanel(apiPath, prefix) {
  const res = await api.get(apiPath);
  if (res.ok && res.data && res.data.data) {
    renderCfRemoteView(prefix, res.data.data);
  }
}

async function saveCfRemotePanel(apiPath, prefix, extra = {}, silent = false) {
  const body = collectCfRemoteBody(prefix, extra);
  const res = await api.put(apiPath, body, api.csrf);
  if (!res.ok || !res.data || !res.data.data) {
    const msg = errMsg(res.data, "Failed to save Cloudflare remote settings.");
    setCfRemoteMsg(prefix, msg, "error");
    if (!silent) toast(msg, false);
    return false;
  }
  renderCfRemoteView(prefix, res.data.data);
  if (!silent) {
    setCfRemoteMsg(prefix, "Remote Cloudflare settings saved.", "ok");
    toast("Cloudflare remote settings saved", true);
  }
  return true;
}

async function runCfRemoteSync(apiPath, prefix, beforeSyncHook = null, onAfterSave = null) {
  const syncBtn = $(`${prefix}-btn-sync`);
  if (syncBtn) {
    syncBtn.disabled = true;
    syncBtn.textContent = "Syncing...";
  }
  setCfRemoteMsg(prefix, "Syncing ingress rules and DNS CNAME to Cloudflare...", "neutral");

  try {
    if (beforeSyncHook) {
      const preOk = await beforeSyncHook();
      if (!preOk) return null;
    }
    const saved = await saveCfRemotePanel(apiPath, prefix, {}, true);
    if (!saved) return null;
    if (onAfterSave) onAfterSave();

    const res = await api.post(`${apiPath}/sync`, {}, api.csrf);
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, "Cloudflare sync failed.");
      setCfRemoteMsg(prefix, msg, "error");
      toast(msg, false);
      await loadCfRemotePanel(apiPath, prefix);
      return null;
    }
    const d = res.data.data;
    if (d.remote) renderCfRemoteView(prefix, d.remote);
    const s = d.sync || {};
    const dnsNote =
      s.dns_action === "skipped"
        ? "DNS skipped"
        : `DNS CNAME ${s.dns_action} (TTL ${s.effective_dns_ttl === 1 ? "Auto" : `${s.effective_dns_ttl}s`})`;
    const summary = `Synced ${s.service_url} -> ${s.hostname} (${dnsNote}, ${s.preserved_sibling_rules || 0} sibling rules preserved).`;
    setCfRemoteMsg(prefix, summary, "ok");
    toast("Synced tunnel ingress & DNS to Cloudflare", true);
    return d;
  } finally {
    if (syncBtn) {
      syncBtn.disabled = false;
      syncBtn.textContent = "Sync to Cloudflare Now";
    }
  }
}

async function loadWorkspaceCfRemote() {
  if (!currentWs) return;
  await loadCfRemotePanel(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/tunnel/cloudflare`, "ws-cf");
}

async function loadProxyCfRemote() {
  if (!currentProxy) return;
  const res = await api.get(`/api/v1/proxies/${encodeURIComponent(currentProxy.id)}/tunnel/cloudflare`);
  if (res.ok && res.data && res.data.data) {
    const cfg = res.data.data.config || {};
    currentProxyCfSyncStatus = cfg.last_sync_status || "never";
    renderCfRemoteView("px-cf", res.data.data);
  }
}

function renderGlobalCfSettings(data) {
  const form = $("global-cf-form");
  if (!form || !data) return;
  form.api_token.value = "";
  const badge = $("global-cf-token-badge");
  const clearBtn = $("global-cf-btn-clear-token");
  if (data.has_api_token) {
    if (badge) {
      badge.className = "badge badge-emerald";
      badge.textContent = "Token saved";
    }
    form.api_token.placeholder = "Global token saved (enter a new one to replace)";
    if (clearBtn) clearBtn.hidden = false;
  } else {
    if (badge) {
      badge.className = "badge badge-amber";
      badge.textContent = "Token not set";
    }
    form.api_token.placeholder = "Paste scoped Cloudflare API Token";
    if (clearBtn) clearBtn.hidden = true;
  }
  form.account_id.value = data.account_id || "";
  form.tunnel_id.value = data.tunnel_id || "";

  const v = data.verification || {};
  const vBadge = $("global-cf-verify-badge");
  const chkActive = $("global-cf-chk-active");
  const chkPriv = $("global-cf-chk-priv");
  const chkTun = $("global-cf-chk-tunnel");
  const reasonEl = $("global-cf-verify-reason");

  if (vBadge) {
    const toneMap = {
      verified: "badge badge-emerald",
      partial: "badge badge-amber",
      overprivileged: "badge badge-rose",
      auth_error: "badge badge-rose",
      not_configured: "badge badge-slate",
    };
    vBadge.className = toneMap[v.state] || "badge badge-slate";
    vBadge.textContent = v.summary || "Unchecked";
  }
  const chks = v.checks || {};
  if (chkActive) {
    chkActive.className = chks.token_active ? "badge badge-emerald" : "badge badge-slate";
    chkActive.textContent = chks.token_active ? "Active" : (data.has_api_token ? "Failed" : "Not set");
  }
  if (chkPriv) {
    if (v.state === "overprivileged") {
      chkPriv.className = "badge badge-rose";
      chkPriv.textContent = "Rejected (Overprivileged)";
    } else if (chks.least_privilege) {
      chkPriv.className = "badge badge-emerald";
      chkPriv.textContent = "Passed";
    } else {
      chkPriv.className = "badge badge-slate";
      chkPriv.textContent = "Unchecked";
    }
  }
  if (chkTun) {
    if (chks.tunnel_access === "verified") {
      chkTun.className = "badge badge-emerald";
      chkTun.textContent = "Verified";
    } else if (chks.tunnel_access === "failed") {
      chkTun.className = "badge badge-rose";
      chkTun.textContent = "Rejected";
    } else {
      chkTun.className = "badge badge-slate";
      chkTun.textContent = "Unchecked";
    }
  }
  if (reasonEl) {
    reasonEl.textContent = v.reason || "";
    reasonEl.classList.toggle("is-error", v.state === "overprivileged" || v.state === "auth_error");
    reasonEl.classList.toggle("is-ok", v.state === "verified");
  }

  const syncList = $("global-cf-sync-list");
  if (syncList) {
    syncList.replaceChildren();
    const targets = Array.isArray(data.sync_targets) ? data.sync_targets : [];
    if (!targets.length) {
      const li = document.createElement("li");
      li.className = "item-row";
      const span = document.createElement("span");
      span.className = "muted xs";
      span.textContent = "No workspaces or proxies have configured Cloudflare Remote Tunnel yet.";
      li.appendChild(span);
      syncList.appendChild(li);
    } else {
      for (const t of targets) {
        const li = document.createElement("li");
        li.className = "item-row";
        const main = document.createElement("div");
        main.className = "item-row-main";
        const title = document.createElement("strong");
        title.textContent = `[${t.owner_type}] ${t.owner_name}${t.hostname ? ` (${t.hostname})` : ""}`;
        const sub = document.createElement("span");
        sub.className = "muted xs";
        if (t.last_sync_status === "synced") {
          sub.textContent = `Synced: ${t.last_synced_service || "-"} -> ${t.last_synced_hostname || "-"}`;
        } else if (t.last_sync_status === "error") {
          sub.className = "cf-remote-msg is-error xs";
          sub.textContent = t.last_sync_error || "Sync failed";
        } else {
          sub.textContent = `Provider: ${t.provider} — not synced yet`;
        }
        main.append(title, sub);

        const actions = document.createElement("div");
        actions.className = "item-row-actions";
        const b = document.createElement("span");
        if (t.last_sync_status === "synced") {
          b.className = "badge badge-emerald";
          b.textContent = "Synced";
        } else if (t.last_sync_status === "error") {
          b.className = "badge badge-rose";
          b.textContent = "Sync error";
        } else {
          b.className = "badge badge-slate";
          b.textContent = "Not synced";
        }
        actions.appendChild(b);
        li.append(main, actions);
        syncList.appendChild(li);
      }
    }
  }
}

async function loadGlobalCfSettings() {
  const res = await api.get("/api/v1/system/cloudflare");
  if (res.ok && res.data && res.data.data) {
    renderGlobalCfSettings(res.data.data);
  }
}

async function verifyGlobalCfSettings() {
  const btn = $("global-cf-btn-verify");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Verifying...";
  }
  try {
    const res = await api.post("/api/v1/system/cloudflare/verify", {}, api.csrf);
    if (res.ok && res.data && res.data.data) {
      renderGlobalCfSettings(res.data.data);
      const v = res.data.data.verification || {};
      toast(v.summary || "Verification complete", v.state === "verified");
    } else {
      toast(errMsg(res.data, "Verification failed"), false);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Re-verify Token & Tunnel";
    }
  }
}

async function saveGlobalCfSettings(extra = {}) {
  const form = $("global-cf-form");
  if (!form) return false;
  const body = {
    account_id: form.account_id.value.trim() || null,
    tunnel_id: form.tunnel_id.value.trim() || null,
    ...extra,
  };
  const tok = form.api_token.value.trim();
  if (tok) body.api_token = tok;
  const res = await api.put("/api/v1/system/cloudflare", body, api.csrf);
  if (!res.ok || !res.data || !res.data.data) {
    const msg = errMsg(res.data, "Failed to save global Cloudflare settings.");
    setCfRemoteMsg("global-cf", msg, "error");
    toast(msg, false);
    return false;
  }
  renderGlobalCfSettings(res.data.data);
  setCfRemoteMsg("global-cf", "Global Cloudflare settings saved.", "ok");
  toast("Global Cloudflare settings saved", true);
  return true;
}

function parseAgentSupportList(raw) {
  return String(raw || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function renderAgentSupportTestDiagnostics(diag, errorText = "") {
  const badge = $("agent-support-test-badge");
  const botEl = $("agent-support-chk-bot");
  const accEl = $("agent-support-chk-account");
  const permsEl = $("agent-support-chk-perms");
  const expEl = $("agent-support-chk-expiry");
  const reasonEl = $("agent-support-test-reason");

  if (!diag && !errorText) {
    if (badge) { badge.className = "badge badge-slate"; badge.textContent = "Untested"; }
    if (botEl) { botEl.className = "badge badge-slate"; botEl.textContent = "-"; }
    if (accEl) { accEl.className = "badge badge-slate"; accEl.textContent = "-"; }
    if (permsEl) { permsEl.className = "badge badge-slate"; permsEl.textContent = "-"; }
    if (expEl) { expEl.className = "badge badge-slate"; expEl.textContent = "-"; }
    if (reasonEl) {
      reasonEl.textContent = "";
      reasonEl.classList.remove("is-error", "is-ok");
    }
    return;
  }

  if (errorText) {
    if (badge) { badge.className = "badge badge-rose"; badge.textContent = "Failed"; }
    if (botEl) { botEl.className = "badge badge-rose"; botEl.textContent = "Failed"; }
    if (accEl) { accEl.className = "badge badge-slate"; accEl.textContent = "-"; }
    if (permsEl) { permsEl.className = "badge badge-slate"; permsEl.textContent = "-"; }
    if (expEl) { expEl.className = "badge badge-slate"; expEl.textContent = "-"; }
    if (reasonEl) {
      reasonEl.textContent = errorText;
      reasonEl.classList.add("is-error");
      reasonEl.classList.remove("is-ok");
    }
    return;
  }

  if (badge) {
    badge.className = diag.ok ? "badge badge-emerald" : "badge badge-rose";
    badge.textContent = diag.ok ? "Connected" : "Failed";
  }
  if (botEl) {
    botEl.className = "badge badge-emerald";
    botEl.textContent = diag.bot_login || diag.app_slug || diag.app_id || "Verified";
  }
  if (accEl) {
    accEl.className = "badge badge-emerald";
    accEl.textContent = diag.installation_account
      ? `${diag.installation_account} (#${diag.installation_id || ""})`
      : (diag.installation_id || "-");
  }
  if (permsEl) {
    const permsObj = diag.permissions && typeof diag.permissions === "object" ? diag.permissions : {};
    const issuesPerm = permsObj.issues || "none";
    const sel = diag.repository_selection || "unknown";
    const hasIssuesWrite = issuesPerm === "write";
    permsEl.className = hasIssuesWrite ? "badge badge-emerald" : "badge badge-amber";
    permsEl.textContent = `${sel} · issues:${issuesPerm}`;
  }
  if (expEl) {
    expEl.className = "badge badge-slate";
    expEl.textContent = diag.token_expires_at || "issued";
  }
  if (reasonEl) {
    const appLabel = diag.app_name || diag.app_slug || diag.app_id || "GitHub App";
    reasonEl.textContent = `Verified ${appLabel} (${diag.bot_login || "bot"}) installation #${diag.installation_id || "-"}.`;
    reasonEl.classList.remove("is-error");
    reasonEl.classList.add("is-ok");
  }
}

function renderAgentSupportSettings(data) {
  const form = $("agent-support-form");
  if (!form || !data) return;
  form.enabled.checked = Boolean(data.enabled);
  form.app_id.value = data.app_id || "";
  form.installation_id.value = data.installation_id || "";
  form.private_key.value = "";
  form.allowed_repos.value = Array.isArray(data.allowed_repos) ? data.allowed_repos.join("\n") : "";
  form.default_labels.value = Array.isArray(data.default_labels) ? data.default_labels.join(", ") : "";

  const badge = $("agent-support-key-badge");
  const maskedEl = $("agent-support-key-masked");
  const clearBtn = $("agent-support-btn-clear-key");
  if (data.has_private_key) {
    if (badge) {
      badge.className = "badge badge-emerald";
      badge.textContent = data.enabled ? "Configured & Enabled" : "Key saved (Disabled)";
    }
    if (maskedEl) maskedEl.textContent = data.private_key_masked || "•••••••• (PEM configured)";
    form.private_key.placeholder = "Private key saved (paste a new PEM to replace)";
    if (clearBtn) clearBtn.hidden = false;
  } else {
    if (badge) {
      badge.className = "badge badge-amber";
      badge.textContent = "Key not set";
    }
    if (maskedEl) maskedEl.textContent = "";
    form.private_key.placeholder = "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----";
    if (clearBtn) clearBtn.hidden = true;
  }
}

async function loadAgentSupportSettings() {
  const res = await api.get("/api/control/agent-support");
  if (res.ok && res.data && res.data.data) {
    renderAgentSupportSettings(res.data.data);
  }
}

async function saveAgentSupportSettings(extra = {}) {
  const form = $("agent-support-form");
  if (!form) return false;
  const body = {
    enabled: Boolean(form.enabled.checked),
    provider: "github_app",
    app_id: form.app_id.value.trim(),
    installation_id: form.installation_id.value.trim(),
    allowed_repos: parseAgentSupportList(form.allowed_repos.value),
    default_labels: parseAgentSupportList(form.default_labels.value),
    ...extra,
  };
  if (!extra.clear_private_key) {
    const pem = form.private_key.value.trim();
    if (pem) body.private_key = pem;
  }
  const res = await api.put("/api/control/agent-support", body, api.csrf);
  if (!res.ok || !res.data || !res.data.data) {
    const msg = errMsg(res.data, "Failed to save Agent Support settings.");
    setCfRemoteMsg("agent-support", msg, "error");
    toast(msg, false);
    return false;
  }
  renderAgentSupportSettings(res.data.data);
  if (extra.clear_private_key) {
    renderAgentSupportTestDiagnostics(null);
  }
  const okMsg = extra.clear_private_key
    ? "Stored private key cleared and Agent Support settings updated."
    : "Agent Support settings saved.";
  setCfRemoteMsg("agent-support", okMsg, "ok");
  toast(okMsg, true);
  return true;
}

async function testAgentSupportConnection() {
  const form = $("agent-support-form");
  const btn = $("agent-support-btn-test");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Testing...";
  }
  try {
    const body = {};
    if (form) {
      const appId = form.app_id.value.trim();
      const instId = form.installation_id.value.trim();
      const pem = form.private_key.value.trim();
      if (appId) body.app_id = appId;
      if (instId) body.installation_id = instId;
      if (pem) body.private_key = pem;
    }
    const res = await api.post("/api/control/agent-support/test", body, api.csrf);
    if (res.ok && res.data && res.data.data) {
      const diag = res.data.data;
      renderAgentSupportTestDiagnostics(diag);
      const msg = `Connected as ${diag.bot_login || diag.app_slug || "GitHub App"}`;
      setCfRemoteMsg("agent-support", msg, "ok");
      toast(msg, true);
    } else {
      const msg = errMsg(res.data, "GitHub App connection test failed.");
      renderAgentSupportTestDiagnostics(null, msg);
      setCfRemoteMsg("agent-support", msg, "error");
      toast(msg, false);
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Test Connection";
    }
  }
}

