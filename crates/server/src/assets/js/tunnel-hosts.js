// Global Menu: Standalone Tunnel Host (#tunnel-hosts, F41 / FR-16).
// Manages Cloudflare Remote Tunnel routes decoupled from workspaces and proxies.
// Strict CSP-safe DOM API only (createElement/textContent, zero web storage, zero inline styles, zero CDN).

let thItems = [];
let thScope = "tunnel_host";
let thSearchQuery = "";
let thGlobalInfo = { account_id: null, tunnel_id: null, has_api_token: false };
let thZones = [];
let thManagedRoutes = [];
let thEditingItem = null;
let thDeletingItem = null;
let thZonesLoaded = false;

function setThBanner(el, text, kind = "") {
  if (!el) return;
  el.textContent = text || "";
  el.hidden = !text;
  el.classList.remove("is-error", "is-ok");
  if (kind === "error") el.classList.add("is-error");
  if (kind === "ok") el.classList.add("is-ok");
}

function setThStatusMsg(text, kind = "") {
  setThBanner($("th-status-msg"), text, kind);
}

function setThFormMsg(text, kind = "") {
  setThBanner($("th-form-msg"), text, kind);
}

function thFormatOrigin(scheme, host, port) {
  if (!port) return "-";
  const cleanHost = (host || "127.0.0.1").trim();
  const formattedHost =
    cleanHost.includes(":") && !cleanHost.startsWith("[") ? `[${cleanHost}]` : cleanHost;
  return `${scheme || "http"}://${formattedHost}:${port}`;
}

function thFormatTimestamp(ms) {
  if (!ms) return "";
  try {
    return new Date(ms).toLocaleString();
  } catch (err) {
    console.warn("[tunnel-hosts] failed to format timestamp", {
      value: ms,
      error: err instanceof Error ? err.message : String(err),
    });
    return "";
  }
}

function renderTunnelHostsGlobal(global) {
  thGlobalInfo = global || { account_id: null, tunnel_id: null, has_api_token: false };
  const accEl = $("th-global-account");
  const tunEl = $("th-global-tunnel");
  const tokBadge = $("th-global-token-badge");
  if (accEl) accEl.textContent = thGlobalInfo.account_id || "Not set";
  if (tunEl) tunEl.textContent = thGlobalInfo.tunnel_id || "Not set";
  if (tokBadge) {
    if (thGlobalInfo.has_api_token) {
      tokBadge.className = "badge badge-emerald";
      tokBadge.textContent = "Token ready";
    } else {
      tokBadge.className = "badge badge-amber";
      tokBadge.textContent = "Token not set";
    }
  }
}

function thSyncBadge(item) {
  const badge = document.createElement("span");
  const st = item.last_sync_status || "never";
  if (st === "synced") {
    badge.className = "badge badge-emerald";
    badge.textContent = "Synced";
  } else if (st === "error") {
    badge.className = "badge badge-rose";
    badge.textContent = "Sync error";
    if (item.last_sync_error) badge.title = item.last_sync_error;
  } else {
    badge.className = "badge badge-slate";
    badge.textContent = "Not synced";
  }
  return badge;
}

function thOwnerBadge(item) {
  const badge = document.createElement("span");
  if (item.owner_type === "tunnel_host") {
    badge.className = "badge badge-accent";
    badge.textContent = "Tunnel Host";
  } else if (item.owner_type === "workspace") {
    badge.className = "badge badge-blue";
    badge.textContent = "Workspace";
  } else if (item.owner_type === "proxy") {
    badge.className = "badge badge-sky";
    badge.textContent = "Proxy";
  } else {
    badge.className = "badge badge-slate";
    badge.textContent = item.owner_type || "Managed";
  }
  return badge;
}

function thMatchesSearch(item, q) {
  if (!q) return true;
  const hay = [
    item.label,
    item.slug,
    item.description,
    item.hostname,
    item.effective_service_url,
    item.managed_dns_comment,
    item.owner_type,
    item.owner_name,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

function renderTunnelHostsList() {
  const listEl = $("th-list");
  const emptyEl = $("th-empty");
  const emptyTitle = $("th-empty-title");
  const emptyDesc = $("th-empty-desc");
  const summaryEl = $("th-summary-text");
  if (!listEl || !emptyEl) return;

  listEl.replaceChildren();
  const q = thSearchQuery.trim().toLowerCase();
  const managedOnly = thItems.filter((item) =>
    item && (item.owner_type === "tunnel_host" || item.owner_type === "workspace" || item.owner_type === "proxy")
  );
  const visible = managedOnly.filter((item) => thMatchesSearch(item, q));

  if (summaryEl) {
    if (thScope === "all_managed") {
      summaryEl.textContent = `${visible.length} of ${managedOnly.length} MCP Studio managed route(s)`;
    } else {
      summaryEl.textContent = `${visible.length} standalone tunnel host(s)`;
    }
  }

  if (visible.length === 0) {
    emptyEl.hidden = false;
    if (emptyTitle && emptyDesc) {
      if (q) {
        emptyTitle.textContent = "No matching routes";
        emptyDesc.textContent = "Clear the search filter or switch the scope dropdown.";
      } else if (thScope === "all_managed") {
        emptyTitle.textContent = "No MCP Studio managed routes yet";
        emptyDesc.textContent = "Create a Tunnel Host or configure Cloudflare Remote Tunnel on a workspace or proxy.";
      } else {
        emptyTitle.textContent = "No tunnel hosts yet";
        emptyDesc.textContent = "Click Add Tunnel Host to publish a local loopback service via Cloudflare Tunnel.";
      }
    }
    return;
  }

  emptyEl.hidden = true;

  for (const item of visible) {
    const isSelf = item.owner_type === "tunnel_host" && !item.readonly;
    const row = document.createElement("div");
    row.className = "th-row";

    // Col 1: Label, badges, description & DNS comment tag
    const cMain = document.createElement("div");
    cMain.className = "th-row-main";

    const titleLine = document.createElement("div");
    titleLine.className = "th-title-line";
    const nameEl = document.createElement("span");
    nameEl.className = "ws-row-name";
    nameEl.textContent = item.label || item.slug || item.id;
    titleLine.append(nameEl, thOwnerBadge(item), thSyncBadge(item));
    if (!item.enabled) {
      const disBadge = document.createElement("span");
      disBadge.className = "badge badge-amber";
      disBadge.textContent = "Disabled";
      titleLine.appendChild(disBadge);
    }
    cMain.appendChild(titleLine);

    if (item.description) {
      const descEl = document.createElement("span");
      descEl.className = "ws-row-sub";
      descEl.textContent = item.description;
      cMain.appendChild(descEl);
    }

    const commentLine = document.createElement("div");
    commentLine.className = "th-comment-line";
    const commentCode = document.createElement("code");
    commentCode.className = "th-comment-code";
    commentCode.textContent = item.managed_dns_comment || "";
    commentLine.appendChild(commentCode);
    if (item.last_synced_at) {
      const syncedAt = document.createElement("span");
      syncedAt.className = "muted xs";
      syncedAt.textContent = `Last sync: ${thFormatTimestamp(item.last_synced_at)}`;
      commentLine.appendChild(syncedAt);
    }
    cMain.appendChild(commentLine);

    if (item.last_sync_status === "error" && item.last_sync_error) {
      const errLine = document.createElement("span");
      errLine.className = "cf-remote-msg is-error xs";
      errLine.textContent = item.last_sync_error;
      cMain.appendChild(errLine);
    }

    // Col 2: Public Hostname & Local Origin
    const cRoute = document.createElement("div");
    cRoute.className = "th-route-col";
    const hostCode = document.createElement("code");
    hostCode.className = "th-host-code";
    hostCode.textContent = item.hostname || "(hostname not set)";
    const originCode = document.createElement("code");
    originCode.className = "muted xs";
    originCode.textContent = item.effective_service_url || thFormatOrigin(item.origin_scheme, item.origin_host, item.origin_port);
    cRoute.append(hostCode, originCode);

    // Col 3: Actions
    const cAct = document.createElement("div");
    cAct.className = "ws-row-actions";

    if (isSelf) {
      const syncBtn = document.createElement("button");
      syncBtn.type = "button";
      syncBtn.className = "btn btn-primary btn-sm";
      syncBtn.disabled = !item.ready_to_sync;
      if (!item.enabled) {
        syncBtn.title = "Enable this tunnel host before syncing.";
      } else if (!thGlobalInfo.has_api_token) {
        syncBtn.title = "Configure Global Settings Cloudflare API Token first.";
      } else if (!item.hostname) {
        syncBtn.title = "Set subdomain and domain before syncing.";
      }
      syncBtn.append(makeIcon("refresh"));
      const syncLbl = document.createElement("span");
      syncLbl.textContent = "Sync";
      syncBtn.appendChild(syncLbl);
      syncBtn.addEventListener("click", () => syncTunnelHost(item, syncBtn));

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.append(makeIcon("sliders"));
      const editLbl = document.createElement("span");
      editLbl.textContent = "Edit";
      editBtn.appendChild(editLbl);
      editBtn.addEventListener("click", () => openTunnelHostModal(item));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-soft btn-sm";
      delBtn.setAttribute("aria-label", `Delete ${item.label || item.id}`);
      delBtn.append(makeIcon("trash"));
      delBtn.addEventListener("click", () => openDeleteTunnelHostModal(item));

      cAct.append(syncBtn, editBtn, delBtn);
    } else {
      const roBadge = document.createElement("span");
      roBadge.className = "badge badge-slate";
      roBadge.textContent = "Read-only";
      cAct.appendChild(roBadge);

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-secondary btn-sm";
      openBtn.append(makeIcon("external"));
      const openLbl = document.createElement("span");
      openLbl.textContent = "Open";
      openBtn.appendChild(openLbl);
      openBtn.addEventListener("click", () => {
        if (item.owner_type === "workspace") {
          openWorkspace(item.owner_id, "network");
        } else if (item.owner_type === "proxy") {
          openProxy(item.owner_id, "network");
        }
      });
      cAct.appendChild(openBtn);
    }

    row.append(cMain, cRoute, cAct);
    listEl.appendChild(row);
  }
}

async function loadTunnelHosts(scopeOverride) {
  if (scopeOverride === "tunnel_host" || scopeOverride === "all_managed") {
    thScope = scopeOverride;
  }
  const sel = $("th-scope-filter");
  if (sel && sel.value !== thScope) sel.value = thScope;

  const res = await api.get(`/api/v1/tunnel-hosts?scope=${encodeURIComponent(thScope)}`);
  if (!res.ok || !res.data || !res.data.data) {
    setThStatusMsg(errMsg(res.data, "Failed to load tunnel hosts."), "error");
    return;
  }
  const d = res.data.data;
  thItems = Array.isArray(d.items) ? d.items : [];
  const countPill = $("nav-tunnel-hosts-count");
  if (countPill) countPill.textContent = String(d.tunnel_host_count || 0);
  renderTunnelHostsGlobal(d.global);
  renderTunnelHostsList();
}

async function syncTunnelHost(item, btn) {
  if (!item || !item.id) return;
  const origDisabled = btn.disabled;
  btn.disabled = true;
  const lbl = btn.querySelector("span");
  if (lbl) lbl.textContent = "Syncing...";
  setThStatusMsg("");
  try {
    const res = await api.post(
      `/api/v1/tunnel-hosts/${encodeURIComponent(item.id)}/sync`,
      {},
      api.csrf,
    );
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, `Failed to sync '${item.label || item.id}'.`);
      setThStatusMsg(msg, "error");
      toast(msg, false);
      await loadTunnelHosts();
      return;
    }
    const sync = res.data.data.sync || {};
    const summary = `Synced ${sync.hostname || item.hostname} -> ${sync.service_url || item.effective_service_url} (DNS: ${sync.dns_action || "ok"}, ingress: ${sync.ingress_action || "ok"}).`;
    setThStatusMsg(summary, "ok");
    toast(summary, true);
    await loadTunnelHosts();
  } finally {
    btn.disabled = origDisabled;
    if (lbl) lbl.textContent = "Sync";
  }
}

// ---------------------------------------------------------------- Zones & Orphans (no external routes)

function setThZoneOptions(selectedId, selectedName) {
  const form = $("th-form");
  if (!form || !form.zone_id) return;
  const sel = form.zone_id;
  sel.replaceChildren();

  const list = thZones.slice();
  if (selectedId && selectedName && !list.some((z) => z.id === selectedId)) {
    list.unshift({ id: selectedId, name: selectedName, managed_count: 0 });
  } else if (!selectedId && selectedName && !list.some((z) => z.name === selectedName)) {
    list.unshift({ id: selectedName, name: selectedName, managed_count: 0 });
  }

  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = list.length > 0 ? "Select domain..." : "Load domains first";
  sel.appendChild(placeholder);

  for (const z of list) {
    const opt = document.createElement("option");
    opt.value = z.id;
    opt.dataset.zoneName = z.name;
    opt.textContent = z.name;
    if ((selectedId && z.id === selectedId) || (!selectedId && selectedName && z.name === selectedName)) {
      opt.selected = true;
    }
    sel.appendChild(opt);
  }
}

function thSelectedZoneName() {
  const form = $("th-form");
  if (!form || !form.zone_id) return "";
  const opt = form.zone_id.options[form.zone_id.selectedIndex];
  return (opt && opt.value && opt.dataset.zoneName) || "";
}

function renderThOrphansCard() {
  const card = $("th-orphans-card");
  const listEl = $("th-orphans-list");
  const countEl = $("th-orphans-count");
  if (!card || !listEl) return;

  const orphans = thManagedRoutes.filter((r) => r && r.ownership === "mcp_studio_orphan");
  if (countEl) countEl.textContent = String(orphans.length);
  listEl.replaceChildren();

  if (orphans.length === 0) {
    if (thZonesLoaded) {
      card.hidden = false;
      const li = document.createElement("li");
      li.className = "item-row";
      const empty = document.createElement("span");
      empty.className = "muted xs";
      empty.textContent = "No orphaned MCP Studio routes detected.";
      li.appendChild(empty);
      listEl.appendChild(li);
    } else {
      card.hidden = true;
    }
    return;
  }

  card.hidden = false;
  for (const r of orphans) {
    const li = document.createElement("li");
    li.className = "item-row";

    const main = document.createElement("div");
    main.className = "item-row-main";
    const hostEl = document.createElement("code");
    hostEl.textContent = r.hostname;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    meta.textContent = r.owner_label || "Orphaned MCP Studio route";
    main.append(hostEl, meta);

    const actions = document.createElement("div");
    actions.className = "item-row-actions";
    const badge = document.createElement("span");
    badge.className = "badge badge-amber";
    badge.textContent = "Orphaned";
    const cleanBtn = document.createElement("button");
    cleanBtn.type = "button";
    cleanBtn.className = "btn btn-danger-soft btn-xs";
    cleanBtn.textContent = "Clean Up";
    cleanBtn.addEventListener("click", async () => {
      cleanBtn.disabled = true;
      cleanBtn.textContent = "Cleaning...";
      try {
        const res = await api.post(
          "/api/v1/tunnel-hosts/cleanup-orphan",
          { hostname: r.hostname, zone_id: r.zone_id || null },
          api.csrf,
        );
        if (!res.ok || !res.data || !res.data.data) {
          const msg = errMsg(res.data, `Failed to clean up '${r.hostname}'.`);
          setThStatusMsg(msg, "error");
          toast(msg, false);
          return;
        }
        const d = res.data.data;
        const msg = `Cleaned up orphaned route '${d.hostname}' (ingress: ${d.ingress_action}, DNS: ${d.dns_action}).`;
        setThStatusMsg(msg, "ok");
        toast(msg, true);
        await loadTunnelHostZones(true);
      } finally {
        cleanBtn.disabled = false;
        cleanBtn.textContent = "Clean Up";
      }
    });
    actions.append(badge, cleanBtn);
    li.append(main, actions);
    listEl.appendChild(li);
  }
}

async function loadTunnelHostZones(silentStatus = false) {
  const form = $("th-form");
  const curZoneId = form && form.zone_id ? form.zone_id.value : "";
  const curZoneName = thSelectedZoneName() || (thEditingItem && thEditingItem.cloudflare && thEditingItem.cloudflare.zone_name) || "";
  const loadBtn = $("th-btn-load-zones");
  const orphanBtn = $("th-btn-check-orphans");
  if (loadBtn) loadBtn.disabled = true;
  if (orphanBtn) orphanBtn.disabled = true;
  try {
    const res = await api.get("/api/v1/tunnel-hosts/zones");
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, "Failed to load Cloudflare domains.");
      if (!$("modal-tunnel-host").hidden) setThFormMsg(msg, "error");
      else setThStatusMsg(msg, "error");
      toast(msg, false);
      return;
    }
    const d = res.data.data;
    thZones = Array.isArray(d.zones) ? d.zones : [];
    // Defense-in-depth: never retain external routes in client state.
    thManagedRoutes = (Array.isArray(d.routes) ? d.routes : []).filter(
      (r) => r && r.ownership !== "external",
    );
    thZonesLoaded = true;
    setThZoneOptions(curZoneId, curZoneName);
    renderThOrphansCard();
    syncTunnelHostPreview();
    if (!silentStatus) {
      const msg = `Loaded ${thZones.length} authorized domain(s) and ${thManagedRoutes.length} MCP Studio managed route(s).`;
      if (!$("modal-tunnel-host").hidden) setThFormMsg(msg, "ok");
      else setThStatusMsg(msg, "ok");
    }
  } finally {
    if (loadBtn) loadBtn.disabled = false;
    if (orphanBtn) orphanBtn.disabled = false;
  }
}

// ---------------------------------------------------------------- Create / Edit Modal

function syncTunnelHostPreview() {
  const form = $("th-form");
  if (!form) return;
  const effOrigin = $("th-effective-origin");
  const effHost = $("th-effective-hostname");
  const commentEl = $("th-dns-comment");
  const warnEl = $("th-conflict-warn");
  const saveBtn = $("th-btn-save");

  const portNum = parseInt(form.origin_port.value, 10);
  const validPort = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535;
  if (effOrigin) {
    effOrigin.textContent = validPort
      ? thFormatOrigin(form.origin_scheme.value, form.origin_host.value, portNum)
      : "-";
  }

  const sub = form.subdomain.value.trim().toLowerCase();
  const zone = thSelectedZoneName();
  const candidate = sub && zone ? `${sub}.${zone}` : "";
  if (effHost) effHost.textContent = candidate || "-";

  if (commentEl) {
    commentEl.textContent = thEditingItem
      ? thEditingItem.managed_dns_comment
      : "managed-by:mcp-studio:tunnel_host:(assigned on create)";
  }

  let conflictMsg = "";
  if (candidate) {
    const editingId = thEditingItem ? thEditingItem.id : "";
    const localHit = thItems.find(
      (i) =>
        i.hostname &&
        i.hostname.toLowerCase() === candidate &&
        !(i.owner_type === "tunnel_host" && i.owner_id === editingId),
    );
    if (localHit) {
      conflictMsg = `Hostname '${candidate}' is already used by ${localHit.owner_name || localHit.owner_type}. Choose another subdomain.`;
    } else {
      const selfComment = editingId ? `managed-by:mcp-studio:tunnel_host:${editingId}` : "";
      const routeHit = thManagedRoutes.find(
        (r) =>
          r.hostname &&
          r.hostname.toLowerCase() === candidate &&
          r.ownership === "mcp_studio_other" &&
          (!selfComment || r.dns_comment !== selfComment),
      );
      if (routeHit) {
        conflictMsg = `Hostname '${candidate}' is already assigned to ${routeHit.owner_label}. Choose another subdomain.`;
      }
    }
  }

  setThBanner(warnEl, conflictMsg, conflictMsg ? "error" : "");
  if (saveBtn) saveBtn.disabled = Boolean(conflictMsg);
}

function openTunnelHostModal(item = null) {
  const modal = $("modal-tunnel-host");
  const form = $("th-form");
  const titleEl = $("th-modal-title");
  const saveBtn = $("th-btn-save");
  if (!modal || !form) return;

  thEditingItem = item;
  form.reset();
  setThFormMsg("");
  setThBanner($("th-conflict-warn"), "");

  if (item) {
    const cf = item.cloudflare || {};
    if (titleEl) titleEl.textContent = "Edit Tunnel Host";
    if (saveBtn) saveBtn.textContent = "Save Changes";
    form.label.value = item.label || "";
    form.slug.value = item.slug || "";
    form.description.value = item.description || "";
    form.enabled.checked = Boolean(item.enabled);
    form.subdomain.value = cf.subdomain || "";
    setThZoneOptions(cf.zone_id || "", cf.zone_name || "");
    form.origin_scheme.value = cf.origin_scheme || "http";
    form.origin_host.value = cf.origin_host || "127.0.0.1";
    form.origin_port.value = cf.origin_port_override ? String(cf.origin_port_override) : "";
    form.manage_dns.checked = cf.manage_dns !== false;
    form.connect_timeout_secs.value = String(cf.connect_timeout_secs || 30);
    form.tls_timeout_secs.value = String(cf.tls_timeout_secs || 10);
    form.tcp_keep_alive_secs.value = String(cf.tcp_keep_alive_secs || 30);
    form.keep_alive_timeout_secs.value = String(cf.keep_alive_timeout_secs || 90);
    form.keep_alive_connections.value = String(cf.keep_alive_connections || 100);
    form.http_host_header.value = cf.http_host_header || "";
    form.no_tls_verify.checked = Boolean(cf.no_tls_verify);
    form.no_happy_eyeballs.checked = Boolean(cf.no_happy_eyeballs);
  } else {
    if (titleEl) titleEl.textContent = "Add Tunnel Host";
    if (saveBtn) saveBtn.textContent = "Create Tunnel Host";
    form.enabled.checked = true;
    form.origin_scheme.value = "http";
    form.origin_host.value = "127.0.0.1";
    form.manage_dns.checked = true;
    form.connect_timeout_secs.value = "30";
    form.tls_timeout_secs.value = "10";
    form.tcp_keep_alive_secs.value = "30";
    form.keep_alive_timeout_secs.value = "90";
    form.keep_alive_connections.value = "100";
    setThZoneOptions("", "");
  }

  modal.hidden = false;
  syncTunnelHostPreview();
  form.label.focus();

  if (thGlobalInfo.has_api_token && !thZonesLoaded) {
    loadTunnelHostZones(true);
  }
}

function closeTunnelHostModal() {
  const modal = $("modal-tunnel-host");
  if (modal) modal.hidden = true;
  thEditingItem = null;
  setThFormMsg("");
}

function thIntVal(input, fallback) {
  const parsed = parseInt(input.value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

async function saveTunnelHostForm(e) {
  e.preventDefault();
  const form = $("th-form");
  const saveBtn = $("th-btn-save");
  if (!form) return;

  const port = parseInt(form.origin_port.value, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    setThFormMsg("Origin port is required and must be between 1 and 65535.", "error");
    form.origin_port.focus();
    return;
  }

  const sub = form.subdomain.value.trim();
  const zoneName = thSelectedZoneName();
  const zoneId = form.zone_id.value.trim();
  if ((sub && !zoneName) || (!sub && zoneName)) {
    setThFormMsg("Both subdomain and domain must be provided together.", "error");
    return;
  }

  const existingCf = (thEditingItem && thEditingItem.cloudflare) || {};
  const payload = {
    label: form.label.value.trim(),
    slug: form.slug.value.trim() || null,
    description: form.description.value.trim(),
    enabled: Boolean(form.enabled.checked),
    account_id: existingCf.account_id || null,
    tunnel_id: existingCf.tunnel_id || null,
    zone_id: zoneId || null,
    subdomain: sub || null,
    zone_name: zoneName || null,
    origin_scheme: form.origin_scheme.value,
    origin_host: form.origin_host.value,
    origin_port: port,
    manage_dns: Boolean(form.manage_dns.checked),
    dns_proxied: true,
    dns_ttl: 1,
    connect_timeout_secs: thIntVal(form.connect_timeout_secs, 30),
    tls_timeout_secs: thIntVal(form.tls_timeout_secs, 10),
    tcp_keep_alive_secs: thIntVal(form.tcp_keep_alive_secs, 30),
    keep_alive_timeout_secs: thIntVal(form.keep_alive_timeout_secs, 90),
    keep_alive_connections: thIntVal(form.keep_alive_connections, 100),
    http_host_header: form.http_host_header.value.trim() || null,
    no_tls_verify: Boolean(form.no_tls_verify.checked),
    no_happy_eyeballs: Boolean(form.no_happy_eyeballs.checked),
  };

  if (saveBtn) saveBtn.disabled = true;
  setThFormMsg("");
  try {
    const res = thEditingItem
      ? await api.put(`/api/v1/tunnel-hosts/${encodeURIComponent(thEditingItem.id)}`, payload, api.csrf)
      : await api.post("/api/v1/tunnel-hosts", payload, api.csrf);
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, "Failed to save tunnel host.");
      setThFormMsg(msg, "error");
      toast(msg, false);
      return;
    }
    const saved = res.data.data;
    const isEdit = Boolean(thEditingItem);
    closeTunnelHostModal();
    await loadTunnelHosts();
    const okMsg = isEdit
      ? `Updated Tunnel Host '${saved.label}'.`
      : `Created Tunnel Host '${saved.label}'.`;
    setThStatusMsg(okMsg, "ok");
    toast(okMsg, true);
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
}

// ---------------------------------------------------------------- Delete Confirmation Modal

function openDeleteTunnelHostModal(item) {
  const modal = $("modal-tunnel-host-delete");
  const desc = $("th-delete-desc");
  if (!modal || !item) return;
  thDeletingItem = item;
  if (desc) {
    const hostText = item.last_synced_hostname || item.hostname || item.label;
    desc.textContent = item.last_synced_hostname
      ? `Delete '${item.label}' and remove its Cloudflare DNS CNAME & tunnel ingress rule for '${hostText}' (verified via ${item.managed_dns_comment})?`
      : `Delete '${item.label}' from MCP Studio? (No remote Cloudflare DNS record has been synced yet.)`;
  }
  modal.hidden = false;
}

function closeDeleteTunnelHostModal() {
  const modal = $("modal-tunnel-host-delete");
  if (modal) modal.hidden = true;
  thDeletingItem = null;
}

async function confirmDeleteTunnelHost() {
  if (!thDeletingItem) return;
  const item = thDeletingItem;
  const btn = $("btn-confirm-th-delete");
  if (btn) btn.disabled = true;
  try {
    const res = await api.del(
      `/api/v1/tunnel-hosts/${encodeURIComponent(item.id)}`,
      api.csrf,
    );
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, `Failed to delete '${item.label}'.`);
      setThStatusMsg(msg, "error");
      toast(msg, false);
      return;
    }
    const cleanup = res.data.data.cloudflare_cleanup || {};
    let msg = `Deleted Tunnel Host '${item.label}'.`;
    if (cleanup.status === "ok") {
      msg += ` Remote cleanup: DNS ${cleanup.dns_action}, ingress ${cleanup.ingress_action}.`;
    } else if (cleanup.status === "error") {
      msg += ` Warning: remote cleanup failed (${cleanup.message || cleanup.code || "error"}).`;
    }
    closeDeleteTunnelHostModal();
    setThStatusMsg(msg, cleanup.status === "error" ? "error" : "ok");
    toast(msg, cleanup.status !== "error");
    await loadTunnelHosts();
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ---------------------------------------------------------------- Event Bindings

function bindTunnelHosts() {
  $("th-btn-new")?.addEventListener("click", () => openTunnelHostModal(null));
  $("th-btn-refresh")?.addEventListener("click", () => loadTunnelHosts());
  $("th-btn-check-orphans")?.addEventListener("click", () => loadTunnelHostZones(false));
  $("th-btn-open-global")?.addEventListener("click", async () => {
    navigate("settings");
    await Promise.all([
      refreshSessions(),
      refreshSettings(),
      refreshMfaStatus(),
      loadGlobalCfSettings(),
      loadAgentSupportSettings(),
    ]);
    const cfTabBtn = document.querySelector('[data-settings-tab="cloudflare"]');
    if (cfTabBtn) cfTabBtn.click();
  });

  $("th-scope-filter")?.addEventListener("change", (e) => {
    loadTunnelHosts(e.target.value);
  });
  $("th-search")?.addEventListener("input", (e) => {
    thSearchQuery = e.target.value || "";
    renderTunnelHostsList();
  });

  $("th-btn-load-zones")?.addEventListener("click", () => loadTunnelHostZones(false));
  $("th-form")?.addEventListener("submit", saveTunnelHostForm);
  const thForm = $("th-form");
  if (thForm) {
    for (const name of ["subdomain", "zone_id", "origin_scheme", "origin_host", "origin_port"]) {
      const ctrl = thForm[name];
      if (!ctrl) continue;
      ctrl.addEventListener("input", syncTunnelHostPreview);
      ctrl.addEventListener("change", syncTunnelHostPreview);
    }
  }

  $("btn-close-th-modal")?.addEventListener("click", closeTunnelHostModal);
  $("btn-cancel-th-modal")?.addEventListener("click", closeTunnelHostModal);
  $("modal-tunnel-host")?.addEventListener("click", (e) => {
    if (e.target === $("modal-tunnel-host")) closeTunnelHostModal();
  });

  $("btn-close-th-delete")?.addEventListener("click", closeDeleteTunnelHostModal);
  $("btn-cancel-th-delete")?.addEventListener("click", closeDeleteTunnelHostModal);
  $("btn-confirm-th-delete")?.addEventListener("click", confirmDeleteTunnelHost);
  $("modal-tunnel-host-delete")?.addEventListener("click", (e) => {
    if (e.target === $("modal-tunnel-host-delete")) closeDeleteTunnelHostModal();
  });
}
