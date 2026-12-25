// MCP Studio Control Plane UI — Live SSE stream, global settings, & folder picker modal.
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
  liveSource.addEventListener("ticket.parity_review_requested", (e) => {
    handleSseEvent("ticket.parity_review_requested", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        toast(`Human commit parity review requested for ticket ${ev.ticket_id || ""}`, false);
        loadTickets();
      }
    });
  });
  liveSource.addEventListener("ticket.parity_review_decided", onTicketSse);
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
  liveSource.addEventListener("workspace.command_updated", (e) => {
    handleSseEvent("workspace.command_updated", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadWorkspaceCommands();
        if (selectedCmdLogId) {
          loadCommandLogs(selectedCmdLogId);
        }
      }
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
  liveSource.addEventListener("session.circuit_tripped", (e) => {
    handleSseEvent("session.circuit_tripped", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadWsSessions();
      }
    });
  });
  liveSource.addEventListener("contract.upstream_changed", (e) => {
    handleSseEvent("contract.upstream_changed", e, (ev) => {
      const targetWs = ev.consumer_workspace_id || ev.workspace_id;
      if (currentWs && targetWs === currentWs.id) {
        loadContractWatchers();
        loadTickets();
      }
    });
  });
  const onDisputeSse = (e) => {
    handleSseEvent(e.type || "dispute", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadDisputes();
        loadTickets();
      }
    });
  };
  liveSource.addEventListener("dispute.opened", onDisputeSse);
  liveSource.addEventListener("dispute.voted", onDisputeSse);
  liveSource.addEventListener("dispute.resolved", onDisputeSse);
  liveSource.addEventListener("dispute.escalated", onDisputeSse);
  liveSource.addEventListener("workspace.capability_policy_updated", (e) => {
    handleSseEvent("workspace.capability_policy_updated", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadCapabilityPolicy();
      }
    });
  });
  liveSource.addEventListener("workspace.capability_probes_updated", (e) => {
    handleSseEvent("workspace.capability_probes_updated", e, (ev) => {
      if (currentWs && ev.workspace_id === currentWs.id) {
        loadCapabilityProbes();
      }
    });
  });
  liveSource.addEventListener("workspace.raw_assets_updated", (e) => {
    handleSseEvent("workspace.raw_assets_updated", e, (ev) => {
      if (typeof handleRawAssetsUpdatedSse === "function") {
        handleRawAssetsUpdatedSse(ev);
      }
    });
  });
  liveSource.addEventListener("tunnel_host.updated", (e) => {
    handleSseEvent("tunnel_host.updated", e, () => {
      if (typeof loadTunnelHosts === "function") {
        loadTunnelHosts();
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

function closeFolderPicker() {
  $("modal-folder").hidden = true;
  folderCreating = false;
  folderBootstrapping = false;
  folderDetectedStack = null;
  setFolderCreateMsg("", false);
  const stackBox = $("folder-stack-box");
  if (stackBox) stackBox.hidden = true;
  const nameInput = $("folder-create-name");
  if (nameInput) nameInput.value = "";
}

function renderStackBadges(host, stack) {
  if (!host) return;
  host.textContent = "";
  if (!stack) return;
  const langs = Array.isArray(stack.languages) ? stack.languages : [];
  for (const lang of langs) {
    const b = document.createElement("span");
    b.className = "badge badge-emerald";
    b.textContent = lang;
    host.appendChild(b);
  }
  if (stack.package_manager) {
    const pm = document.createElement("span");
    pm.className = "badge badge-sky";
    pm.textContent = stack.package_manager;
    host.appendChild(pm);
  }
  if (stack.recommended_template) {
    const tpl = document.createElement("span");
    tpl.className = "badge badge-slate";
    tpl.textContent = `template: ${stack.recommended_template}`;
    host.appendChild(tpl);
  }
  if (stack.recommended_lsp) {
    const lsp = document.createElement("span");
    lsp.className = "badge badge-slate";
    lsp.textContent = `LSP: ${stack.recommended_lsp}`;
    host.appendChild(lsp);
  }
}

function hasCustomWorkspaceStackConfig() {
  const f = $("ws-edit-form");
  if (!f) return false;
  const existingIgnores = f.ignored_paths
    ? f.ignored_paths.value.split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean)
    : [];
  const existingSym = f.symbol_source ? f.symbol_source.value : "auto";
  return existingIgnores.length > 0 || existingSym !== "auto";
}

function applyDetectedStackToWorkspaceForm(stack, silent = false) {
  const f = $("ws-edit-form");
  if (!f || !stack) return;
  const recIgnores = Array.isArray(stack.recommended_ignored_paths)
    ? stack.recommended_ignored_paths
    : [];
  if (f.ignored_paths && recIgnores.length > 0) {
    f.ignored_paths.value = recIgnores.join("\n");
  }
  if (f.symbol_source && stack.recommended_symbol_source) {
    f.symbol_source.value = stack.recommended_symbol_source;
  }
  if (!silent) {
    toast("Applied recommended ignored paths & symbol source (click Save Settings to persist)", true);
  }
}

async function inspectFolderStack(dirPath) {
  const box = $("folder-stack-box");
  const badges = $("folder-stack-badges");
  const summary = $("folder-stack-summary");
  const applyRow = $("folder-stack-apply-row");
  const applyChk = $("folder-apply-stack-defaults");
  const bootRow = $("folder-bootstrap-row");
  const bootBtn = $("btn-bootstrap-folder");
  const bootLbl = $("btn-bootstrap-folder-label");
  if (!box || !badges || !summary || !applyRow || !applyChk || !bootRow) return;

  folderDetectedStack = null;
  if (!dirPath) {
    box.hidden = true;
    return;
  }

  box.hidden = false;
  badges.textContent = "";
  const scanBadge = document.createElement("span");
  scanBadge.className = "badge badge-slate";
  scanBadge.textContent = "Scanning...";
  badges.appendChild(scanBadge);
  summary.textContent = "Inspecting project markers and stack recommendations...";
  applyRow.hidden = true;
  bootRow.hidden = true;

  const res = await api.post("/api/v1/fs/detect-stack", { path: dirPath }, api.csrf);
  if (folderCurrentPath !== dirPath) return;

  if (!res.ok || !res.data || !res.data.data || !res.data.data.stack) {
    badges.textContent = "";
    summary.textContent = "Select a project folder inside a trusted root to inspect stack recommendations or bootstrap a greenfield repo.";
    return;
  }

  const stack = res.data.data.stack;
  folderDetectedStack = stack;
  const langs = Array.isArray(stack.languages) ? stack.languages : [];
  renderStackBadges(badges, stack);

  if (langs.length > 0) {
    const ignores = Array.isArray(stack.recommended_ignored_paths)
      ? stack.recommended_ignored_paths.join(", ")
      : "";
    const symSrc = stack.recommended_symbol_source || "auto";
    summary.textContent = ignores
      ? `Recommended symbol_source: ${symSrc} · ignored_paths: ${ignores}`
      : `Recommended symbol_source: ${symSrc}`;
    applyRow.hidden = false;
    applyChk.checked = !hasCustomWorkspaceStackConfig();
    bootRow.hidden = true;
  } else {
    const emptyBadge = document.createElement("span");
    emptyBadge.className = "badge badge-amber";
    emptyBadge.textContent = "Greenfield / Empty";
    badges.appendChild(emptyBadge);
    summary.textContent = "No language manifests detected in this folder yet. Initialize .git and .knowledges/ (README.md, map.json) in one click:";
    applyRow.hidden = true;
    applyChk.checked = false;
    bootRow.hidden = false;
    if (bootBtn) bootBtn.disabled = folderBootstrapping;
    if (bootLbl) {
      bootLbl.textContent = folderBootstrapping
        ? "Bootstrapping..."
        : "Bootstrap Greenfield (.git + .knowledges)";
    }
  }
}

async function bootstrapCurrentFolder() {
  if (!folderCurrentPath || folderBootstrapping) return;
  const bootBtn = $("btn-bootstrap-folder");
  const bootLbl = $("btn-bootstrap-folder-label");
  folderBootstrapping = true;
  if (bootBtn) bootBtn.disabled = true;
  if (bootLbl) bootLbl.textContent = "Bootstrapping...";

  const f = $("ws-edit-form");
  const rawKdir = f && f.knowledge_dir ? f.knowledge_dir.value.trim() : "";
  const payload = { path: folderCurrentPath };
  if (rawKdir) payload.knowledge_dir = rawKdir;

  const res = await api.post("/api/v1/fs/bootstrap", payload, api.csrf);
  folderBootstrapping = false;
  if (bootBtn) bootBtn.disabled = false;
  if (bootLbl) bootLbl.textContent = "Bootstrap Greenfield (.git + .knowledges)";

  if (!res.ok || !res.data || !res.data.data) {
    toast(errMsg(res.data, "Failed to bootstrap project folder"), false);
    return;
  }

  const info = res.data.data;
  const created = Array.isArray(info.created_files) ? info.created_files : [];
  const parts = [];
  if (info.git_initialized) parts.push(".git initialized");
  else if (info.git_already_present) parts.push(".git already present");
  if (created.length > 0) parts.push(`created ${created.join(", ")}`);
  else parts.push(`${info.knowledge_dir || ".knowledges"} already initialized`);
  toast(`Greenfield bootstrap complete (${parts.join("; ")})`, true);
  await browseFolder(folderCurrentPath);
}

function resolveFolderTrustedRoot(current, roots) {
  if (!Array.isArray(roots) || !roots.length) return "";
  if (roots.length === 1) return String(roots[0] || "");
  if (!current) return "";
  let best = "";
  for (const rawRoot of roots) {
    const root = String(rawRoot || "");
    if (!root) continue;
    const sep = root.includes("\\") ? "\\" : "/";
    const prefix = root.endsWith("/") || root.endsWith("\\") ? root : `${root}${sep}`;
    if ((current === root || current.startsWith(prefix)) && root.length > best.length) {
      best = root;
    }
  }
  return best;
}

function formatRootPrefixTag(root) {
  if (!root) return "trusted-root/";
  if (root.endsWith("/") || root.endsWith("\\")) return root;
  const sep = root.includes("\\") ? "\\" : "/";
  return `${root}${sep}`;
}

function setFolderCreateMsg(text, isError = false) {
  const msgEl = $("folder-create-msg");
  if (!msgEl) return;
  msgEl.textContent = text || "";
  msgEl.hidden = !text;
  msgEl.classList.toggle("is-error", Boolean(text && isError));
}

function syncFolderCreateUI() {
  const form = $("folder-create-form");
  const tag = $("folder-create-root-tag");
  const input = $("folder-create-name");
  const btn = $("btn-create-folder");
  const btnLabel = $("btn-create-folder-label");
  if (!form || !tag || !input || !btn || !btnLabel) return;

  form.hidden = !folderRestricted;
  if (!folderRestricted) {
    setFolderCreateMsg("", false);
    return;
  }

  const hasRoot = Boolean(folderTrustedRoot);
  tag.textContent = formatRootPrefixTag(folderTrustedRoot);
  tag.title = hasRoot
    ? `Creates directly inside trusted root: ${folderTrustedRoot}`
    : "Open a trusted root directory first";
  input.disabled = !hasRoot || folderCreating;
  btn.disabled = !hasRoot || folderCreating;
  btnLabel.textContent = folderCreating ? "Creating..." : "Create Project Dir";

  if (!hasRoot) {
    setFolderCreateMsg("Select a trusted root directory below before creating a project folder.", false);
  } else if (!folderCreating && !$("folder-create-msg")?.classList.contains("is-error")) {
    setFolderCreateMsg("", false);
  }
}

function validateProjectFolderNameClient(raw) {
  const name = String(raw || "").trim();
  if (!name) return "Enter a project folder name.";
  if (name.length > 80) return "Folder name must be 80 characters or fewer.";
  if (
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name) ||
    name.endsWith(".") ||
    name.includes("..")
  ) {
    return "Start with a letter or digit and use only letters, digits, hyphens (-), underscores (_), or single dots (.).";
  }
  return null;
}

async function createProjectFolderInTrustedRoot() {
  const input = $("folder-create-name");
  if (!input || !folderRestricted || !folderTrustedRoot || folderCreating) return;
  const name = input.value.trim();
  const validationErr = validateProjectFolderNameClient(name);
  if (validationErr) {
    setFolderCreateMsg(validationErr, true);
    input.focus();
    return;
  }

  folderCreating = true;
  setFolderCreateMsg("Creating project directory...", false);
  syncFolderCreateUI();

  let res;
  try {
    res = await api.post(
      "/api/v1/fs/mkdir",
      { name, root: folderTrustedRoot },
      api.csrf,
    );
  } catch {
    folderCreating = false;
    syncFolderCreateUI();
    setFolderCreateMsg("Network error while creating project folder.", true);
    return;
  }

  folderCreating = false;
  syncFolderCreateUI();

  if (!res.ok || !res.data || !res.data.data) {
    const msg = errMsg(res.data, "Failed to create project folder.");
    setFolderCreateMsg(msg, true);
    input.focus();
    return;
  }

  const created = res.data.data;
  input.value = "";
  setFolderCreateMsg("", false);
  toast(`Project folder "${created.name}" created in trusted root`, true);
  await browseFolder(created.path);
  $("btn-select-folder")?.focus();
}

async function openFolderPicker(targetInput) {
  folderTargetInput = targetInput;
  setFolderCreateMsg("", false);
  const nameInput = $("folder-create-name");
  if (nameInput) nameInput.value = "";
  $("modal-folder").hidden = false;
  await browseFolder(targetInput.value.trim());
}

async function browseFolder(path) {
  const list = $("folder-list");
  list.textContent = "";
  const loadingLi = document.createElement("li");
  loadingLi.className = "folder-item folder-item-status";
  loadingLi.textContent = "Loading folders...";
  list.appendChild(loadingLi);
  $("btn-select-folder").disabled = true;

  const qs = path ? `?path=${encodeURIComponent(path)}` : "";
  const res = await api.get(`/api/v1/fs/browse${qs}`);
  if (!res.ok) {
    if (path) { await browseFolder(""); return; }
    const msg = errMsg(res.data, "Failed to open directory.");
    list.textContent = "";
    const errLi = document.createElement("li");
    errLi.className = "folder-item folder-item-status is-error";
    errLi.textContent = `${msg} Check trusted_dir_projects permissions and try again.`;
    list.appendChild(errLi);
    toast(msg, false);
    return;
  }
  const d = res.data.data;
  folderCurrentPath = d.current || "";
  folderParentPath = d.parent;
  folderRestricted = Boolean(d.restricted);
  folderTrustedRoot = folderRestricted ? resolveFolderTrustedRoot(folderCurrentPath, d.roots) : "";
  $("folder-current").textContent = folderCurrentPath || "Choose a trusted root";
  $("folder-up").disabled = folderParentPath === null || folderParentPath === undefined;
  $("btn-select-folder").disabled = !folderCurrentPath;
  $("folder-scope-badge").textContent = folderRestricted ? "Trusted dir only" : "All directories";
  syncFolderCreateUI();

  list.textContent = "";
  if (!d.entries.length) {
    const li = document.createElement("li");
    li.className = "folder-item folder-item-status";
    li.textContent = folderRestricted
      ? "No subfolders in this directory yet. Create a project folder above or choose this folder."
      : "No subfolders in this directory yet.";
    list.appendChild(li);
  } else {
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
  await inspectFolderStack(folderCurrentPath);
}

