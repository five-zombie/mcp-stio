// MCP Studio Control Plane UI — Workspace live logs, HTTP request inspector, & scope chip builder.
// MCP Studio Control Plane UI — Live logs, Task Board, SSE, & settings module.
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

