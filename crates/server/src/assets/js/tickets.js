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

function effortBadgeClass(effort) {
  if (effort === "l") return "badge badge-rose";
  if (effort === "m") return "badge badge-amber";
  if (effort === "s") return "badge badge-sky";
  return "badge badge-slate";
}

function derivedTierBadgeClass(tier) {
  if (tier === "frontier") return "badge badge-indigo";
  if (tier === "standard") return "badge badge-sky";
  return "badge badge-slate";
}

function formatContextTokens(n) {
  const num = Number(n || 0);
  if (num >= 1000000) return `${Math.round(num / 100000) / 10}M`;
  if (num >= 1000) return `${Math.round(num / 1000)}k`;
  return String(num);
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
  const diffFiles = $("td-diff-files");
  if (diffFiles) diffFiles.textContent = "";
  for (const id of ["td-effort", "td-policy", "td-capability"]) {
    const el = $(id);
    if (el) el.hidden = true;
  }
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

    const lspDelegated = Boolean(s.lsp_exec_delegated);
    const lspBadge = document.createElement("span");
    lspBadge.className = lspDelegated ? "badge badge-emerald" : "badge badge-amber";
    lspBadge.textContent = lspDelegated ? "lsp.exec: Delegated" : "lsp.exec: Blocked";
    top.appendChild(lspBadge);

    const breaker = s.circuit_breaker || { status: "healthy", tripped: false, cooldown_remaining_ms: 0 };
    const breakerTripped = Boolean(breaker.tripped);
    const breakerBadge = document.createElement("span");
    breakerBadge.className = breakerTripped ? "badge badge-rose" : "badge badge-emerald";
    if (breakerTripped) {
      const remSec = Math.max(1, Math.ceil((breaker.cooldown_remaining_ms || 0) / 1000));
      const reasonTxt = breaker.trip_reason || "loop";
      breakerBadge.textContent = `Breaker: Tripped (${reasonTxt} · ${remSec}s)`;
      if (breaker.replan_hint) breakerBadge.title = breaker.replan_hint;
    } else {
      breakerBadge.textContent = "Breaker: Healthy";
    }
    top.appendChild(breakerBadge);

    const winBadge = document.createElement("span");
    winBadge.className = "badge badge-slate";
    winBadge.textContent = `window: ${s.available_window || "30min"}`;
    top.appendChild(winBadge);

    const repInfo = s.reputation && typeof s.reputation === "object" ? s.reputation : null;
    const totalObs = repInfo ? Number(repInfo.total_observations || 0) : 0;
    const tierVal = s.derived_tier || (repInfo && repInfo.derived_tier) || "any";
    const tierBadge = document.createElement("span");
    tierBadge.className = derivedTierBadgeClass(tierVal);
    tierBadge.textContent = totalObs > 0 ? `tier: ${tierVal} (${totalObs} obs)` : `tier: ${tierVal} (unproven)`;
    tierBadge.title = repInfo
      ? `Empirical derived tier (decay ${repInfo.decay_days || 30}d, cold-start ${Math.round(Number(repInfo.cold_start_rate ?? 0.5) * 100)}%, min ${repInfo.min_samples || 3} samples)`
      : "Empirical derived tier from reviewed tickets";
    top.appendChild(tierBadge);

    const sub = document.createElement("span");
    sub.className = "muted xs";
    const agent = s.agent_id || "-";
    const ticketsTxt = `${s.active_tickets || 0} active ticket${s.active_tickets === 1 ? "" : "s"}`;
    sub.textContent = `agent: ${agent} · ${ticketsTxt} · expires ${new Date(s.expires_at).toLocaleTimeString()}`;

    const manifestRow = document.createElement("div");
    manifestRow.className = "chip-group";
    const models = Array.isArray(s.model_manifest) ? s.model_manifest : [];
    if (!models.length) {
      const noMan = document.createElement("span");
      noMan.className = "muted xs";
      noMan.textContent = "Manifest: none declared (legacy defaults)";
      manifestRow.appendChild(noMan);
    } else {
      const repByKey = new Map();
      const repModels = repInfo && Array.isArray(repInfo.models) ? repInfo.models : [];
      for (const rm of repModels) {
        if (rm && rm.model_entry_key) repByKey.set(String(rm.model_entry_key), rm);
      }
      for (const m of models) {
        const chip = document.createElement("span");
        if (m.privacy === "on_prem") {
          chip.className = m.verified_on_prem ? "badge badge-emerald" : "badge badge-amber";
        } else {
          chip.className = "badge badge-slate";
        }
        const privLabel = m.privacy === "on_prem"
          ? (m.verified_on_prem ? "on_prem verified" : "on_prem unverified")
          : "cloud";
        const ctxLabel = m.context_window ? ` · ${formatContextTokens(m.context_window)}` : "";
        const costLabel = m.cost_class ? ` · ${m.cost_class}` : "";
        const rep = m.model_entry_key ? repByKey.get(String(m.model_entry_key)) : null;
        let repText = "";
        if (rep) {
          const pct = Math.round(Number(rep.effective_rate ?? 0.5) * 100);
          const obs = Number(rep.total_observations || 0);
          if (obs === 0) {
            repText = ` · rep: ${pct}% cold-start`;
          } else if (rep.is_stale) {
            repText = ` · rep: ${pct}% stale (${obs} obs)`;
          } else {
            const okCnt = Number(rep.tickets_completed || 0);
            const rejCnt = Number(rep.tickets_rejected || 0);
            const dispCnt = Number(rep.disputes_lost || 0);
            repText = ` · rep: ${pct}% (${okCnt} ok/${rejCnt} rej/${dispCnt} disp, tier:${rep.derived_tier || "any"})`;
          }
        }
        chip.textContent = `${m.model_name || m.model_entry_key} (${m.provider || "?"}) @ ${m.effort || "?"}${ctxLabel}${costLabel} · ${privLabel}${repText}`;
        if (m.model_entry_key) chip.title = String(m.model_entry_key);
        manifestRow.appendChild(chip);
      }
    }

    const envEntries = s.env_report && typeof s.env_report === "object"
      ? Object.entries(s.env_report)
      : [];
    if (envEntries.length > 0) {
      for (const [k, ok] of envEntries) {
        const envChip = document.createElement("span");
        envChip.className = ok ? "badge badge-emerald" : "badge badge-rose";
        envChip.textContent = `env:${k}=${ok ? "ok" : "no"}`;
        manifestRow.appendChild(envChip);
      }
    }

    main.append(top, sub, manifestRow);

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

    const lspDelegateBtn = document.createElement("button");
    lspDelegateBtn.type = "button";
    lspDelegateBtn.className = lspDelegated ? "btn btn-danger-soft btn-sm" : "btn btn-emerald btn-sm";
    lspDelegateBtn.textContent = lspDelegated ? "Revoke LSP" : "Delegate LSP";
    lspDelegateBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const nextState = !lspDelegated;
      const res = await api.patch(
        `/api/v1/workspaces/${currentWs.id}/sessions/${encodeURIComponent(s.session_id)}/lsp-exec`,
        { delegated: nextState },
        api.csrf
      );
      if (res.ok) {
        toast(
          nextState
            ? `Delegated LSP execution to session ${s.alias || s.session_id}`
            : `Revoked LSP execution from session ${s.alias || s.session_id}`,
          true
        );
        await loadWsSessions();
      } else {
        toast(errMsg(res.data, "Failed to update LSP delegation"), false);
      }
    });

    const renameForm = document.createElement("form");
    renameForm.className = "scope-cmd-row";
    const input = document.createElement("input");
    input.type = "text";
    input.value = s.alias || "";
    input.maxLength = 48;
    input.placeholder = "Session alias (e.g. Planner)";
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

    const resetBreakerBtn = document.createElement("button");
    resetBreakerBtn.type = "button";
    resetBreakerBtn.className = breakerTripped ? "btn btn-danger-soft btn-sm" : "btn btn-secondary btn-sm";
    resetBreakerBtn.textContent = "Reset Breaker";
    resetBreakerBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const res = await api.post(
        `/api/v1/workspaces/${currentWs.id}/sessions/${encodeURIComponent(s.session_id)}/reset-breaker`,
        {},
        api.csrf
      );
      if (res.ok) {
        toast(`Reset circuit breaker for session ${s.alias || s.session_id}`, true);
        await loadWsSessions();
      } else {
        toast(errMsg(res.data, "Failed to reset session circuit breaker"), false);
      }
    });

    actions.append(delegateBtn, ticketDelegateBtn, lspDelegateBtn, resetBreakerBtn, renameForm);
    li.append(main, actions);
    list.appendChild(li);
  }
}



function populateContractWatcherProviders() {
  const sel = $("cw-provider-select");
  if (!sel) return;
  const prev = sel.value;
  sel.textContent = "";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Select provider workspace...";
  sel.appendChild(placeholder);
  const others = (allWorkspaces || []).filter((w) => currentWs && w.id !== currentWs.id);
  for (const w of others) {
    const opt = document.createElement("option");
    opt.value = w.id;
    opt.textContent = `${w.title || w.slug} (${w.slug})`;
    sel.appendChild(opt);
  }
  if (prev && others.some((w) => w.id === prev)) {
    sel.value = prev;
  }
}


function disputeStateBadgeClass(state) {
  if (state === "resolved") return "badge badge-emerald";
  if (state === "escalated") return "badge badge-rose";
  if (state === "voting") return "badge badge-sky";
  return "badge badge-amber";
}

function appendEvidenceChips(parent, label, refs) {
  const row = document.createElement("div");
  row.className = "chip-group";
  const lbl = document.createElement("span");
  lbl.className = "muted xs";
  lbl.textContent = label;
  row.appendChild(lbl);
  const arr = Array.isArray(refs) ? refs : [];
  if (!arr.length) {
    const empty = document.createElement("span");
    empty.className = "muted xs";
    empty.textContent = "(none)";
    row.appendChild(empty);
  } else {
    for (const ref of arr) {
      const code = document.createElement("code");
      code.className = "meta-chip";
      code.textContent = String(ref);
      row.appendChild(code);
    }
  }
  parent.appendChild(row);
}

let capabilityPolicyDefaults = null;
let wsCapabilityProbes = [];
let editingProbeId = null;

function parseAllowlistText(raw) {
  return String(raw || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function formatDurationBrief(ms) {
  const n = Number(ms || 0);
  if (n <= 0) return "-";
  if (n % 86400000 === 0) return `${n / 86400000}d`;
  if (n % 3600000 === 0) return `${n / 3600000}h`;
  if (n % 60000 === 0) return `${n / 60000}m`;
  if (n % 1000 === 0) return `${n / 1000}s`;
  return `${n}ms`;
}

function populateCapabilityPolicyForm(policy) {
  const f = $("ws-capability-policy-form");
  if (!f || !policy || typeof policy !== "object") return;
  f.on_prem_providers.value = Array.isArray(policy.on_prem_providers) ? policy.on_prem_providers.join("\n") : "";
  f.on_prem_endpoint_prefixes.value = Array.isArray(policy.on_prem_endpoint_prefixes) ? policy.on_prem_endpoint_prefixes.join("\n") : "";
  f.on_prem_credential_tags.value = Array.isArray(policy.on_prem_credential_tags) ? policy.on_prem_credential_tags.join("\n") : "";
  f.xs_claim_window_ms.value = policy.xs_claim_window_ms ?? 180000;
  f.s_claim_window_ms.value = policy.s_claim_window_ms ?? 1800000;
  f.m_claim_window_ms.value = policy.m_claim_window_ms ?? 1800000;
  f.m_max_claim_extends.value = policy.m_max_claim_extends ?? 4;
  f.allow_self_claim_effort_l.checked = Boolean(policy.allow_self_claim_effort_l);
  f.reputation_decay_days.value = policy.reputation_decay_days ?? 30;
  f.reputation_cold_start_rate.value = policy.reputation_cold_start_rate ?? 0.5;
  f.reputation_min_samples.value = policy.reputation_min_samples ?? 3;
  f.dispute_voting_window_ms.value = policy.dispute_voting_window_ms ?? 86400000;
  f.dispute_quorum_min_voters.value = policy.dispute_quorum_min_voters ?? 3;
  f.disputes_per_wave_cap.value = policy.disputes_per_wave_cap ?? 5;
}

async function loadCapabilityPolicy() {
  if (!currentWs) return;
  const f = $("ws-capability-policy-form");
  if (!f) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/capability-policy`);
  if (!res.ok || !res.data || !res.data.data) {
    toast(errMsg(res.data, "Failed to load capability policy"), false);
    return;
  }
  const d = res.data.data;
  if (d.defaults) capabilityPolicyDefaults = d.defaults;
  populateCapabilityPolicyForm(d.policy || d.defaults);
}

function populateProbeCommandOptions(selectedId) {
  const sel = $("cap-probe-command-select");
  if (!sel) return;
  const prev = selectedId !== undefined ? selectedId : sel.value;
  sel.textContent = "";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Select command...";
  sel.appendChild(placeholder);
  const cmds = Array.isArray(wsCommands) ? wsCommands : [];
  for (const c of cmds) {
    const opt = document.createElement("option");
    opt.value = c.id;
    const modeLabel = c.mode || "oneshot";
    const statusLabel = c.enabled ? "" : " · disabled";
    opt.textContent = `${c.alias} (${modeLabel}${statusLabel})`;
    sel.appendChild(opt);
  }
  if (prev && cmds.some((c) => c.id === prev)) {
    sel.value = prev;
  }
}

function resetProbeForm() {
  editingProbeId = null;
  const f = $("ws-capability-probe-form");
  if (!f) return;
  f.reset();
  f.min_reasoning.value = "low";
  f.reputation_bypass_rate.value = "0.80";
  f.reputation_bypass_min_samples.value = "5";
  f.ttl_ms.value = "604800000";
  f.enabled.checked = true;
  populateProbeCommandOptions("");
  const title = $("ws-cap-probe-form-title");
  if (title) title.textContent = "Add Capability Probe";
  const submitBtn = $("ws-cap-probe-submit");
  if (submitBtn) submitBtn.textContent = "Add Probe";
  const cancelBtn = $("ws-cap-probe-cancel-edit");
  if (cancelBtn) cancelBtn.hidden = true;
}

function populateProbeForm(probe) {
  const f = $("ws-capability-probe-form");
  if (!f || !probe) return;
  editingProbeId = probe.id;
  f.probe_key.value = probe.probe_key || "";
  populateProbeCommandOptions(probe.command_id || "");
  f.min_reasoning.value = probe.min_reasoning || "low";
  f.reputation_bypass_rate.value = String(probe.reputation_bypass_rate ?? 0.8);
  f.reputation_bypass_min_samples.value = String(probe.reputation_bypass_min_samples ?? 5);
  f.ttl_ms.value = String(probe.ttl_ms ?? 604800000);
  f.description.value = probe.description || "";
  f.enabled.checked = Boolean(probe.enabled);
  const title = $("ws-cap-probe-form-title");
  if (title) title.textContent = `Edit Capability Probe (${probe.probe_key})`;
  const submitBtn = $("ws-cap-probe-submit");
  if (submitBtn) submitBtn.textContent = "Save Probe";
  const cancelBtn = $("ws-cap-probe-cancel-edit");
  if (cancelBtn) cancelBtn.hidden = false;
  f.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadCapabilityProbes() {
  if (!currentWs) return;
  populateProbeCommandOptions();
  const list = $("ws-capability-probes-list");
  const resList = $("ws-capability-probe-results-list");
  if (!list || !resList) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/capability-probes`);
  if (!res.ok || !res.data || !res.data.data) {
    toast(errMsg(res.data, "Failed to load capability probes"), false);
    return;
  }
  const d = res.data.data;
  wsCapabilityProbes = Array.isArray(d.probes) ? d.probes : [];
  const results = Array.isArray(d.recent_results) ? d.recent_results : [];
  renderCapabilityProbes(wsCapabilityProbes, results);
}

function renderCapabilityProbes(probes, results) {
  const list = $("ws-capability-probes-list");
  const resList = $("ws-capability-probe-results-list");
  if (!list || !resList) return;

  list.textContent = "";
  if (!probes.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No capability probes registered for this workspace.";
    list.appendChild(li);
  } else {
    for (const p of probes) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";

      const top = document.createElement("div");
      top.className = "chip-group";

      const keyCode = document.createElement("code");
      keyCode.textContent = p.probe_key;
      top.appendChild(keyCode);

      const cmdBadge = document.createElement("span");
      cmdBadge.className = p.command_enabled === false ? "badge badge-amber" : "badge badge-sky";
      cmdBadge.textContent = `cmd: ${p.command_alias || p.command_id}`;
      top.appendChild(cmdBadge);

      const reasBadge = document.createElement("span");
      reasBadge.className = "badge badge-slate";
      reasBadge.textContent = `reasoning>=${p.min_reasoning || "low"}`;
      top.appendChild(reasBadge);

      const stBadge = document.createElement("span");
      stBadge.className = p.enabled ? "badge badge-emerald" : "badge badge-amber";
      stBadge.textContent = p.enabled ? "Enabled" : "Paused";
      top.appendChild(stBadge);

      const bypassPct = Math.round(Number(p.reputation_bypass_rate ?? 0.8) * 100);
      const sub = document.createElement("span");
      sub.className = "muted xs";
      const parts = [
        `TTL ${formatDurationBrief(p.ttl_ms)}`,
        `bypass >=${bypassPct}% (${Number(p.reputation_bypass_min_samples ?? 5)} samples)`,
      ];
      if (p.description) parts.push(p.description);
      sub.textContent = parts.join(" · ");

      main.append(top, sub);

      const actions = document.createElement("div");
      actions.className = "btn-row";

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => populateProbeForm(p));

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = p.enabled ? "btn btn-secondary btn-sm" : "btn btn-emerald btn-sm";
      toggleBtn.textContent = p.enabled ? "Pause" : "Enable";
      toggleBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const r = await api.patch(
          `/api/v1/workspaces/${currentWs.id}/capability-probes/${encodeURIComponent(p.id)}`,
          { enabled: !p.enabled },
          api.csrf
        );
        if (r.ok) {
          toast(p.enabled ? "Capability probe paused" : "Capability probe enabled", true);
          await loadCapabilityProbes();
        } else {
          toast(errMsg(r.data, "Failed to update capability probe"), false);
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-soft btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const r = await api.del(
          `/api/v1/workspaces/${currentWs.id}/capability-probes/${encodeURIComponent(p.id)}`,
          api.csrf
        );
        if (r.ok) {
          toast(`Deleted probe ${p.probe_key}`, true);
          if (editingProbeId === p.id) resetProbeForm();
          await loadCapabilityProbes();
        } else {
          toast(errMsg(r.data, "Failed to delete capability probe"), false);
        }
      });

      actions.append(editBtn, toggleBtn, delBtn);
      li.append(main, actions);
      list.appendChild(li);
    }
  }

  resList.textContent = "";
  if (!results.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No capability probe executions recorded yet.";
    resList.appendChild(li);
    return;
  }
  for (const r of results) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";

    const top = document.createElement("div");
    top.className = "chip-group";

    const stBadge = document.createElement("span");
    stBadge.className = r.passed ? "badge badge-emerald" : "badge badge-rose";
    stBadge.textContent = r.passed ? "passed" : "failed";
    top.appendChild(stBadge);

    const keyCode = document.createElement("code");
    keyCode.textContent = r.probe_key || r.probe_id;
    top.appendChild(keyCode);

    const sidBadge = document.createElement("span");
    sidBadge.className = "badge badge-slate";
    sidBadge.textContent = `session: ${String(r.session_key || "-").slice(0, 12)}`;
    top.appendChild(sidBadge);

    if (r.exit_code !== null && r.exit_code !== undefined) {
      const exitBadge = document.createElement("span");
      exitBadge.className = "badge badge-slate";
      exitBadge.textContent = `exit: ${r.exit_code}`;
      top.appendChild(exitBadge);
    }

    const sub = document.createElement("span");
    sub.className = "muted xs";
    const hashShort = r.output_sha256 ? String(r.output_sha256).slice(0, 12) : "-";
    const expTxt = r.expires_at ? ` · expires ${new Date(r.expires_at).toLocaleString()}` : "";
    sub.textContent = `${Number(r.elapsed_ms || 0)}ms · sha256:${hashShort}${expTxt}`;

    main.append(top, sub);
    li.appendChild(main);
    resList.appendChild(li);
  }
}

async function loadDisputes() {
  if (!currentWs) return;
  const list = $("ws-disputes-list");
  if (!list) return;
  const filterEl = $("dispute-filter-state");
  const st = filterEl && filterEl.value && filterEl.value !== "all"
    ? `?state=${encodeURIComponent(filterEl.value)}`
    : "";
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/disputes${st}`);
  const data = (res.ok && res.data && res.data.data) || {};
  const disputes = Array.isArray(data.disputes) ? data.disputes : [];
  renderDisputes(disputes);
}

function renderDisputes(disputes) {
  const list = $("ws-disputes-list");
  if (!list) return;
  list.textContent = "";
  if (!disputes.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No disputes recorded in this workspace.";
    list.appendChild(li);
    return;
  }

  for (const item of disputes) {
    const d = (item && item.dispute) || {};
    const votes = Array.isArray(item && item.votes) ? item.votes : [];
    const tally = (item && item.tally) || {};

    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main form-stack";

    const top = document.createElement("div");
    top.className = "chip-group";

    const stBadge = document.createElement("span");
    stBadge.className = disputeStateBadgeClass(d.state);
    stBadge.textContent = d.state || "open";
    top.appendChild(stBadge);

    const scopeBadge = document.createElement("span");
    scopeBadge.className = "badge badge-indigo";
    scopeBadge.textContent = d.scope_kind || "review_decision";
    top.appendChild(scopeBadge);

    if (d.resolution) {
      const resBadge = document.createElement("span");
      resBadge.className = d.resolution === "disagree_and_commit" ? "badge badge-amber" : "badge badge-slate";
      resBadge.textContent = `resolution: ${d.resolution}`;
      top.appendChild(resBadge);
    }

    const finBadge = document.createElement("span");
    finBadge.className = d.final ? "badge badge-emerald" : "badge badge-slate";
    finBadge.textContent = d.final ? "final" : "reopenable";
    top.appendChild(finBadge);

    const idCode = document.createElement("code");
    idCode.textContent = d.id || "-";
    top.appendChild(idCode);

    const tBadge = document.createElement("span");
    tBadge.className = "badge badge-sky";
    tBadge.textContent = `ticket: ${d.subject_ticket_id || "-"}`;
    top.appendChild(tBadge);

    if (d.wave_key) {
      const wBadge = document.createElement("span");
      wBadge.className = "badge badge-slate";
      wBadge.textContent = `wave: ${d.wave_key}`;
      top.appendChild(wBadge);
    }

    const meta = document.createElement("span");
    meta.className = "muted xs";
    const upW = Number(tally.up_weight || 0).toFixed(2);
    const downW = Number(tally.down_weight || 0).toFixed(2);
    const voters = `${Number(tally.distinct_binding_voters || 0)}/${Number(tally.quorum_required || 3)} quorum`;
    const excl = Number(tally.excluded_author_votes || 0);
    const unv = Number(tally.unverified_evidence_votes || 0);
    const closesTxt = d.voting_closes_at
      ? ` · closes ${new Date(d.voting_closes_at).toLocaleString()}`
      : "";
    meta.textContent = `tally up=${upW} / down=${downW} · ${voters} · author-excl=${excl} · no-evidence=${unv}${closesTxt}`;

    const posA = d.position_a || {};
    const posABox = document.createElement("div");
    posABox.className = "detail-group";
    const posATitle = document.createElement("span");
    posATitle.className = "xs";
    posATitle.textContent = `Position A (up): ${posA.summary || "-"}${posA.rationale ? ` — ${posA.rationale}` : ""}`;
    posABox.appendChild(posATitle);
    appendEvidenceChips(posABox, "Evidence A:", posA.evidence_refs);

    const posB = d.position_b || {};
    const posBBox = document.createElement("div");
    posBBox.className = "detail-group";
    if (posB.summary || (Array.isArray(posB.evidence_refs) && posB.evidence_refs.length > 0)) {
      const posBTitle = document.createElement("span");
      posBTitle.className = "xs";
      posBTitle.textContent = `Position B (down): ${posB.summary || "-"}${posB.rationale ? ` — ${posB.rationale}` : ""}`;
      posBBox.appendChild(posBTitle);
      appendEvidenceChips(posBBox, "Evidence B:", posB.evidence_refs);
    }

    main.append(top, meta, posABox);
    if (posBBox.childNodes.length > 0) main.appendChild(posBBox);

    if (votes.length > 0) {
      const voteBox = document.createElement("div");
      voteBox.className = "chip-group";
      const vLbl = document.createElement("span");
      vLbl.className = "muted xs";
      vLbl.textContent = `Ballots (${votes.length}):`;
      voteBox.appendChild(vLbl);
      for (const v of votes) {
        const vb = document.createElement("span");
        if (v.author_excluded) {
          vb.className = "badge badge-amber";
        } else if (Number(v.computed_weight || 0) <= 0) {
          vb.className = "badge badge-slate";
        } else if (v.vote === "up") {
          vb.className = "badge badge-emerald";
        } else {
          vb.className = "badge badge-rose";
        }
        const wt = Number(v.computed_weight || 0).toFixed(2);
        const tag = v.author_excluded
          ? "author-excluded"
          : (Number(v.verified_evidence_count || 0) === 0 ? "no-ev" : `ev:${v.verified_evidence_count}`);
        vb.textContent = `${v.voter_role}:${v.vote} w=${wt} (${tag})`;
        const sid = v.session_key ? String(v.session_key).slice(0, 12) : "-";
        vb.title = `${sid}${v.rationale ? ` — ${v.rationale}` : ""}`;
        voteBox.appendChild(vb);
      }
      main.appendChild(voteBox);
    }

    li.appendChild(main);

    if (d.state !== "resolved") {
      const actions = document.createElement("div");
      actions.className = "form-stack";

      const reasonInput = document.createElement("input");
      reasonInput.type = "text";
      reasonInput.maxLength = 500;
      reasonInput.placeholder = "Resolution / escalation rationale...";
      actions.appendChild(reasonInput);

      const btnRow = document.createElement("div");
      btnRow.className = "btn-row";

      const runResolve = async (resolution, fallbackReason, successMsg) => {
        if (!currentWs || !d.id) return;
        const rationale = reasonInput.value.trim() || fallbackReason;
        const res = await api.post(
          `/api/v1/workspaces/${currentWs.id}/disputes/${encodeURIComponent(d.id)}/resolve`,
          { resolution, reason: rationale, rationale },
          api.csrf
        );
        if (res.ok) {
          toast(successMsg, true);
          await Promise.all([loadDisputes(), loadTickets()]);
        } else {
          toast(errMsg(res.data, "Failed to resolve dispute"), false);
        }
      };

      const dacBtn = document.createElement("button");
      dacBtn.type = "button";
      dacBtn.className = "btn btn-secondary btn-sm";
      dacBtn.textContent = "Disagree & Commit";
      dacBtn.addEventListener("click", () =>
        runResolve(
          "disagree_and_commit",
          "time-sensitive unblock via dashboard",
          `Unblocked dispute ${d.id} via disagree_and_commit`
        )
      );
      btnRow.appendChild(dacBtn);

      if (d.state !== "escalated") {
        const escBtn = document.createElement("button");
        escBtn.type = "button";
        escBtn.className = "btn btn-danger-soft btn-sm";
        escBtn.textContent = "Escalate";
        escBtn.addEventListener("click", async () => {
          if (!currentWs || !d.id) return;
          const reason = reasonInput.value.trim() || "escalated for principal review";
          const res = await api.post(
            `/api/v1/workspaces/${currentWs.id}/disputes/${encodeURIComponent(d.id)}/escalate`,
            { reason },
            api.csrf
          );
          if (res.ok) {
            toast(`Escalated dispute ${d.id}`, true);
            await Promise.all([loadDisputes(), loadTickets()]);
          } else {
            toast(errMsg(res.data, "Failed to escalate dispute"), false);
          }
        });
        btnRow.appendChild(escBtn);
      }

      if (d.state === "escalated" || tally.window_closed) {
        const appBtn = document.createElement("button");
        appBtn.type = "button";
        appBtn.className = "btn btn-emerald btn-sm";
        appBtn.textContent = "Approve";
        appBtn.addEventListener("click", () =>
          runResolve("approve", "approved by operator", `Approved dispute ${d.id}`)
        );
        const rejBtn = document.createElement("button");
        rejBtn.type = "button";
        rejBtn.className = "btn btn-danger-soft btn-sm";
        rejBtn.textContent = "Reject";
        rejBtn.addEventListener("click", () =>
          runResolve("reject", "rejected by operator", `Rejected dispute ${d.id}`)
        );
        const splitBtn = document.createElement("button");
        splitBtn.type = "button";
        splitBtn.className = "btn btn-secondary btn-sm";
        splitBtn.textContent = "Split";
        splitBtn.addEventListener("click", () =>
          runResolve("split", "split into follow-up ticket", `Split dispute ${d.id}`)
        );
        btnRow.append(appBtn, rejBtn, splitBtn);
      }

      actions.appendChild(btnRow);
      li.appendChild(actions);
    }

    list.appendChild(li);
  }
}

async function loadContractWatchers() {
  if (!currentWs) return;
  populateContractWatcherProviders();
  const list = $("ws-contract-watchers-list");
  const evList = $("ws-contract-events-list");
  if (!list || !evList) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/contract-watchers`);
  const data = (res.ok && res.data && res.data.data) || {};
  const subs = Array.isArray(data.subscriptions) ? data.subscriptions : [];
  const events = Array.isArray(data.events) ? data.events : [];
  renderContractWatchers(subs, events);
}

function renderContractWatchers(subs, events) {
  const list = $("ws-contract-watchers-list");
  const evList = $("ws-contract-events-list");
  if (!list || !evList) return;

  list.textContent = "";
  if (!subs.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No cross-workspace contract watchers configured.";
    list.appendChild(li);
  } else {
    for (const s of subs) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";

      const top = document.createElement("div");
      top.className = "chip-group";

      const kindBadge = document.createElement("span");
      kindBadge.className = s.watch_kind === "symbol" ? "badge badge-sky" : "badge badge-slate";
      kindBadge.textContent = s.watch_kind === "symbol" ? "AST symbol" : "file hash";
      top.appendChild(kindBadge);

      const provBadge = document.createElement("span");
      provBadge.className = "badge badge-slate";
      provBadge.textContent = `provider: ${s.provider_slug || s.provider_workspace_id}`;
      top.appendChild(provBadge);

      const targetCode = document.createElement("code");
      targetCode.textContent = s.target_symbol
        ? `${s.target_path}::${s.target_symbol}`
        : s.target_path;
      top.appendChild(targetCode);

      const stateBadge = document.createElement("span");
      stateBadge.className = s.enabled ? "badge badge-emerald" : "badge badge-amber";
      stateBadge.textContent = s.enabled ? "Enabled" : "Paused";
      top.appendChild(stateBadge);

      if (s.auto_request_ticket) {
        const autoBadge = document.createElement("span");
        autoBadge.className = "badge badge-sky";
        autoBadge.textContent = "Auto-Ticket";
        top.appendChild(autoBadge);
      }

      const sub = document.createElement("span");
      sub.className = "muted xs";
      const hashPreview = s.last_known_hash ? s.last_known_hash.slice(0, 24) : "-";
      const changedTxt = s.last_changed_at
        ? ` · last changed ${new Date(s.last_changed_at).toLocaleString()}`
        : "";
      sub.textContent = `hash: ${hashPreview}${changedTxt}`;

      main.append(top, sub);

      const actions = document.createElement("div");
      actions.className = "btn-row";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = s.enabled ? "btn btn-secondary btn-sm" : "btn btn-emerald btn-sm";
      toggleBtn.textContent = s.enabled ? "Pause" : "Enable";
      toggleBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const r = await api.patch(
          `/api/v1/workspaces/${currentWs.id}/contract-watchers/${encodeURIComponent(s.id)}`,
          { enabled: !s.enabled },
          api.csrf
        );
        if (r.ok) {
          toast(s.enabled ? "Contract watcher paused" : "Contract watcher enabled", true);
          await loadContractWatchers();
        } else {
          toast(errMsg(r.data, "Failed to update contract watcher"), false);
        }
      });

      const autoBtn = document.createElement("button");
      autoBtn.type = "button";
      autoBtn.className = "btn btn-secondary btn-sm";
      autoBtn.textContent = s.auto_request_ticket ? "Disable Auto-Ticket" : "Enable Auto-Ticket";
      autoBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const r = await api.patch(
          `/api/v1/workspaces/${currentWs.id}/contract-watchers/${encodeURIComponent(s.id)}`,
          { auto_request_ticket: !s.auto_request_ticket },
          api.csrf
        );
        if (r.ok) {
          toast("Updated auto-ticket setting", true);
          await loadContractWatchers();
        } else {
          toast(errMsg(r.data, "Failed to update auto-ticket setting"), false);
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-soft btn-sm";
      delBtn.textContent = "Remove";
      delBtn.addEventListener("click", async () => {
        if (!currentWs) return;
        const r = await api.del(
          `/api/v1/workspaces/${currentWs.id}/contract-watchers/${encodeURIComponent(s.id)}`,
          api.csrf
        );
        if (r.ok) {
          toast("Contract watcher removed", true);
          await loadContractWatchers();
        } else {
          toast(errMsg(r.data, "Failed to remove contract watcher"), false);
        }
      });

      actions.append(toggleBtn, autoBtn, delBtn);
      li.append(main, actions);
      list.appendChild(li);
    }
  }

  evList.textContent = "";
  if (!events.length) {
    const li = document.createElement("li");
    li.className = "txt-color-muted txt-xs py-2 px-1";
    li.textContent = "No upstream contract changes recorded yet.";
    evList.appendChild(li);
    return;
  }
  for (const ev of events) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const top = document.createElement("div");
    top.className = "chip-group";

    const stBadge = document.createElement("span");
    stBadge.className = ev.state === "pending" ? "badge badge-amber" : "badge badge-slate";
    stBadge.textContent = ev.state;
    top.appendChild(stBadge);

    const code = document.createElement("code");
    code.textContent = ev.target_symbol
      ? `${ev.target_path}::${ev.target_symbol}`
      : ev.target_path;
    top.appendChild(code);

    if (ev.created_ticket_id) {
      const tBadge = document.createElement("span");
      tBadge.className = "badge badge-sky";
      tBadge.textContent = `ticket: ${ev.created_ticket_id}`;
      top.appendChild(tBadge);
    }

    const sub = document.createElement("span");
    sub.className = "muted xs";
    const prevShort = (ev.previous_hash || "").slice(0, 18);
    const nextShort = (ev.new_hash || "").slice(0, 18);
    sub.textContent = `${prevShort} → ${nextShort} · ${new Date(ev.created_at).toLocaleString()}`;
    main.append(top, sub);
    li.appendChild(main);
    evList.appendChild(li);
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
    const eff = t.effort_estimate || "xs";
    const effBadge = document.createElement("span");
    effBadge.className = effortBadgeClass(eff);
    effBadge.textContent = eff === "l" ? "effort: l · planner" : `effort: ${eff}`;
    badges.appendChild(effBadge);
    if (t.provider_policy === "on_prem_only") {
      const polBadge = document.createElement("span");
      polBadge.className = "badge badge-indigo";
      polBadge.textContent = "on_prem_only";
      badges.appendChild(polBadge);
    }
    if (t.min_reasoning && t.min_reasoning !== "low") {
      const reasBadge = document.createElement("span");
      reasBadge.className = "badge badge-slate";
      reasBadge.textContent = `reasoning>=${t.min_reasoning}`;
      badges.appendChild(reasBadge);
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
  await loadTicketDiff(ticketId);
}

async function loadTicketDiff(ticketId) {
  if (!currentWs || !ticketId) return;
  const host = $("td-diff-files");
  const sumEl = $("td-diff-summary");
  if (sumEl) {
    sumEl.className = "badge badge-slate";
    sumEl.textContent = "Loading...";
  }
  const res = await api.get(
    `/api/v1/workspaces/${currentWs.id}/tickets/${encodeURIComponent(ticketId)}/diff`
  );
  if (selectedTicketId !== ticketId) return;
  if (!res.ok || !res.data || !res.data.data) {
    if (sumEl) {
      sumEl.className = "badge badge-rose";
      sumEl.textContent = "Unavailable";
    }
    if (host) {
      host.textContent = "";
      const p = document.createElement("p");
      p.className = "muted xs";
      p.textContent = errMsg(res.data, "Failed to load ticket diff.");
      host.appendChild(p);
    }
    return;
  }
  renderTicketDiff(res.data.data);
}

function prefillEarlyActionNoteForFile(fileEntry) {
  const form = $("ticket-note-form");
  if (!form) return;
  if (form.category) {
    form.category.value = "early_action";
  }
  const syms = Array.isArray(fileEntry.symbols) ? fileEntry.symbols : [];
  const targetRef = syms.length > 0 ? `${fileEntry.path}#${syms[0]}` : String(fileEntry.path || "");
  const prefix = `[${targetRef}] `;
  const ta = form.note;
  if (ta) {
    const existing = ta.value.trim();
    if (!existing) {
      ta.value = prefix;
    } else if (!existing.startsWith(prefix.trim())) {
      ta.value = `${prefix}${existing}`;
    }
    ta.focus();
  }
  form.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function renderTicketDiff(data) {
  const host = $("td-diff-files");
  const sumEl = $("td-diff-summary");
  const redEl = $("td-diff-redacted");
  const truncEl = $("td-diff-truncated");
  if (!host) return;

  const files = Array.isArray(data.files) ? data.files : [];
  const summary = data.summary || {};
  const added = Number(summary.total_lines_added ?? 0);
  const removed = Number(summary.total_lines_removed ?? 0);

  if (sumEl) {
    sumEl.className = files.length > 0 ? "badge badge-sky" : "badge badge-slate";
    sumEl.textContent = `${files.length} file${files.length === 1 ? "" : "s"} · +${added} / -${removed}`;
  }
  if (redEl) redEl.hidden = !summary.redacted;
  if (truncEl) truncEl.hidden = !summary.truncated;

  host.textContent = "";
  if (files.length === 0) {
    const emptyMsg = document.createElement("p");
    emptyMsg.className = "muted xs";
    emptyMsg.textContent = "No uncommitted virtual buffer changes or committed provenance diffs recorded for this ticket yet.";
    host.appendChild(emptyMsg);
    return;
  }

  for (const f of files) {
    const card = document.createElement("div");
    card.className = "diff-file-card";

    const head = document.createElement("div");
    head.className = "diff-file-head";

    const left = document.createElement("div");
    left.className = "chip-group";

    const opBadge = document.createElement("span");
    opBadge.className = fileOpBadgeClass(f.op);
    opBadge.textContent = String(f.op || "update").toUpperCase();
    left.appendChild(opBadge);

    const pathCode = document.createElement("code");
    const syms = Array.isArray(f.symbols) ? f.symbols : [];
    pathCode.textContent = syms.length > 0 ? `${f.path} (${syms.join(", ")})` : String(f.path || "");
    left.appendChild(pathCode);

    const srcBadge = document.createElement("span");
    srcBadge.className = f.source === "virtual_buffer" ? "badge badge-indigo" : "badge badge-slate";
    srcBadge.textContent = f.source === "virtual_buffer" ? "virtual buffer" : "committed";
    left.appendChild(srcBadge);

    if (f.frozen) {
      const frzBadge = document.createElement("span");
      frzBadge.className = "badge badge-amber";
      frzBadge.textContent = "frozen";
      left.appendChild(frzBadge);
    }

    const stats = document.createElement("span");
    stats.className = "muted xs mono";
    stats.textContent = `+${Number(f.lines_added ?? 0)} / -${Number(f.lines_removed ?? 0)}`;
    left.appendChild(stats);

    const right = document.createElement("div");
    right.className = "btn-row";
    const flagBtn = document.createElement("button");
    flagBtn.type = "button";
    flagBtn.className = "btn btn-ghost btn-sm";
    flagBtn.textContent = "Flag in Note";
    flagBtn.addEventListener("click", () => prefillEarlyActionNoteForFile(f));
    right.appendChild(flagBtn);

    head.append(left, right);
    card.appendChild(head);

    const viewer = document.createElement("div");
    viewer.className = "diff-viewer";
    const rawDiff = String(f.unified_diff || "");
    if (!rawDiff) {
      const noLines = document.createElement("span");
      noLines.className = "diff-line muted";
      noLines.textContent = f.staged_delete
        ? "(staged for atomic file deletion)"
        : "(buffer open with no textual diff yet)";
      viewer.appendChild(noLines);
    } else {
      for (const line of rawDiff.split("\n")) {
        const lineEl = document.createElement("span");
        if (line.startsWith("+++ ") || line.startsWith("--- ")) {
          lineEl.className = "diff-line diff-line-meta";
        } else if (line.startsWith("@@ ")) {
          lineEl.className = "diff-line diff-line-hunk";
        } else if (line.startsWith("+")) {
          lineEl.className = "diff-line diff-line-add";
        } else if (line.startsWith("-")) {
          lineEl.className = "diff-line diff-line-del";
        } else {
          lineEl.className = "diff-line";
        }
        lineEl.textContent = line === "" ? " " : line;
        viewer.appendChild(lineEl);
      }
    }

    card.appendChild(viewer);
    host.appendChild(card);
  }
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
  const effEl = $("td-effort");
  if (effEl) {
    const eff = t.effort_estimate || "xs";
    effEl.hidden = false;
    effEl.className = effortBadgeClass(eff);
    effEl.textContent = eff === "l" ? "effort: l · planner" : `effort: ${eff}`;
  }
  const polEl = $("td-policy");
  if (polEl) {
    if (t.provider_policy === "on_prem_only") {
      polEl.hidden = false;
      polEl.textContent = "on_prem_only";
    } else {
      polEl.hidden = true;
    }
  }
  const capEl = $("td-capability");
  if (capEl) {
    const parts = [];
    if (t.min_reasoning && t.min_reasoning !== "low") parts.push(`reasoning>=${t.min_reasoning}`);
    if (Number(t.min_context || 0) > 0) parts.push(`ctx>=${formatContextTokens(t.min_context)}`);
    if (Array.isArray(t.expertise_refs) && t.expertise_refs.length > 0) {
      parts.push(`${t.expertise_refs.length} ref${t.expertise_refs.length === 1 ? "" : "s"}`);
    }
    if (Array.isArray(t.env_requirements) && t.env_requirements.length > 0) {
      parts.push(`env:${t.env_requirements.join(",")}`);
    }
    if (parts.length > 0) {
      capEl.hidden = false;
      capEl.textContent = parts.join(" · ");
      capEl.title = t.completion_proof ? `Completion proof: ${t.completion_proof}` : "";
    } else if (t.completion_proof) {
      capEl.hidden = false;
      capEl.textContent = "proof required";
      capEl.title = `Completion proof: ${t.completion_proof}`;
    } else {
      capEl.hidden = true;
    }
  }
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

  const verPanel = $("td-verification-panel");
  if (verPanel) {
    const gates = Array.isArray(detail.verification_gates) ? detail.verification_gates : [];
    const summary = detail.verification_summary || {};
    verPanel.hidden = gates.length === 0;
    if (gates.length > 0) {
      const sumBadge = $("td-verification-summary");
      const reqCount = Number(summary.required_count ?? gates.length);
      const passCount = Number(summary.passed_count ?? gates.filter((g) => g.verified_ok).length);
      const allPassed = Boolean(summary.all_passed);
      if (sumBadge) {
        sumBadge.textContent = `${passCount} / ${reqCount} passed`;
        sumBadge.className = allPassed ? "badge badge-emerald" : "badge badge-amber";
      }
      const ovBadge = $("td-verification-overridden");
      if (ovBadge) {
        ovBadge.hidden = !summary.overridden;
      }

      const gateList = $("td-verification-gates");
      if (gateList) {
        gateList.textContent = "";
        for (const g of gates) {
          const li = document.createElement("li");
          li.className = "item-row";

          const left = document.createElement("div");
          left.className = "item-row-main";

          const head = document.createElement("div");
          head.className = "chip-group";
          const aliasCode = document.createElement("code");
          aliasCode.textContent = g.alias;
          const stBadge = document.createElement("span");
          if (g.status === "passed") {
            stBadge.className = "badge badge-emerald";
          } else if (g.status === "stale") {
            stBadge.className = "badge badge-amber";
          } else {
            stBadge.className = "badge badge-rose";
          }
          stBadge.textContent = g.status;
          head.append(aliasCode, stBadge);

          const meta = document.createElement("span");
          meta.className = "muted xs";
          const metaParts = [g.command];
          if (g.exit_code !== null && g.exit_code !== undefined) {
            metaParts.push(`exit: ${g.exit_code}`);
          }
          if (g.ran_at) {
            metaParts.push(`ran: ${new Date(g.ran_at).toLocaleTimeString()}`);
          }
          meta.textContent = metaParts.join(" · ");
          left.append(head, meta);

          const actions = document.createElement("div");
          actions.className = "btn-row";
          const runBtn = document.createElement("button");
          runBtn.type = "button";
          runBtn.className = "btn btn-secondary btn-sm";
          runBtn.textContent = "Run";
          runBtn.addEventListener("click", async () => {
            await runWorkspaceCommandAction({ id: g.command_id, alias: g.alias }, "start", true, t.id);
            setTimeout(() => {
              if (selectedTicketId === t.id) {
                loadTicketDetail(t.id);
              }
            }, 600);
          });
          actions.appendChild(runBtn);

          li.append(left, actions);
          gateList.appendChild(li);
        }
      }

      const ovForm = $("ticket-override-form");
      if (ovForm) {
        const canOverride = !allPassed && t.state !== "done" && t.state !== "cancelled";
        ovForm.hidden = !canOverride;
      }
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

