// MCP Studio Control Plane UI — Workspace Commands (auto-start, process-group kill, MCP aliases).
// Zero CDN, Zero innerHTML, CSP-safe.

let wsCommands = [];
let editingCmdId = null;
let selectedCmdLogId = null;

function cmdStatusBadgeClass(status) {
  if (status === "running") return "badge badge-emerald";
  if (status === "succeeded") return "badge badge-blue";
  if (status === "failed" || status === "timed_out") return "badge badge-rose";
  if (status === "stopped") return "badge badge-amber";
  return "badge badge-slate";
}

function resetCmdForm() {
  editingCmdId = null;
  const f = $("ws-cmd-form");
  if (!f) return;
  f.reset();
  f.mode.value = "service";
  f.enabled.checked = true;
  f.auto_start.checked = false;
  if (f.require_for_ticket_done) f.require_for_ticket_done.checked = false;
  const title = $("ws-cmd-form-title");
  if (title) title.textContent = "Add Workspace Command";
  const submitLabel = $("ws-cmd-submit-label");
  if (submitLabel) submitLabel.textContent = "Add Command";
  const cancelBtn = $("ws-cmd-cancel-edit");
  if (cancelBtn) cancelBtn.hidden = true;
}

function populateCmdForm(cmd) {
  editingCmdId = cmd.id;
  const f = $("ws-cmd-form");
  if (!f) return;
  f.alias.value = cmd.alias || "";
  f.command.value = cmd.command || "";
  f.cwd_rel.value = cmd.cwd_rel || "";
  f.mode.value = cmd.mode || "service";
  f.timeout_ms.value = cmd.timeout_ms != null ? String(cmd.timeout_ms) : "";
  f.description.value = cmd.description || "";
  f.auto_start.checked = Boolean(cmd.auto_start);
  f.enabled.checked = Boolean(cmd.enabled);
  if (f.require_for_ticket_done) f.require_for_ticket_done.checked = Boolean(cmd.require_for_ticket_done);
  const title = $("ws-cmd-form-title");
  if (title) title.textContent = `Edit Command: ${cmd.alias}`;
  const submitLabel = $("ws-cmd-submit-label");
  if (submitLabel) submitLabel.textContent = "Save Changes";
  const cancelBtn = $("ws-cmd-cancel-edit");
  if (cancelBtn) cancelBtn.hidden = false;
  f.alias.focus();
}

function closeCmdLogs() {
  selectedCmdLogId = null;
  const card = $("ws-cmd-logs-card");
  if (card) card.hidden = true;
}

function updateCommandsTabBadge(runningCount) {
  const badge = $("ws-tab-commands-count");
  if (!badge) return;
  badge.textContent = String(runningCount);
  badge.className = runningCount > 0 ? "badge badge-emerald" : "badge badge-slate";
}

async function loadWorkspaceCommands() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/commands`);
  if (!res.ok || !res.data || !res.data.data) {
    wsCommands = [];
    updateCommandsTabBadge(0);
    renderWorkspaceCommands();
    return;
  }
  const payload = res.data.data;
  wsCommands = Array.isArray(payload.commands) ? payload.commands : [];
  updateCommandsTabBadge(Number(payload.running_count) || 0);
  renderWorkspaceCommands();
  if (typeof populateProbeCommandOptions === "function") populateProbeCommandOptions();
  if (selectedCmdLogId && !wsCommands.some((c) => c.id === selectedCmdLogId)) {
    closeCmdLogs();
  }
}

function renderWorkspaceCommands() {
  const list = $("ws-cmd-list");
  const empty = $("ws-cmd-empty");
  if (!list) return;
  list.textContent = "";
  if (empty) empty.hidden = wsCommands.length > 0;

  for (const cmd of wsCommands) {
    const rt = cmd.runtime || {};
    const status = rt.status || "idle";
    const isRunning = Boolean(rt.running);

    const li = document.createElement("li");
    li.className = "item-row cmd-item-row";

    const main = document.createElement("div");
    main.className = "item-row-main";

    const head = document.createElement("div");
    head.className = "cmd-item-head";

    const aliasEl = document.createElement("strong");
    aliasEl.className = "mono";
    aliasEl.textContent = cmd.alias;
    head.appendChild(aliasEl);

    const statusBadge = document.createElement("span");
    statusBadge.className = cmdStatusBadgeClass(status);
    statusBadge.textContent = rt.pid ? `${status} (pid ${rt.pid})` : status;
    head.appendChild(statusBadge);

    const modeBadge = document.createElement("span");
    modeBadge.className = "badge badge-slate";
    modeBadge.textContent = cmd.mode;
    head.appendChild(modeBadge);

    if (cmd.require_for_ticket_done) {
      const reqBadge = document.createElement("span");
      reqBadge.className = "badge badge-amber";
      reqBadge.textContent = "gate: done";
      head.appendChild(reqBadge);
    }

    if (cmd.auto_start) {
      const autoBadge = document.createElement("span");
      autoBadge.className = "badge badge-indigo";
      autoBadge.textContent = "auto-start";
      head.appendChild(autoBadge);
    }

    if (!cmd.enabled) {
      const disBadge = document.createElement("span");
      disBadge.className = "badge badge-rose";
      disBadge.textContent = "disabled";
      head.appendChild(disBadge);
    }

    const cmdCode = document.createElement("code");
    cmdCode.className = "cmd-preview-line";
    cmdCode.textContent = cmd.command;

    const meta = document.createElement("div");
    meta.className = "muted xs";
    const parts = [`MCP: cmd.exec({"alias": "${cmd.alias}"})`];
    if (cmd.cwd_rel) parts.push(`cwd: ${cmd.cwd_rel}`);
    if (cmd.timeout_ms) parts.push(`timeout: ${cmd.timeout_ms}ms`);
    if (rt.exit_code !== null && rt.exit_code !== undefined) parts.push(`exit: ${rt.exit_code}`);
    if (cmd.description) parts.push(cmd.description);
    meta.textContent = parts.join(" · ");

    main.append(head, cmdCode, meta);

    const actions = document.createElement("div");
    actions.className = "item-row-actions";

    if (!isRunning) {
      const startBtn = document.createElement("button");
      startBtn.type = "button";
      startBtn.className = "btn btn-emerald-soft btn-sm";
      startBtn.disabled = !cmd.enabled;
      const startIco = document.createElement("span");
      startIco.className = "ico";
      startIco.appendChild(makeIcon("play"));
      const startTxt = document.createElement("span");
      startTxt.textContent = "Start";
      startBtn.append(startIco, startTxt);
      startBtn.addEventListener("click", () => runWorkspaceCommandAction(cmd, "start", false));
      actions.appendChild(startBtn);
    } else {
      const restartBtn = document.createElement("button");
      restartBtn.type = "button";
      restartBtn.className = "btn btn-secondary btn-sm";
      const rIco = document.createElement("span");
      rIco.className = "ico";
      rIco.appendChild(makeIcon("refresh"));
      const rTxt = document.createElement("span");
      rTxt.textContent = "Restart";
      restartBtn.append(rIco, rTxt);
      restartBtn.addEventListener("click", () => runWorkspaceCommandAction(cmd, "start", true));
      actions.appendChild(restartBtn);

      const killBtn = document.createElement("button");
      killBtn.type = "button";
      killBtn.className = "btn btn-danger-soft btn-sm";
      const kIco = document.createElement("span");
      kIco.className = "ico";
      kIco.appendChild(makeIcon("stop"));
      const kTxt = document.createElement("span");
      kTxt.textContent = "Kill";
      killBtn.append(kIco, kTxt);
      killBtn.addEventListener("click", () => runWorkspaceCommandAction(cmd, "kill", false));
      actions.appendChild(killBtn);
    }

    const logsBtn = document.createElement("button");
    logsBtn.type = "button";
    logsBtn.className = selectedCmdLogId === cmd.id ? "btn btn-primary-soft btn-sm" : "btn btn-ghost btn-sm";
    logsBtn.textContent = "Output";
    logsBtn.addEventListener("click", () => loadCommandLogs(cmd.id));
    actions.appendChild(logsBtn);

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-ghost btn-sm";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => populateCmdForm(cmd));
    actions.appendChild(editBtn);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-ghost btn-sm";
    delBtn.title = `Delete ${cmd.alias}`;
    const dIco = document.createElement("span");
    dIco.className = "ico";
    dIco.appendChild(makeIcon("trash"));
    delBtn.appendChild(dIco);
    delBtn.addEventListener("click", async () => {
      if (!currentWs) return;
      const res = await api.del(
        `/api/v1/workspaces/${currentWs.id}/commands/${encodeURIComponent(cmd.id)}`,
        api.csrf
      );
      if (res.ok) {
        if (editingCmdId === cmd.id) resetCmdForm();
        if (selectedCmdLogId === cmd.id) closeCmdLogs();
        toast(`Command '${cmd.alias}' deleted`, true);
        await loadWorkspaceCommands();
      } else {
        toast(errMsg(res.data, "Failed to delete command"), false);
      }
    });
    actions.appendChild(delBtn);

    li.append(main, actions);
    list.appendChild(li);
  }
}

async function runWorkspaceCommandAction(cmd, action, restart, ticketId = null) {
  if (!currentWs) return;
  const path =
    action === "kill"
      ? `/api/v1/workspaces/${currentWs.id}/commands/${encodeURIComponent(cmd.id)}/kill`
      : `/api/v1/workspaces/${currentWs.id}/commands/${encodeURIComponent(cmd.id)}/start`;
  const body = action === "kill" ? {} : { restart: Boolean(restart) };
  if (action !== "kill" && ticketId) {
    body.ticket_id = ticketId;
  }
  const res = await api.post(path, body, api.csrf);
  if (res.ok) {
    const label = action === "kill" ? "stopped" : (restart ? "restarted" : "started");
    toast(`Command '${cmd.alias}' ${label}`, true);
    await loadWorkspaceCommands();
    if (selectedCmdLogId === cmd.id || action === "start") {
      await loadCommandLogs(cmd.id);
    }
  } else {
    toast(errMsg(res.data, `Failed to ${action} command`), false);
  }
}

async function loadCommandLogs(cmdId) {
  if (!currentWs || !cmdId) return;
  selectedCmdLogId = cmdId;
  const res = await api.get(
    `/api/v1/workspaces/${currentWs.id}/commands/${encodeURIComponent(cmdId)}/logs`
  );
  if (!res.ok || !res.data || !res.data.data) {
    toast(errMsg(res.data, "Failed to load command output"), false);
    return;
  }
  const item = res.data.data;
  const rt = item.runtime || {};
  const card = $("ws-cmd-logs-card");
  if (card) card.hidden = false;
  const title = $("ws-cmd-logs-title");
  if (title) title.textContent = `Output: ${item.alias}`;
  const meta = $("ws-cmd-logs-meta");
  if (meta) {
    const parts = [`status: ${rt.status || "idle"}`];
    if (rt.pid) parts.push(`pid: ${rt.pid}`);
    if (rt.exit_code !== null && rt.exit_code !== undefined) parts.push(`exit: ${rt.exit_code}`);
    if (rt.trigger) parts.push(`trigger: ${rt.trigger}`);
    if (rt.output_truncated) parts.push("tail truncated (32 KB)");
    if (rt.error) parts.push(`error: ${rt.error}`);
    meta.textContent = parts.join(" · ");
  }
  const out = $("ws-cmd-logs-out");
  if (out) {
    out.textContent = rt.output_tail || "(no output yet)";
    out.scrollTop = out.scrollHeight;
  }
  renderWorkspaceCommands();
}

function bindWorkspaceCommands() {
  const form = $("ws-cmd-form");
  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!currentWs) return;
      const f = e.target;
      const rawTimeout = f.timeout_ms.value.trim();
      const timeoutVal = rawTimeout ? Number(rawTimeout) : null;
      if (rawTimeout && (!Number.isFinite(timeoutVal) || timeoutVal < 1000)) {
        toast("Timeout must be at least 1000 ms (or leave blank)", false);
        return;
      }

      const payload = {
        alias: f.alias.value.trim(),
        command: f.command.value.trim(),
        cwd_rel: f.cwd_rel.value.trim(),
        mode: f.mode.value,
        auto_start: f.auto_start.checked,
        enabled: f.enabled.checked,
        require_for_ticket_done: Boolean(f.require_for_ticket_done && f.require_for_ticket_done.checked),
        timeout_ms: timeoutVal,
        description: f.description.value.trim(),
      };

      const isEdit = Boolean(editingCmdId);
      const res = isEdit
        ? await api.patch(
            `/api/v1/workspaces/${currentWs.id}/commands/${encodeURIComponent(editingCmdId)}`,
            payload,
            api.csrf
          )
        : await api.post(`/api/v1/workspaces/${currentWs.id}/commands`, payload, api.csrf);

      if (res.ok) {
        toast(
          isEdit ? `Command '${payload.alias}' updated` : `Command '${payload.alias}' added`,
          true
        );
        resetCmdForm();
        await loadWorkspaceCommands();
      } else {
        toast(errMsg(res.data, "Failed to save command"), false);
      }
    });
  }

  $("ws-cmd-cancel-edit")?.addEventListener("click", () => resetCmdForm());
  $("btn-cmd-refresh")?.addEventListener("click", () => loadWorkspaceCommands());
  $("btn-cmd-logs-refresh")?.addEventListener("click", () => {
    if (selectedCmdLogId) loadCommandLogs(selectedCmdLogId);
  });
  $("btn-cmd-logs-close")?.addEventListener("click", () => {
    closeCmdLogs();
    renderWorkspaceCommands();
  });
}
