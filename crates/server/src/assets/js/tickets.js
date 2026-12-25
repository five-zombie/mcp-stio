// MCP Studio Control Plane UI — Task Board tickets, workspace sessions, & plans.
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
  const prPanel = $("td-parity-review-panel");
  if (prPanel) prPanel.hidden = true;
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
    if (t.srp_split && t.srp_split.is_srp_split) {
      const splitBadge = document.createElement("span");
      splitBadge.className = "badge badge-indigo";
      splitBadge.textContent = t.srp_split.blocks_ticket_id
        ? `SRP Split · Blocks: ${t.srp_split.blocks_ticket_id}`
        : "SRP Split";
      badges.appendChild(splitBadge);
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
    if (t.parity_review_pending) {
      const prBadge = document.createElement("span");
      prBadge.className = "badge badge-amber";
      prBadge.textContent = "Parity Review";
      badges.appendChild(prBadge);
    }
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
  const splitEl = $("td-diff-srp-split");
  const waiversEl = $("td-diff-waivers");
  const bannerEl = $("td-diff-srp-banner");
  if (!host) return;

  const files = Array.isArray(data.files) ? data.files : [];
  const summary = data.summary || {};
  const added = Number(summary.total_lines_added ?? 0);
  const removed = Number(summary.total_lines_removed ?? 0);
  const srpSplit = data.srp_split || null;
  const srpWaivers = Array.isArray(data.srp_waivers) ? data.srp_waivers : [];

  if (sumEl) {
    sumEl.className = files.length > 0 ? "badge badge-sky" : "badge badge-slate";
    sumEl.textContent = `${files.length} file${files.length === 1 ? "" : "s"} · +${added} / -${removed}`;
  }
  if (redEl) redEl.hidden = !summary.redacted;
  if (truncEl) truncEl.hidden = !summary.truncated;
  if (splitEl) {
    splitEl.hidden = !(srpSplit && srpSplit.is_srp_split);
    if (srpSplit && srpSplit.blocks_ticket_id) {
      splitEl.textContent = `SRP Split · Blocks: ${srpSplit.blocks_ticket_id}`;
    } else {
      splitEl.textContent = "SRP Split";
    }
  }
  if (waiversEl) {
    waiversEl.hidden = srpWaivers.length === 0;
    waiversEl.textContent = `${srpWaivers.length} SRP waiver${srpWaivers.length === 1 ? "" : "s"}`;
  }
  if (bannerEl) {
    bannerEl.textContent = "";
    const showSplit = Boolean(srpSplit && srpSplit.is_srp_split);
    const showWaivers = srpWaivers.length > 0;
    bannerEl.hidden = !showSplit && !showWaivers;
    if (showSplit) {
      const box = document.createElement("div");
      box.className = "diff-file-card";
      const head = document.createElement("div");
      head.className = "chip-group";
      const tag = document.createElement("span");
      tag.className = "badge badge-indigo";
      tag.textContent = "SRP Split";
      head.appendChild(tag);
      if (srpSplit.blocks_ticket_id) {
        const blk = document.createElement("span");
        blk.className = "badge badge-slate";
        blk.textContent = `Blocks: ${srpSplit.blocks_ticket_id}`;
        head.appendChild(blk);
      }
      box.appendChild(head);
      const createdFiles = Array.isArray(srpSplit.created_files) ? srpSplit.created_files : [];
      if (createdFiles.length > 0) {
        const preview = document.createElement("div");
        preview.className = "chip-group";
        const lbl = document.createElement("span");
        lbl.className = "muted xs";
        lbl.textContent = "New split files:";
        preview.appendChild(lbl);
        for (const p of createdFiles) {
          const code = document.createElement("code");
          code.textContent = String(p);
          preview.appendChild(code);
        }
        box.appendChild(preview);
      }
      bannerEl.appendChild(box);
    }
    if (showWaivers) {
      const box = document.createElement("div");
      box.className = "diff-file-card";
      const title = document.createElement("strong");
      title.className = "xs";
      title.textContent = "Audited SRP Waivers";
      box.appendChild(title);
      for (const w of srpWaivers) {
        const row = document.createElement("div");
        row.className = "chip-group";
        const rBadge = document.createElement("span");
        rBadge.className = "badge badge-amber";
        rBadge.textContent = String(w.rule || "srp_waiver");
        const symCode = document.createElement("code");
        symCode.textContent = w.path ? `${w.path}#${w.target_symbol || ""}` : String(w.target_symbol || "");
        const reasonSpan = document.createElement("span");
        reasonSpan.className = "muted xs";
        reasonSpan.textContent = String(w.reason || "");
        row.append(rBadge, symCode, reasonSpan);
        if (w.lead_approved) {
          const leadBadge = document.createElement("span");
          leadBadge.className = "badge badge-sky";
          leadBadge.textContent = "lead approved";
          row.appendChild(leadBadge);
        }
        box.appendChild(row);
      }
      bannerEl.appendChild(box);
    }
  }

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

function renderParityReviewPanel(pr) {
  const panel = $("td-parity-review-panel");
  if (!panel) return;
  if (!pr || typeof pr !== "object") {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;

  const statusEl = $("td-pr-status");
  const status = String(pr.status || (pr.pending ? "pending" : "reviewed"));
  if (statusEl) {
    if (pr.pending || status === "pending") {
      statusEl.className = "badge badge-amber";
      statusEl.textContent = "Awaiting Human Review";
    } else if (status === "approved" || status === "consumed") {
      statusEl.className = "badge badge-emerald";
      statusEl.textContent = status === "consumed" ? "Approved & Committed" : "Approved (Single-Use Ready)";
    } else if (status === "rejected" || status === "invalidated") {
      statusEl.className = "badge badge-rose";
      statusEl.textContent = status === "invalidated" ? "Approval Invalidated (Buffer Changed)" : "Rejected";
    } else {
      statusEl.className = "badge badge-slate";
      statusEl.textContent = status;
    }
  }

  const hashEl = $("td-pr-hash-status");
  if (hashEl) {
    if (pr.pending) {
      hashEl.hidden = false;
      hashEl.className = pr.bundle_matches ? "badge badge-emerald" : "badge badge-rose";
      hashEl.textContent = pr.bundle_matches ? "Bundle SHA-256 Verified" : "Bundle SHA-256 Mismatch";
    } else {
      hashEl.hidden = true;
    }
  }

  const bundleEl = $("td-pr-bundle");
  if (bundleEl) {
    const sha = String(pr.bundle_sha256 || "");
    if (sha) {
      bundleEl.hidden = false;
      bundleEl.textContent = `sha256:${sha.slice(0, 12)}…`;
      bundleEl.title = sha;
    } else {
      bundleEl.hidden = true;
    }
  }

  const commentEl = $("td-pr-comment");
  if (commentEl) {
    commentEl.textContent = pr.comment ? `Commit comment: ${pr.comment}` : "";
  }

  const escWrap = $("td-pr-escalation");
  if (escWrap) {
    escWrap.textContent = "";
    const reasons = Array.isArray(pr.escalation_reasons) ? pr.escalation_reasons : [];
    for (const r of reasons) {
      const chip = document.createElement("span");
      chip.className = "badge badge-amber";
      chip.textContent = String(r);
      escWrap.appendChild(chip);
    }
  }

  const missingWrap = $("td-pr-missing-wrap");
  const missingList = $("td-pr-missing");
  const missing = Array.isArray(pr.missing) ? pr.missing : [];
  if (missingWrap && missingList) {
    missingList.textContent = "";
    missingWrap.hidden = missing.length === 0;
    for (const item of missing) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";
      const top = document.createElement("div");
      top.className = "chip-group";
      const kindBadge = document.createElement("span");
      kindBadge.className = "badge badge-rose";
      kindBadge.textContent = String(item.kind || "missing");
      const symCode = document.createElement("code");
      symCode.textContent = item.path ? `${item.path}#${item.symbol || ""}` : String(item.symbol || "");
      top.append(kindBadge, symCode);
      if (item.is_public) {
        const pubBadge = document.createElement("span");
        pubBadge.className = "badge badge-amber";
        pubBadge.textContent = "public";
        top.appendChild(pubBadge);
      }
      main.appendChild(top);
      const callers = Array.isArray(item.dangling_callers) ? item.dangling_callers : [];
      if (callers.length > 0) {
        const sub = document.createElement("span");
        sub.className = "muted xs";
        const preview = callers.slice(0, 5).map((c) => `${c.path}:${c.line}`).join(", ");
        sub.textContent = `Dangling callers (${callers.length}): ${preview}`;
        main.appendChild(sub);
      }
      li.appendChild(main);
      missingList.appendChild(li);
    }
  }

  const splitsWrap = $("td-pr-splits-wrap");
  const splitsList = $("td-pr-splits");
  const splits = Array.isArray(pr.split_map) ? pr.split_map : [];
  if (splitsWrap && splitsList) {
    splitsList.textContent = "";
    splitsWrap.hidden = splits.length === 0;
    for (const sp of splits) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";
      const code = document.createElement("code");
      code.textContent = `${sp.from_path || ""}#${sp.from_symbol || ""} -> ${sp.to_path || ""}#${sp.to_symbol || ""}`;
      main.appendChild(code);
      li.appendChild(main);
      splitsList.appendChild(li);
    }
  }

  const expWrap = $("td-pr-explanations-wrap");
  const expList = $("td-pr-explanations");
  const explanations = Array.isArray(pr.parity_explanations) ? pr.parity_explanations : [];
  if (expWrap && expList) {
    expList.textContent = "";
    expWrap.hidden = explanations.length === 0;
    for (const ex of explanations) {
      const li = document.createElement("li");
      li.className = "item-row";
      const main = document.createElement("div");
      main.className = "item-row-main";
      const sym = document.createElement("code");
      sym.textContent = ex.path ? `${ex.path}#${ex.symbol || ""}` : String(ex.symbol || "");
      const detail = document.createElement("span");
      detail.className = "muted xs";
      detail.textContent = `Reason: ${ex.reason || "-"} · Impact: ${ex.impact || "-"} · Replacement: ${ex.replacement || "none"}`;
      main.append(sym, detail);
      li.appendChild(main);
      expList.appendChild(li);
    }
  }

  const decEl = $("td-pr-decision-summary");
  if (decEl) {
    if (!pr.pending && pr.reviewed_by) {
      decEl.hidden = false;
      const when = pr.reviewed_at ? ` · ${new Date(pr.reviewed_at).toLocaleString()}` : "";
      const noteTxt = pr.review_note ? ` — "${pr.review_note}"` : "";
      decEl.textContent = `Reviewed by ${pr.reviewed_by}${when}${noteTxt}`;
    } else {
      decEl.hidden = true;
    }
  }

  const form = $("ticket-parity-review-form");
  if (form) {
    form.hidden = !pr.pending;
    const appBtn = $("btn-td-parity-approve");
    if (appBtn) {
      appBtn.disabled = !pr.bundle_matches;
      appBtn.title = pr.bundle_matches
        ? "Bind a single-use approval token to the verified bundle SHA-256 and thaw ticket"
        : "Cannot approve: staged virtual buffers do not match the escalated bundle SHA-256";
    }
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

  renderParityReviewPanel(detail.parity_review || null);

  const notesList = $("td-notes");
  notesList.textContent = "";
  const notes = (detail.notes || []).filter((n) => n.author !== "system:commit_parity");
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

