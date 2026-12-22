// MCP Studio Control Plane UI — Capability policy, probes, disputes, & contract watchers.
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

