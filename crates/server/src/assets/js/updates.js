// MCP Studio Control Plane UI — Update Center & Version Status (F45 / T-45.7).
// Strictly CSP-safe: DOM nodes only, no web storage, no inline styling, no hardcoded URLs.

const updatesState = {
  systemInfo: null,
  status: null,
  includePre: false,
  pageSize: 10,
  page: 1,
  hasMore: false,
  loadedOnce: false,
  selectedDiffTag: "",
  includeDiffFiles: false,
  checking: false,
  diffRequestSeq: 0,
};

function isSafeExternalUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch (_err) {
    return false;
  }
}

function sanitizeCliTag(raw) {
  const s = String(raw || "").trim();
  const cleaned = s.replace(/[^A-Za-z0-9._+-]/g, "");
  return cleaned || "<tag>";
}

function sanitizeRepoSlug(raw) {
  const s = String(raw || "").trim();
  return /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(s) ? s : "<owner>/<repo>";
}

function formatVersionBadgeText(ver) {
  const s = String(ver || "").trim();
  if (!s) return "unknown";
  return s.startsWith("v") || s.startsWith("V") ? s : `v${s}`;
}

function formatShortDate(iso) {
  const s = String(iso || "").trim();
  if (!s) return "-";
  return s.length >= 10 ? s.slice(0, 10) : s;
}

function formatTimestampMs(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) return "Never";
  try {
    return new Date(ms).toLocaleString();
  } catch (_err) {
    return String(ms);
  }
}

function tierBadgeMeta(tier) {
  const norm = String(tier || "safe").toLowerCase();
  if (norm === "major-breaking") {
    return { cls: "badge badge-rose", dotCls: "dot dot-error", label: "major-breaking", shortLabel: "Breaking" };
  }
  if (norm === "minor-breaking") {
    return { cls: "badge badge-amber", dotCls: "dot dot-degraded", label: "minor-breaking", shortLabel: "Migration" };
  }
  return { cls: "badge badge-emerald", dotCls: "dot dot-running", label: "safe", shortLabel: "Update" };
}

function tierSourceLabel(source) {
  if (source === "marker") return "Release marker";
  if (source === "conflict_strictest") return "Strictest of marker + SemVer";
  if (source === "semver") return "SemVer default";
  return "Unknown";
}

function installModeLabel(mode) {
  if (mode === "user_writable") return "user_writable (self-update ready)";
  if (mode === "system_readonly") return "system_readonly (package / sudo required)";
  if (mode === "container") return "container (pull new image tag)";
  return mode ? String(mode) : "unknown";
}

function setExternalLink(el, rawUrl, labelText) {
  if (!el) return;
  if (isSafeExternalUrl(rawUrl)) {
    el.href = rawUrl.trim();
    el.textContent = labelText;
    el.hidden = false;
  } else {
    el.removeAttribute("href");
    el.hidden = true;
  }
}

async function copyUpdateCommand(text, label) {
  const value = String(text || "").trim();
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    toast(`${label} copied`, true);
  } catch (_err) {
    toast(`Failed to copy ${label.toLowerCase()}`, false);
  }
}

function appendKvPair(dl, key, val) {
  const dt = document.createElement("dt");
  dt.textContent = key;
  const dd = document.createElement("dd");
  dd.textContent = String(val);
  dl.append(dt, dd);
}

function applySystemInfoToUpdatesUI(info) {
  updatesState.systemInfo = info || null;
  if (!info) return;

  const verBtn = $("sidebar-version-btn");
  const verLabel = $("sidebar-version-label");
  const updBadge = $("sidebar-update-badge");
  const navDot = $("nav-settings-update-dot");

  if (verLabel) verLabel.textContent = formatVersionBadgeText(info.version);
  if (verBtn) verBtn.hidden = false;

  const summary = info.update_status || {};
  const hasUpdate = Boolean(summary.has_update);
  const tierInfo = tierBadgeMeta(summary.effective_tier);

  if (updBadge) {
    if (hasUpdate) {
      updBadge.textContent = tierInfo.shortLabel;
      updBadge.className = `${tierInfo.cls} sidebar-update-badge`;
      updBadge.hidden = false;
    } else {
      updBadge.hidden = true;
    }
  }
  if (navDot) {
    if (hasUpdate) {
      navDot.className = tierInfo.dotCls;
      navDot.title = `Update available (${tierInfo.label})`;
      navDot.hidden = false;
    } else {
      navDot.hidden = true;
    }
  }

  const schemaDl = $("settings-schema");
  if (schemaDl) {
    schemaDl.textContent = "";
    appendKvPair(schemaDl, "version", formatVersionBadgeText(info.version));
    appendKvPair(schemaDl, "schema_epoch", info.schema_epoch || "-");
    appendKvPair(
      schemaDl,
      "schema_version",
      `${info.schema_version ?? "-"} / ${info.max_schema_version ?? "-"}`
    );
    appendKvPair(schemaDl, "release_repo", info.release_repo || "-");
    if (summary.checked) {
      appendKvPair(
        schemaDl,
        "update_status",
        hasUpdate
          ? `${summary.latest_tag || "available"} (${summary.effective_tier || "safe"})`
          : "Up to date"
      );
    }
  }
}

async function refreshSystemInfoForUpdates() {
  try {
    const res = await api.get("/api/v1/system/info");
    if (!res.ok || !res.data || !res.data.data) return;
    applySystemInfoToUpdatesUI(res.data.data);
  } catch (_err) {
    // Non-blocking boot probe; keep prior badge state on transient failure.
  }
}

function renderRateLimitNotice(rateLimited, rateLimit, fallbackUrl) {
  const box = $("upd-rate-limit-box");
  const textEl = $("upd-rate-limit-msg");
  const linkEl = $("upd-rate-limit-link");
  if (!box || !textEl) return;

  if (!rateLimited) {
    box.hidden = true;
    textEl.textContent = "";
    setExternalLink(linkEl, "", "");
    return;
  }

  const status = rateLimit && rateLimit.status ? `HTTP ${rateLimit.status}` : "rate limit";
  const retry =
    rateLimit && typeof rateLimit.retry_after_secs === "number"
      ? ` Retry after ~${rateLimit.retry_after_secs}s.`
      : "";
  textEl.textContent = `GitHub API rate limit active (${status}).${retry} Showing cached data when available; direct CLI downloads (--version <tag>) bypass the API quota.`;
  setExternalLink(linkEl, fallbackUrl, "Open GitHub Releases");
  box.hidden = false;
}

function renderBreakingAlert(tier, source, schemaImpact, migrationNotes) {
  const card = $("upd-breaking-card");
  const tierBadge = $("upd-breaking-tier-badge");
  const srcBadge = $("upd-breaking-source-badge");
  const consequence = $("upd-breaking-consequence");
  const schemaWrap = $("upd-breaking-schema-wrap");
  const schemaPre = $("upd-breaking-schema");
  const notesWrap = $("upd-breaking-notes-wrap");
  const notesPre = $("upd-breaking-notes");
  if (!card) return;

  const norm = String(tier || "safe").toLowerCase();
  if (norm === "safe" || !tier) {
    card.hidden = true;
    return;
  }

  const meta = tierBadgeMeta(norm);
  card.className = norm === "major-breaking" ? "card upd-alert-major" : "card upd-alert-minor";
  if (tierBadge) {
    tierBadge.className = meta.cls;
    tierBadge.textContent = meta.label;
  }
  if (srcBadge) {
    srcBadge.textContent = tierSourceLabel(source);
  }
  if (consequence) {
    consequence.textContent =
      norm === "major-breaking"
        ? "In-place migration is blocked by default (exit code 10 even with --yes). Overriding requires --allow-major-breaking, which archives data_dir to data_dir.bak-<old_version> before clean startup."
        : "Automatic pre-update SQLite snapshot is created at data_dir/backups/pre-update-<old>-to-<new>.db before replacing the binary. Proceeding requires --allow-minor-breaking (or TTY confirmation).";
  }

  const schemaText = String(schemaImpact || "").trim();
  if (schemaWrap && schemaPre) {
    schemaWrap.hidden = !schemaText;
    schemaPre.textContent = schemaText;
  }
  const notesText = String(migrationNotes || "").trim();
  if (notesWrap && notesPre) {
    notesWrap.hidden = !notesText;
    notesPre.textContent = notesText;
  }
  card.hidden = false;
}

function buildUpdateCliCommand(tag, tier, direction, installMode) {
  const safeTag = sanitizeCliTag(tag);
  const info = updatesState.systemInfo || {};
  const repoSlug = sanitizeRepoSlug(
    (updatesState.status && updatesState.status.release_repo) || info.release_repo
  );
  if (installMode === "container") {
    return `docker pull ghcr.io/${repoSlug}:${safeTag}`;
  }
  const prefix = installMode === "system_readonly" ? "sudo " : "";
  const parts = [`${prefix}mcp-studio update --version ${safeTag}`];
  if (direction === "downgrade") parts.push("--force");
  if (tier === "minor-breaking") parts.push("--allow-minor-breaking");
  if (tier === "major-breaking") parts.push("--allow-major-breaking");
  return parts.join(" ");
}

function renderCliHelper(targetTag, tier, direction) {
  const status = updatesState.status || {};
  const installMode = status.install_mode || "user_writable";
  const effectiveTag = targetTag || status.latest_tag || "<tag>";
  const effectiveTier = tier || status.effective_tier || "safe";
  const effectiveDir = direction || status.direction || "upgrade";

  const modeNote = $("upd-cli-mode-note");
  if (modeNote) {
    if (installMode === "container") {
      modeNote.textContent =
        "Container environment detected. Pull the target image tag and recreate the container rather than replacing the binary inside the container.";
    } else if (installMode === "system_readonly") {
      modeNote.textContent =
        "Read-only system install detected (e.g. .deb under /usr/bin). Commands below include sudo; consider user-space installation (~/.local/bin) for rootless self-updates.";
    } else {
      modeNote.textContent =
        "User-writable binary detected. Run these commands directly from your shell and restart any running service after updating.";
    }
  }

  const diffCmdEl = $("upd-cmd-diff");
  if (diffCmdEl) {
    diffCmdEl.textContent =
      effectiveTag === "<tag>"
        ? "mcp-studio update --diff"
        : `mcp-studio update --diff-to ${sanitizeCliTag(effectiveTag)}`;
  }

  const updateCmdEl = $("upd-cmd-update");
  if (updateCmdEl) {
    updateCmdEl.textContent = buildUpdateCliCommand(
      effectiveTag,
      effectiveTier,
      effectiveDir,
      installMode
    );
  }

  const rbRow = $("upd-cmd-rollback-row");
  const rbCmdEl = $("upd-cmd-rollback");
  if (rbRow && rbCmdEl) {
    const rbPrefix = installMode === "system_readonly" ? "sudo " : "";
    rbCmdEl.textContent = `${rbPrefix}mcp-studio update --rollback`;
    rbRow.hidden = !status.rollback_available;
  }
}

function renderStatusCard(data) {
  updatesState.status = data;
  const info = updatesState.systemInfo || {};
  const badge = $("upd-status-badge");
  const msgEl = $("upd-status-msg");
  const dl = $("upd-status-kv");

  if (badge) {
    if (data.rate_limited && !data.latest_tag) {
      badge.className = "badge badge-amber";
      badge.textContent = "Rate Limited";
    } else if (data.has_update) {
      const meta = tierBadgeMeta(data.effective_tier);
      badge.className = meta.cls;
      badge.textContent = `${meta.shortLabel} (${data.latest_tag || "new"})`;
    } else if (data.latest_tag) {
      badge.className = "badge badge-emerald";
      badge.textContent = "Up to date";
    } else {
      badge.className = "badge badge-slate";
      badge.textContent = "Unavailable";
    }
  }

  if (msgEl) {
    if (data.has_update) {
      const behind = Number(data.releases_behind || 0);
      const staleNote = data.stale ? " (stale cached metadata)" : "";
      msgEl.textContent = `New release ${data.latest_tag || ""} is available (${behind} release${behind === 1 ? "" : "s"} ahead of ${formatVersionBadgeText(data.current_version)})${staleNote}.`;
    } else if (data.latest_tag) {
      const staleNote = data.stale ? " (stale cached metadata)" : "";
      msgEl.textContent = `Running ${formatVersionBadgeText(data.current_version)} — no newer release found on the selected channel${staleNote}.`;
    } else {
      msgEl.textContent = "Unable to retrieve latest release metadata.";
    }
  }

  if (dl) {
    dl.textContent = "";
    appendKvPair(dl, "Installed Version", formatVersionBadgeText(data.current_version));
    appendKvPair(dl, "Latest Release", data.latest_tag || "-");
    appendKvPair(dl, "Platform", info.os && info.arch ? `${info.os}/${info.arch}` : "-");
    appendKvPair(
      dl,
      "SQLite Schema",
      info.schema_epoch
        ? `${info.schema_epoch} (v${info.schema_version ?? "-"} / max v${info.max_schema_version ?? "-"})`
        : "-"
    );
    appendKvPair(dl, "Install Mode", installModeLabel(data.install_mode));
    appendKvPair(dl, "Rollback Backup", data.rollback_available ? "Available (mcp-studio.prev)" : "None");
    appendKvPair(dl, "Release Repo", data.release_repo || "-");
    appendKvPair(dl, "Last Checked", formatTimestampMs(data.checked_at_ms));
  }

  renderRateLimitNotice(Boolean(data.rate_limited), data.rate_limit, data.releases_url);
  renderBreakingAlert(
    data.has_update ? data.effective_tier : null,
    data.tier_source,
    data.schema_impact,
    data.migration_notes
  );

  // Sync sidebar badge using latest status snapshot without another network call.
  const syntheticInfo = {
    ...(info || {}),
    version: info.version || data.current_version,
    release_repo: data.release_repo || info.release_repo,
    update_status: {
      checked: Boolean(data.latest_tag),
      has_update: Boolean(data.has_update),
      current_version: data.current_version,
      latest_tag: data.latest_tag,
      releases_behind: data.releases_behind || 0,
      effective_tier: data.effective_tier,
      tier_source: data.tier_source,
      rate_limited: Boolean(data.rate_limited),
      rate_limit: data.rate_limit,
      checked_at_ms: data.checked_at_ms,
      stale: Boolean(data.stale),
    },
  };
  applySystemInfoToUpdatesUI(syntheticInfo);

  const defaultTag = updatesState.selectedDiffTag || data.latest_tag || "";
  renderCliHelper(defaultTag, data.effective_tier, data.direction);
}

function renderReleasesTable(data) {
  const tbody = $("upd-releases-tbody");
  const msgEl = $("upd-releases-msg");
  const prevBtn = $("upd-btn-prev-page");
  const nextBtn = $("upd-btn-next-page");
  const pageLbl = $("upd-page-label");
  if (!tbody) return;

  tbody.textContent = "";
  const items = Array.isArray(data.items) ? data.items : [];
  updatesState.hasMore = Boolean(data.has_more);

  if (pageLbl) pageLbl.textContent = `Page ${data.page || updatesState.page}`;
  if (prevBtn) prevBtn.disabled = (data.page || updatesState.page) <= 1;
  if (nextBtn) nextBtn.disabled = !updatesState.hasMore;

  if (msgEl) {
    if (items.length === 0) {
      msgEl.textContent = data.rate_limited
        ? "Releases list unavailable while GitHub API rate limit is active."
        : "No published releases matched the current filter.";
      msgEl.hidden = false;
    } else {
      msgEl.hidden = true;
      msgEl.textContent = "";
    }
  }

  const installMode = (updatesState.status && updatesState.status.install_mode) || "user_writable";
  for (const rel of items) {
    const tr = document.createElement("tr");

    const tdTag = document.createElement("td");
    const tagCode = document.createElement("code");
    tagCode.textContent = rel.tag_name || "-";
    tdTag.appendChild(tagCode);
    if (isSafeExternalUrl(rel.html_url)) {
      const ext = document.createElement("a");
      ext.href = rel.html_url.trim();
      ext.target = "_blank";
      ext.rel = "noopener noreferrer";
      ext.className = "upd-row-link xs";
      ext.textContent = "Notes";
      tdTag.appendChild(ext);
    }

    const tdChan = document.createElement("td");
    const chanBadge = document.createElement("span");
    chanBadge.className = rel.channel === "prerelease" ? "badge badge-sky" : "badge badge-slate";
    chanBadge.textContent = rel.channel || "stable";
    tdChan.appendChild(chanBadge);

    const tdDate = document.createElement("td");
    tdDate.className = "muted xs";
    tdDate.textContent = formatShortDate(rel.published_at);

    const tdTier = document.createElement("td");
    const tMeta = tierBadgeMeta(rel.tier);
    const tierBadge = document.createElement("span");
    tierBadge.className = tMeta.cls;
    tierBadge.textContent = tMeta.label;
    tierBadge.title = tierSourceLabel(rel.tier_source);
    tdTier.appendChild(tierBadge);
    if (rel.marker_conflict) {
      const cBadge = document.createElement("span");
      cBadge.className = "badge badge-amber upd-conflict-chip";
      cBadge.textContent = "strictest";
      tdTier.appendChild(cBadge);
    }

    const tdStatus = document.createElement("td");
    const stBadge = document.createElement("span");
    if (rel.is_installed) {
      stBadge.className = "badge badge-indigo";
      stBadge.textContent = "Installed";
    } else if (rel.is_newer) {
      stBadge.className = "badge badge-emerald";
      stBadge.textContent = "Newer";
    } else if (rel.is_downgrade) {
      stBadge.className = "badge badge-slate";
      stBadge.textContent = "Older";
    } else {
      stBadge.className = "badge badge-slate";
      stBadge.textContent = "Available";
    }
    tdStatus.appendChild(stBadge);

    const tdAct = document.createElement("td");
    tdAct.className = "upd-row-actions";

    const btnDiff = document.createElement("button");
    btnDiff.type = "button";
    btnDiff.className = "btn btn-secondary btn-xs";
    btnDiff.textContent = "Inspect Diff";
    btnDiff.addEventListener("click", () => {
      const input = $("upd-diff-target");
      if (input) input.value = rel.tag_name || "";
      loadUpdatesDiff(rel.tag_name || "");
      $("upd-diff-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    const btnCopy = document.createElement("button");
    btnCopy.type = "button";
    btnCopy.className = "btn btn-ghost btn-xs";
    btnCopy.textContent = "Copy Cmd";
    btnCopy.addEventListener("click", () => {
      const dir = rel.is_downgrade ? "downgrade" : rel.is_installed ? "same" : "upgrade";
      const cmd = buildUpdateCliCommand(rel.tag_name, rel.tier, dir, installMode);
      copyUpdateCommand(cmd, `Update command for ${rel.tag_name}`);
    });

    tdAct.append(btnDiff, btnCopy);
    tr.append(tdTag, tdChan, tdDate, tdTier, tdStatus, tdAct);
    tbody.appendChild(tr);
  }
}

function warningDisplayText(code) {
  if (code === "schema_downgrade_risk") {
    return "Downgrade risk: older binary will fail startup if SQLite schema_version is already newer.";
  }
  if (code === "dev_build_skip_compare") {
    return "Local tag was not found on GitHub (dev build); Compare API skipped.";
  }
  if (code === "rate_limited") {
    return "GitHub API rate limit reached; showing partial or cached data.";
  }
  return String(code);
}

function renderDiffPanel(data) {
  updatesState.selectedDiffTag = data.to || "";
  const dirBadge = $("upd-diff-direction-badge");
  const tierBadge = $("upd-diff-tier-badge");
  const srcBadge = $("upd-diff-source-badge");
  const sumEl = $("upd-diff-summary");
  const warnHost = $("upd-diff-warnings");
  const relList = $("upd-diff-releases-list");
  const schemaWrap = $("upd-diff-schema-wrap");
  const schemaPre = $("upd-diff-schema");
  const notesWrap = $("upd-diff-notes-wrap");
  const notesPre = $("upd-diff-notes");
  const commitsWrap = $("upd-diff-commits-wrap");
  const commitsList = $("upd-diff-commits-list");
  const filesWrap = $("upd-diff-files-wrap");
  const filesTbody = $("upd-diff-files-tbody");
  const cmpLink = $("upd-diff-compare-link");

  if (dirBadge) {
    const dir = data.direction || "same";
    dirBadge.textContent = dir === "upgrade" ? "Upgrade" : dir === "downgrade" ? "Downgrade" : "Same";
    dirBadge.className =
      dir === "upgrade" ? "badge badge-emerald" : dir === "downgrade" ? "badge badge-amber" : "badge badge-slate";
  }
  if (tierBadge) {
    const tMeta = tierBadgeMeta(data.effective_tier);
    tierBadge.className = tMeta.cls;
    tierBadge.textContent = tMeta.label;
  }
  if (srcBadge) {
    srcBadge.textContent = tierSourceLabel(data.tier_source);
  }
  if (sumEl) {
    const relCount = Array.isArray(data.releases_in_range) ? data.releases_in_range.length : 0;
    const commitCount = Number(data.total_commits || 0);
    const trunc = data.truncated ? " (truncated)" : "";
    const staleNote = data.stale ? " · stale cache" : "";
    sumEl.textContent = `${data.from || "-"} -> ${data.to || "-"} · ${relCount} release(s) · ${commitCount} commit(s)${trunc}${staleNote}`;
  }

  if (warnHost) {
    warnHost.textContent = "";
    const warnings = Array.isArray(data.warnings) ? data.warnings.slice() : [];
    if (data.truncated) warnings.push("GitHub Compare API truncated commits/files; open full compare link below.");
    warnHost.hidden = warnings.length === 0;
    for (const w of warnings) {
      const box = document.createElement("p");
      box.className = "modal-warn-box xs";
      box.textContent = warningDisplayText(w);
      warnHost.appendChild(box);
    }
  }

  if (relList) {
    relList.textContent = "";
    const rels = Array.isArray(data.releases_in_range) ? data.releases_in_range : [];
    if (rels.length === 0) {
      const li = document.createElement("li");
      li.className = "muted xs";
      li.textContent = "No intermediate releases found in GitHub metadata for this range.";
      relList.appendChild(li);
    } else {
      for (const r of rels) {
        const li = document.createElement("li");
        li.className = "upd-diff-item";
        const head = document.createElement("div");
        head.className = "meta-row";
        const code = document.createElement("code");
        code.textContent = r.tag_name || r.version || "-";
        const tb = document.createElement("span");
        const rm = tierBadgeMeta(r.tier);
        tb.className = rm.cls;
        tb.textContent = rm.label;
        const dt = document.createElement("span");
        dt.className = "muted xs";
        dt.textContent = `${formatShortDate(r.published_at)} · ${tierSourceLabel(r.tier_source)}`;
        head.append(code, tb, dt);
        li.appendChild(head);
        if (r.summary) {
          const sumLine = document.createElement("p");
          sumLine.className = "xs muted";
          sumLine.textContent = String(r.summary).split("\n")[0];
          li.appendChild(sumLine);
        }
        relList.appendChild(li);
      }
    }
  }

  const impacts = Array.isArray(data.schema_impacts) ? data.schema_impacts : [];
  if (schemaWrap && schemaPre) {
    schemaWrap.hidden = impacts.length === 0;
    schemaPre.textContent = impacts.map((i) => `[${i.tag_name}] ${i.impact}`).join("\n");
  }
  const mergedNotes = String(data.merged_migration_notes || "").trim();
  if (notesWrap && notesPre) {
    notesWrap.hidden = !mergedNotes;
    notesPre.textContent = mergedNotes;
  }

  const commits = Array.isArray(data.commits) ? data.commits : [];
  if (commitsWrap && commitsList) {
    commitsWrap.hidden = commits.length === 0;
    commitsList.textContent = "";
    for (const c of commits.slice(0, 40)) {
      const li = document.createElement("li");
      li.className = "upd-commit-row xs";
      const sha = document.createElement("code");
      sha.textContent = c.short_sha || String(c.sha || "").slice(0, 7);
      const msg = document.createElement("span");
      msg.textContent = c.message || "";
      const meta = document.createElement("span");
      meta.className = "muted";
      meta.textContent = c.author ? `— ${c.author}` : "";
      li.append(sha, msg, meta);
      commitsList.appendChild(li);
    }
  }

  const files = Array.isArray(data.files) ? data.files : [];
  if (filesWrap && filesTbody) {
    filesWrap.hidden = !updatesState.includeDiffFiles || files.length === 0;
    filesTbody.textContent = "";
    for (const f of files.slice(0, 120)) {
      const tr = document.createElement("tr");
      const tdSt = document.createElement("td");
      tdSt.textContent = f.status || "modified";
      const tdPath = document.createElement("td");
      const pathCode = document.createElement("code");
      pathCode.textContent = f.filename || "-";
      tdPath.appendChild(pathCode);
      const tdDelta = document.createElement("td");
      tdDelta.className = "muted xs";
      tdDelta.textContent = `+${f.additions ?? 0} -${f.deletions ?? 0}`;
      tr.append(tdSt, tdPath, tdDelta);
      filesTbody.appendChild(tr);
    }
  }

  setExternalLink(cmpLink, data.compare_url, "Open full compare on GitHub");
  renderCliHelper(data.to, data.effective_tier, data.direction);
  renderBreakingAlert(
    data.effective_tier,
    data.tier_source,
    impacts.map((i) => `[${i.tag_name}] ${i.impact}`).join("\n"),
    mergedNotes
  );
}

async function loadUpdatesStatus(forceRefresh = false) {
  const btn = $("upd-btn-check");
  if (forceRefresh) {
    if (updatesState.checking) return;
    updatesState.checking = true;
    if (btn) btn.classList.add("is-loading");
  }
  try {
    const res = forceRefresh
      ? await api.post(
          "/api/v1/system/updates/check",
          { include_prerelease: updatesState.includePre },
          api.csrf
        )
      : await api.get(
          `/api/v1/system/updates/status?pre=${updatesState.includePre ? "true" : "false"}`
        );
    if (!res.ok) {
      toast(errMsg(res.data, "Failed to check updates"), false);
      return;
    }
    if (res.data && res.data.data) {
      renderStatusCard(res.data.data);
      if (forceRefresh) {
        toast("Update check completed", true);
      }
    }
  } catch (_err) {
    toast("Network error while checking updates", false);
  } finally {
    if (forceRefresh) {
      updatesState.checking = false;
      if (btn) btn.classList.remove("is-loading");
    }
  }
}

async function loadUpdatesReleasesPage() {
  const msgEl = $("upd-releases-msg");
  if (msgEl) {
    msgEl.textContent = "Loading releases…";
    msgEl.hidden = false;
  }
  try {
    const qs = new URLSearchParams({
      pre: updatesState.includePre ? "true" : "false",
      limit: String(updatesState.pageSize),
      page: String(updatesState.page),
    });
    const res = await api.get(`/api/v1/system/updates/releases?${qs.toString()}`);
    if (!res.ok) {
      if (msgEl) {
        msgEl.textContent = errMsg(res.data, "Failed to load releases list.");
        msgEl.hidden = false;
      }
      return;
    }
    if (res.data && res.data.data) {
      renderReleasesTable(res.data.data);
      if (res.data.data.rate_limited) {
        renderRateLimitNotice(true, res.data.data.rate_limit, res.data.data.releases_url);
      }
    }
  } catch (_err) {
    if (msgEl) {
      msgEl.textContent = "Network error while loading releases list.";
      msgEl.hidden = false;
    }
  }
}

async function loadUpdatesDiff(explicitTag) {
  const tag = String(explicitTag !== undefined ? explicitTag : ($("upd-diff-target")?.value || "")).trim();
  const seq = (updatesState.diffRequestSeq += 1);
  const msgEl = $("upd-diff-summary");
  if (msgEl) msgEl.textContent = "Loading diff…";

  try {
    const qs = new URLSearchParams({
      files: updatesState.includeDiffFiles ? "true" : "false",
      pre: updatesState.includePre ? "true" : "false",
    });
    if (tag) qs.set("to", tag);

    const res = await api.get(`/api/v1/system/updates/diff?${qs.toString()}`);
    if (seq !== updatesState.diffRequestSeq) return;
    if (!res.ok) {
      if (msgEl) msgEl.textContent = errMsg(res.data, "Failed to load diff.");
      toast(errMsg(res.data, "Failed to load diff"), false);
      return;
    }
    if (res.data && res.data.data) {
      renderDiffPanel(res.data.data);
      const input = $("upd-diff-target");
      if (input && !input.value && res.data.data.to) {
        input.value = res.data.data.to;
      }
    }
  } catch (_err) {
    if (seq !== updatesState.diffRequestSeq) return;
    if (msgEl) msgEl.textContent = "Network error while loading diff.";
  }
}

async function loadUpdatesTab(forceCheck = false) {
  updatesState.loadedOnce = true;
  await loadUpdatesStatus(forceCheck);
  await loadUpdatesReleasesPage();
  const diffTarget = updatesState.selectedDiffTag || (updatesState.status && updatesState.status.latest_tag) || "";
  if (diffTarget) {
    const input = $("upd-diff-target");
    if (input && !input.value) input.value = diffTarget;
  }
}

async function openUpdatesSettingsTab() {
  navigate("settings", false);
  setHash("#settings/updates");
  for (const b of document.querySelectorAll("[data-settings-tab]")) {
    b.classList.toggle("is-active", b.getAttribute("data-settings-tab") === "updates");
  }
  for (const t of ["account", "cloudflare", "agent-support", "updates", "instance"]) {
    const panel = $(`settings-tab-${t}`);
    if (panel) panel.hidden = t !== "updates";
  }
  await Promise.all([
    refreshSystemInfoForUpdates(),
    loadUpdatesTab(false),
  ]);
}

function bindUpdates() {
  $("sidebar-version-btn")?.addEventListener("click", () => {
    openUpdatesSettingsTab();
  });
  $("btn-instance-open-updates")?.addEventListener("click", () => {
    openUpdatesSettingsTab();
  });
  $("upd-btn-check")?.addEventListener("click", async () => {
    await loadUpdatesStatus(true);
    await loadUpdatesReleasesPage();
  });
  $("upd-toggle-pre")?.addEventListener("change", async (e) => {
    updatesState.includePre = Boolean(e.target.checked);
    updatesState.page = 1;
    await loadUpdatesTab(false);
  });
  $("upd-page-size")?.addEventListener("change", async (e) => {
    const val = parseInt(e.target.value, 10);
    if (Number.isFinite(val) && val >= 1 && val <= 100) {
      updatesState.pageSize = val;
      updatesState.page = 1;
      await loadUpdatesReleasesPage();
    }
  });
  $("upd-btn-prev-page")?.addEventListener("click", async () => {
    if (updatesState.page <= 1) return;
    updatesState.page -= 1;
    await loadUpdatesReleasesPage();
  });
  $("upd-btn-next-page")?.addEventListener("click", async () => {
    if (!updatesState.hasMore) return;
    updatesState.page += 1;
    await loadUpdatesReleasesPage();
  });
  $("upd-diff-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await loadUpdatesDiff();
  });
  $("upd-diff-files")?.addEventListener("change", async (e) => {
    updatesState.includeDiffFiles = Boolean(e.target.checked);
    if (updatesState.selectedDiffTag || ($("upd-diff-target")?.value || "").trim()) {
      await loadUpdatesDiff();
    }
  });
  $("upd-copy-diff")?.addEventListener("click", () => {
    copyUpdateCommand($("upd-cmd-diff")?.textContent, "Diff command");
  });
  $("upd-copy-update")?.addEventListener("click", () => {
    copyUpdateCommand($("upd-cmd-update")?.textContent, "Update command");
  });
  $("upd-copy-rollback")?.addEventListener("click", () => {
    copyUpdateCommand($("upd-cmd-rollback")?.textContent, "Rollback command");
  });
  $("upd-btn-open-docs")?.addEventListener("click", () => {
    openDocsRoute("#docs/commands-resources-and-ops/versioning-and-self-update", true);
  });
}
