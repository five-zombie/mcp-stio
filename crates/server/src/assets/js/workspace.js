// MCP Studio Control Plane UI — Workspace detail, knowledges, & config module.
// ---------------------------------------------------------------- workspace detail window

function renderWorkspaceHero(item) {
  const rt = item.runtime || {};
  const status = rt.status || "stopped";
  const isRunning = status === "running";

  $("ws-crumb-name").textContent = item.title;
  $("ws-open-new-tab").href = `#ws/${encodeURIComponent(item.id)}`;
  $("ws-detail-dot").className = statusDotClass(status);
  $("ws-detail-title").textContent = item.title;
  $("ws-detail-id").textContent = item.id;
  const stBadge = $("ws-detail-status-badge");
  stBadge.className = statusBadgeClass(status);
  stBadge.textContent = status;

  const ep = rt.actual_port
    ? `${item.host}:${rt.actual_port}`
    : (item.preferred_port ? `${item.host}:${item.preferred_port} (not listening)` : `${item.host}:auto`);
  $("ws-detail-endpoint").textContent = ep;
  if ($("ws-detail-dir")) {
    $("ws-detail-dir").textContent = item.project_dir || "(not set)";
  }
  const sessCount = Number(item.connected_sessions) || 0;
  if ($("ws-detail-sessions")) {
    $("ws-detail-sessions").textContent = `${sessCount} session${sessCount === 1 ? "" : "s"}`;
  }
  if ($("ws-tab-sessions-count")) {
    $("ws-tab-sessions-count").textContent = String(sessCount);
    $("ws-tab-sessions-count").className = sessCount > 0 ? "badge badge-emerald" : "badge badge-slate";
  }
  $("ws-shared-badge").hidden = !item.shared_project_dir_warning;

  const disabledGates = Array.isArray(item.disabled_primary_gates)
    ? item.disabled_primary_gates
    : collectDisabledPrimaryGates(item.gates || {});
  const gatesOffBadge = $("ws-gates-off-badge");
  if (gatesOffBadge) {
    gatesOffBadge.hidden = disabledGates.length === 0;
    gatesOffBadge.textContent = disabledGates.length > 0
      ? `Gates OFF (${disabledGates.length})`
      : "Gates OFF";
  }
  const gatesBanner = $("ws-gates-disabled-banner");
  if (gatesBanner) {
    if (disabledGates.length > 0) {
      gatesBanner.hidden = false;
      gatesBanner.textContent =
        `Warning: primary quality gate(s) currently OFF for this workspace: ${disabledGates.join(", ")}. Re-enable in Listener & Path Settings -> Workspace Quality Gates when done.`;
    } else {
      gatesBanner.hidden = true;
      gatesBanner.textContent = "";
    }
  }

  const pubUrl = item.tunnel && item.tunnel.public_url;
  $("ws-detail-pub-wrap").hidden = !pubUrl;
  $("ws-detail-pub").textContent = pubUrl || "";

  $("ws-btn-start").hidden = isRunning;
  $("ws-btn-restart").hidden = !isRunning;
  $("ws-btn-stop").hidden = !isRunning;
}

async function openWorkspace(id, initialTab = "listener", updateHash = true) {
  selectedWsId = id;
  const detailRes = await api.get(`/api/v1/workspaces/${id}`);
  if (!detailRes.ok) {
    toast(errMsg(detailRes.data, "Workspace not found"), false);
    navigate("workspaces");
    return;
  }
  const d = detailRes.data.data;
  const listItem = allWorkspaces.find((w) => w.id === id);
  currentWs = Object.assign({}, listItem || {}, d);

  domainResolved = false;
  publicHealthy = false;
  oauthHealthChecking = false;
  oauthHealthStatus = "skipped";
  oauthHealthDetail = "";
  renderWorkspaceHero(currentWs);
  fillGeneralForm(currentWs);
  const fallbackMode = currentWs.auth_mode || "bearer";
  currentAuthMethods = [{ method: fallbackMode, applies_to: fallbackMode === "none" ? "local_only" : "all", enabled: true }];
  savedAuthMethods = currentAuthMethods.map((m) => Object.assign({}, m));
  renderAuthMethods();
  syncAuthModeUI();
  $("ws-delete-form").confirm_slug.value = "";
  $("ws-delete-form").confirm_slug.placeholder = currentWs.slug;
  $("token-once").hidden = true;
  wsRequestTraces = [];
  selectedTraceId = null;
  wsLogEntries = [];
  syncListenUI();
  renderTraceList();
  renderTraceInspector(null);
  renderWsLogs();

  navigate("ws-detail", false);
  if (updateHash) setHash(`#ws/${encodeURIComponent(id)}`);
  switchTab(initialTab);

  selectedTicketId = null;
  knlDir = currentWs.knowledge_dir || ".knowledges";
  knlFiles = [];
  knlSelectedPath = null;
  knlCurrentContent = "";
  if (tokenScopeBuilder) tokenScopeBuilder.setValues(DEFAULT_SCOPES);
  renderTicketDetailEmpty();
  renderKnowledgeEmpty();
  if (typeof resetRawAssetsState === "function") resetRawAssetsState();
  resetCmdForm();
  if (typeof resetProbeForm === "function") resetProbeForm();
  closeCmdLogs();

  workspaceDetectedStack = null;
  if ($("ws-stack-detect-box")) $("ws-stack-detect-box").hidden = true;

  await Promise.all([
    loadWorkspaceCommands(),
    loadWorkspaceKnowledges(),
    loadAuthMethods(),
    loadPlans(),
    loadTickets(),
    loadContractWatchers(),
    loadDisputes(),
    loadCapabilityPolicy(),
    loadCapabilityProbes(),
    loadWsSessions(),
    loadTokens(),
    loadOAuth(),
    loadHeaders(),
    loadCors(),
    loadTunnel(),
    loadWorkspaceRequests(),
    loadWorkspaceLogs(),
    detectWorkspaceFormStack(currentWs.project_dir || "", true),
  ]);
}

async function detectWorkspaceFormStack(dirPath, silent = false) {
  const box = $("ws-stack-detect-box");
  const badges = $("ws-stack-badges");
  const note = $("ws-stack-note");
  const applyBtn = $("btn-ws-apply-stack");
  if (!box || !badges || !note || !applyBtn) return;

  const trimmed = String(dirPath || "").trim();
  workspaceDetectedStack = null;
  if (!trimmed) {
    box.hidden = true;
    return;
  }

  const res = await api.post("/api/v1/fs/detect-stack", { path: trimmed }, api.csrf);
  if (!res.ok || !res.data || !res.data.data || !res.data.data.stack) {
    box.hidden = true;
    if (!silent) {
      toast(errMsg(res.data, "Failed to detect stack for project folder"), false);
    }
    return;
  }

  const stack = res.data.data.stack;
  workspaceDetectedStack = stack;
  const langs = Array.isArray(stack.languages) ? stack.languages : [];
  renderStackBadges(badges, stack);
  box.hidden = false;

  if (langs.length > 0) {
    const ignores = Array.isArray(stack.recommended_ignored_paths)
      ? stack.recommended_ignored_paths.join(", ")
      : "";
    const symSrc = stack.recommended_symbol_source || "auto";
    note.textContent = ignores
      ? `Recommended symbol_source: ${symSrc} · ignored_paths: ${ignores}`
      : `Recommended symbol_source: ${symSrc}`;
    applyBtn.hidden = false;
  } else {
    const emptyBadge = document.createElement("span");
    emptyBadge.className = "badge badge-amber";
    emptyBadge.textContent = "Greenfield / Empty";
    badges.appendChild(emptyBadge);
    note.textContent = "No language markers detected yet. Use Choose Folder -> Bootstrap .knowledges/ Skeleton to create README.md and map.json; Git (.git) is initialized on Save Settings.";
    applyBtn.hidden = true;
  }
  if (!silent) {
    toast("Stack detection refreshed", true);
  }
}

function renderKnowledgeEmpty(msg = "Select a document on the left to inspect its contents in read-only mode.") {
  const empty = $("knl-doc-empty");
  const body = $("knl-doc-body");
  if (empty) {
    empty.hidden = false;
    const p = empty.querySelector("p");
    if (p) p.textContent = msg;
  }
  if (body) body.hidden = true;
}

function setKnowledgeViewMode(mode) {
  knlViewMode = mode === "raw" ? "raw" : "preview";
  const prevEl = $("knl-doc-preview");
  const rawEl = $("knl-doc-raw");
  const btnPrev = $("btn-knl-mode-preview");
  const btnRaw = $("btn-knl-mode-raw");
  if (prevEl) prevEl.hidden = knlViewMode !== "preview";
  if (rawEl) rawEl.hidden = knlViewMode !== "raw";
  if (btnPrev) btnPrev.className = knlViewMode === "preview" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (btnRaw) btnRaw.className = knlViewMode === "raw" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
}

function appendInlineMarkdown(parent, text) {
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let last = 0;
  let m;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index > last) {
      parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    }
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    } else if (tok.startsWith("*") && tok.endsWith("*")) {
      const em = document.createElement("em");
      em.textContent = tok.slice(1, -1);
      parent.appendChild(em);
    } else if (tok.startsWith("[")) {
      const split = tok.indexOf("](");
      const label = tok.slice(1, split);
      const href = tok.slice(split + 2, -1).trim();
      if (/^(https?:\/\/|#)/i.test(href)) {
        const a = document.createElement("a");
        a.textContent = label;
        a.href = href;
        if (/^https?:\/\//i.test(href)) {
          a.target = "_blank";
          a.rel = "noopener noreferrer";
        }
        parent.appendChild(a);
      } else {
        parent.appendChild(document.createTextNode(label));
      }
    } else {
      parent.appendChild(document.createTextNode(tok));
    }
    last = m.index + tok.length;
  }
  if (last < text.length) {
    parent.appendChild(document.createTextNode(text.slice(last)));
  }
}

function renderMarkdownSafe(container, markdown) {
  container.textContent = "";
  const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      const buf = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        buf.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      code.textContent = buf.join("\n");
      pre.appendChild(code);
      container.appendChild(pre);
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      container.appendChild(document.createElement("hr"));
      i += 1;
      continue;
    }

    // Heading
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      const h = document.createElement(`h${hMatch[1].length}`);
      appendInlineMarkdown(h, hMatch[2].trim());
      container.appendChild(h);
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const bq = document.createElement("blockquote");
      const bqLines = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        bqLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      const p = document.createElement("p");
      appendInlineMarkdown(p, bqLines.join(" "));
      bq.appendChild(p);
      container.appendChild(bq);
      continue;
    }

    // Pipe table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const parseCells = (row) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseCells(line);
      i += 2;
      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const trH = document.createElement("tr");
      for (const hCell of headers) {
        const th = document.createElement("th");
        appendInlineMarkdown(th, hCell);
        trH.appendChild(th);
      }
      thead.appendChild(trH);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== "") {
        const tr = document.createElement("tr");
        for (const cell of parseCells(lines[i])) {
          const td = document.createElement("td");
          appendInlineMarkdown(td, cell);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
        i += 1;
      }
      table.appendChild(tbody);
      container.appendChild(table);
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const ul = document.createElement("ul");
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*[-*+]\s+/, ""));
        ul.appendChild(li);
        i += 1;
      }
      container.appendChild(ul);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = document.createElement("ol");
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineMarkdown(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
        ol.appendChild(li);
        i += 1;
      }
      container.appendChild(ol);
      continue;
    }

    // Paragraph
    const pLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trim().startsWith("```") &&
      !/^(#{1,4})\s+/.test(lines[i].trim()) &&
      !lines[i].trim().startsWith(">") &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^(-{3,}|\*{3,}|_{3,})$/.test(lines[i].trim())
    ) {
      pLines.push(lines[i].trim());
      i += 1;
    }
    const p = document.createElement("p");
    appendInlineMarkdown(p, pLines.join(" "));
    container.appendChild(p);
  }
}

function renderKnowledgeFileList() {
  const listEl = $("knl-file-list");
  if (!listEl) return;
  const query = ($("knl-filter")?.value || "").trim().toLowerCase();
  listEl.textContent = "";

  const filtered = query
    ? knlFiles.filter((f) => f.toLowerCase().includes(query))
    : knlFiles;

  if (!filtered.length) {
    const p = document.createElement("p");
    p.className = "muted xs";
    p.textContent = knlFiles.length
      ? "No files match your filter."
      : `No files in ${knlDir}/ yet. Connect an AI agent to scaffold or profile this project.`;
    listEl.appendChild(p);
    return;
  }

  const dirPrefix = `${knlDir}/`;
  const groups = new Map();
  for (const full of filtered) {
    const rel = full.startsWith(dirPrefix) ? full.slice(dirPrefix.length) : full;
    const slash = rel.indexOf("/");
    const group = slash === -1 ? "root" : rel.slice(0, slash);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push({ full, label: slash === -1 ? rel : rel.slice(slash + 1) });
  }

  const orderedKeys = Array.from(groups.keys()).sort((a, b) => {
    if (a === "root") return -1;
    if (b === "root") return 1;
    return a.localeCompare(b);
  });

  for (const groupName of orderedKeys) {
    const wrap = document.createElement("div");
    wrap.className = "knl-group";
    const heading = document.createElement("div");
    heading.className = "knl-group-title";
    heading.textContent = groupName === "root" ? `${knlDir}/` : `${knlDir}/${groupName}/`;
    wrap.appendChild(heading);

    for (const item of groups.get(groupName)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "knl-file-btn" + (item.full === knlSelectedPath ? " is-active" : "");
      btn.textContent = item.label;
      btn.title = item.full;
      btn.addEventListener("click", () => openKnowledgeFile(item.full));
      wrap.appendChild(btn);
    }
    listEl.appendChild(wrap);
  }
}

async function openKnowledgeFile(filePath) {
  if (!currentWs || !filePath) return;
  knlSelectedPath = filePath;
  renderKnowledgeFileList();

  const res = await api.get(
    `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/knowledges/file?path=${encodeURIComponent(filePath)}`,
  );
  if (!res.ok) {
    renderKnowledgeEmpty(errMsg(res.data, `Failed to read ${filePath}`));
    return;
  }
  const d = res.data?.data || {};
  knlSelectedPath = d.path || filePath;
  knlCurrentContent = String(d.content || "");

  const empty = $("knl-doc-empty");
  const body = $("knl-doc-body");
  if (empty) empty.hidden = true;
  if (body) body.hidden = false;

  const pathEl = $("knl-doc-path");
  if (pathEl) pathEl.textContent = knlSelectedPath;
  const metaEl = $("knl-doc-meta");
  if (metaEl) {
    const linesCount = knlCurrentContent ? knlCurrentContent.split("\n").length : 0;
    metaEl.textContent = `Read-only · ${d.bytes ?? knlCurrentContent.length} bytes · ${linesCount} lines`;
  }

  const rawEl = $("knl-doc-raw");
  if (rawEl) rawEl.textContent = knlCurrentContent;
  const prevEl = $("knl-doc-preview");
  if (prevEl) {
    if (knlSelectedPath.toLowerCase().endsWith(".md")) {
      renderMarkdownSafe(prevEl, knlCurrentContent);
    } else {
      prevEl.textContent = "";
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      code.textContent = knlCurrentContent;
      pre.appendChild(code);
      prevEl.appendChild(pre);
    }
  }
  setKnowledgeViewMode(knlViewMode);
  renderKnowledgeFileList();
}

async function loadWorkspaceKnowledges(preferredPath = null) {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/knowledges`);
  if (!res.ok) return;
  const d = res.data?.data || {};
  knlDir = d.knowledge_dir || currentWs.knowledge_dir || ".knowledges";
  const dirHeading = $("knl-dir-heading");
  if (dirHeading) dirHeading.textContent = `${knlDir}/`;
  const nonDotWarn = $("knl-nondot-warn");
  if (nonDotWarn) {
    const warnMsg = d.knowledge_dir_warning || knowledgeDirWarningText(knlDir);
    nonDotWarn.textContent = warnMsg || "";
    nonDotWarn.hidden = !warnMsg;
  }

  const modeBadge = $("knl-mode-badge");
  if (modeBadge) {
    const mode = d.project_mode || "greenfield";
    modeBadge.textContent = mode;
    modeBadge.className = mode === "brownfield" ? "badge badge-sky" : "badge badge-slate";
  }
  const profBadge = $("knl-profile-badge");
  if (profBadge) {
    const ok = Boolean(d.project_profile_ready);
    profBadge.textContent = ok ? "Profile: Ready" : "Profile: Missing";
    profBadge.className = ok ? "badge badge-emerald" : "badge badge-amber";
  }
  const t1Badge = $("knl-tier1-badge");
  if (t1Badge) {
    const ok = Boolean(d.tier1_ready);
    t1Badge.textContent = ok ? "Tier 1: Ready" : "Tier 1: Missing";
    t1Badge.className = ok ? "badge badge-emerald" : "badge badge-slate";
  }

  knlFiles = Array.isArray(d.files) ? d.files : [];
  renderKnowledgeFileList();

  if (!knlFiles.length) {
    knlSelectedPath = null;
    knlCurrentContent = "";
    renderKnowledgeEmpty(`No ${knlDir}/ files found in this workspace yet.`);
    return;
  }

  const defaultProfile = `${knlDir}/project-profile.md`;
  const target =
    (preferredPath && knlFiles.includes(preferredPath) ? preferredPath : null) ||
    (knlSelectedPath && knlFiles.includes(knlSelectedPath) ? knlSelectedPath : null) ||
    (knlFiles.includes(defaultProfile) ? defaultProfile : null) ||
    knlFiles[0];

  if (target) {
    await openKnowledgeFile(target);
  }
}

function normalizeKnowledgeDirPreview(raw) {
  let s = String(raw || "").trim();
  if (!s) return ".knowledges";
  while (s.startsWith("./")) s = s.slice(2);
  while (s.endsWith("/")) s = s.slice(0, -1);
  return s || ".knowledges";
}

function knowledgeDirWarningText(raw) {
  const norm = normalizeKnowledgeDirPreview(raw);
  if (!norm || norm.startsWith(".")) return "";
  const lower = norm.toLowerCase();
  if (lower === "docs" || lower.startsWith("docs/")) {
    return `Warning: "${norm}/" does not start with a dot. The "docs/" folder is commonly used for end-user and API documentation, which may collide with internal AI planning docs. Using ".knowledges" (or ".specs") is strongly recommended.`;
  }
  return `Warning: "${norm}/" does not start with a dot. You can still use it, but a dot-prefixed folder like ".knowledges" or ".specs" is recommended to keep internal AI specs separate from end-user documentation.`;
}

function updateKnowledgeDirInlineWarning(raw) {
  const box = $("ws-kdir-warn");
  if (!box) return;
  const msg = knowledgeDirWarningText(raw);
  box.textContent = msg;
  box.hidden = !msg;
}

function openKnowledgeDirWarningModal(normDir, body) {
  pendingWsEditBody = body;
  const modal = $("modal-kdir-warn");
  const msgBox = $("kdir-warn-modal-body");
  if (msgBox) {
    msgBox.textContent = knowledgeDirWarningText(normDir);
  }
  if (modal) modal.hidden = false;
}

function closeKnowledgeDirWarningModal() {
  pendingWsEditBody = null;
  const modal = $("modal-kdir-warn");
  if (modal) modal.hidden = true;
}

let lastGitSetupFailure = "";

function updateGitIdentityStatus(gitIdentity, overrideError) {
  const box = $("ws-git-status");
  if (!box) return;
  const g = gitIdentity || {};
  const err = overrideError || (typeof g.error === "string" ? g.error : "");
  if (err) {
    box.hidden = false;
    box.textContent = `Git setup error: ${err}`;
    return;
  }
  if (!g.project_dir_configured) {
    box.hidden = false;
    box.textContent = "Choose a Project Folder first so Save Settings can initialize .git and write local Git identity.";
    return;
  }
  if (g.git_available === false) {
    box.hidden = false;
    box.textContent = "Git binary is not available on PATH. Workspace settings still save, but .git initialization and auto-commit require Git.";
    return;
  }
  if (!g.is_repo) {
    box.hidden = false;
    box.textContent = "No .git repository found yet. Click Save Settings to run git init and write local Git identity.";
    return;
  }
  if (!g.configured) {
    box.hidden = false;
    box.textContent = "Local .git/config is missing user.name or user.email. Fill both fields and click Save Settings.";
    return;
  }
  box.hidden = true;
  box.textContent = "";
}

async function submitWorkspaceSettingsPatch(body) {
  if (!currentWs) return;
  const res = await api.patch(`/api/v1/workspaces/${currentWs.id}`, body, api.csrf);
  if (res.ok) {
    const warn = res.data?.data?.knowledge_dir_warning;
    const gitSetup = res.data?.meta?.git_setup || null;
    if (gitSetup && gitSetup.ok === false) {
      lastGitSetupFailure = gitSetup.error || "Git setup failed";
      toast(`Settings saved, but Git setup failed: ${lastGitSetupFailure}`, false);
    } else {
      lastGitSetupFailure = "";
      const notes = [];
      if (warn) notes.push("non-dot knowledge_dir active");
      if (gitSetup && gitSetup.git_initialized) notes.push(".git initialized");
      if (gitSetup && gitSetup.config_updated) notes.push(".git/config updated");
      toast(
        notes.length ? `Workspace settings saved (${notes.join(", ")})` : "Workspace settings saved",
        true
      );
    }
    await refreshWorkspaces();
    await openWorkspace(currentWs.id, "listener", false);
    if (lastGitSetupFailure) {
      updateGitIdentityStatus(res.data?.data?.git_identity, lastGitSetupFailure);
    }
  } else {
    toast(errMsg(res.data, "Failed to save settings"), false);
  }
}

function updateToolListModeSummary(mode, counts) {
  const box = $("ws-tool-list-mode-summary");
  if (!box) return;
  const c = counts || (currentWs && currentWs.tool_list_counts) || null;
  const groupedCount = c && Number.isFinite(c.grouped) ? c.grouped : null;
  const groupsCount = c && Number.isFinite(c.groups) ? c.groups : null;
  const flatCount = c && Number.isFinite(c.flat) ? c.flat : null;
  if (mode === "flat") {
    const countPart = flatCount !== null ? `all ${flatCount}` : "all";
    box.textContent =
      `Exposes ${countPart} built-in tools individually in tools/list (plus every connected upstream tool). Use only for legacy MCP clients that require flat tool discovery.`;
  } else {
    const countPart =
      groupedCount !== null && groupsCount !== null
        ? `${groupedCount} built-in tools (${groupsCount} domain groups + batch.exec + tools.schema`
        : "compact domain group facades (+ batch.exec + tools.schema";
    const pctPart =
      groupedCount !== null && flatCount
        ? `, ~${Math.round((1 - groupedCount / flatCount) * 100)}% smaller tools/list`
        : "";
    box.textContent =
      `Exposes ${countPart}; +1 group.upstream if upstreams are active) in tools/list, covering 100% of built-in tools${pctPart}.`;
  }
}

function collectDisabledPrimaryGates(gates) {
  const g = gates || {};
  const disabled = [];
  if (String(g.srp_gate || "balanced").toLowerCase() === "off") disabled.push("srp_gate");
  if (g.commit_parity_gate === false) disabled.push("commit_parity_gate");
  if (g.lsp_diagnostic_gate === false) disabled.push("lsp_diagnostic_gate");
  if (g.verification_gate === false) disabled.push("verification_gate");
  return disabled;
}

function readGatesFromForm(f) {
  if (!f) return {};
  return {
    srp_gate: f.srp_gate_mode ? f.srp_gate_mode.value : "balanced",
    commit_parity_gate: f.commit_parity_gate ? Boolean(f.commit_parity_gate.checked) : true,
    lsp_diagnostic_gate: f.lsp_diagnostic_gate ? Boolean(f.lsp_diagnostic_gate.checked) : true,
    verification_gate: f.verification_gate ? Boolean(f.verification_gate.checked) : true,
  };
}

function updateSrpGateSummary(mode, profileWarning) {
  const warnBox = $("ws-srp-gate-warn");
  if (!warnBox) return;
  const f = $("ws-edit-form");
  const gates = readGatesFromForm(f);
  if (mode) gates.srp_gate = mode;
  const disabled = collectDisabledPrimaryGates(gates);
  const parts = [];
  if (profileWarning) {
    parts.push(`Project profile warning: ${profileWarning}`);
  }
  if (disabled.length > 0) {
    parts.push(
      `Primary quality gate(s) OFF: ${disabled.join(", ")}. Hard-locked security & integrity invariants remain active.`
    );
  }
  if (parts.length > 0) {
    warnBox.hidden = false;
    warnBox.textContent = parts.join(" | ");
  } else {
    warnBox.hidden = true;
    warnBox.textContent = "";
  }
}

function fillGeneralForm(d) {
  const f = $("ws-edit-form");
  f.title.value = d.title || "";
  f.description.value = d.description || "";
  f.project_dir.value = d.project_dir || "";
  f.host.value = d.host || "127.0.0.1";
  f.preferred_port.value = d.preferred_port || "";
  const symSource = String(d.symbol_source || "auto").trim().toLowerCase();
  f.symbol_source.value = ["auto", "lsp", "treesitter"].includes(symSource)
    ? symSource
    : "auto";
  if (f.tool_list_mode) {
    f.tool_list_mode.value = d.tool_list_mode === "flat" ? "flat" : "grouped";
    updateToolListModeSummary(f.tool_list_mode.value, d.tool_list_counts);
  }
  const gates = d.gates || {};
  if (f.srp_gate_mode) {
    const srpMode = gates.srp_gate || d.srp_gate_mode || "balanced";
    f.srp_gate_mode.value = ["off", "warn", "balanced", "strict"].includes(srpMode)
      ? srpMode
      : "balanced";
  }
  if (f.commit_parity_gate) {
    f.commit_parity_gate.checked = gates.commit_parity_gate !== false;
  }
  if (f.lsp_diagnostic_gate) {
    f.lsp_diagnostic_gate.checked = gates.lsp_diagnostic_gate !== false;
  }
  if (f.verification_gate) {
    f.verification_gate.checked = gates.verification_gate !== false;
  }
  updateSrpGateSummary(f.srp_gate_mode ? f.srp_gate_mode.value : "balanced", d.srp_gate_warning || "");
  if (f.knowledge_dir) {
    f.knowledge_dir.value = d.knowledge_dir || ".knowledges";
    updateKnowledgeDirInlineWarning(f.knowledge_dir.value);
  }
  if (f.ignored_paths) {
    f.ignored_paths.value = Array.isArray(d.ignored_paths) ? d.ignored_paths.join("\n") : "";
  }
  if (f.extra_raw_extensions) {
    f.extra_raw_extensions.value = Array.isArray(d.extra_raw_extensions)
      ? d.extra_raw_extensions.join(", ")
      : "";
  }
  const raCfgWarn = $("ws-raw-assets-cfg-warn");
  if (raCfgWarn) {
    const warn = typeof d.raw_assets_config_warning === "string" ? d.raw_assets_config_warning : "";
    raCfgWarn.hidden = !warn;
    raCfgWarn.textContent = warn ? `Raw assets config warning: ${warn}` : "";
  }
  f.auto_start.checked = Boolean(d.auto_start);
  const gitId = d.git_identity || {};
  if (f.git_name) f.git_name.value = gitId.name || "";
  if (f.git_email) f.git_email.value = gitId.email || "";
  if (f.git_organisation) f.git_organisation.value = gitId.organisation || "";
  updateGitIdentityStatus(gitId, "");
}

// ---------------------------------------------------------------- workspace sub-loaders

async function loadTokens() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tokens`);
  const list = $("token-list");
  list.textContent = "";
  if (!res.ok) return;
  if (!res.data.data.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No API tokens yet.";
    list.appendChild(li);
    return;
  }
  for (const t of res.data.data) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${t.prefix}…${t.revoked_at ? " (revoked)" : ""}`;
    const sub = document.createElement("span");
    sub.className = "muted xs";
    sub.textContent = t.scopes.join(", ") || "no scopes";
    main.append(title, sub);
    li.appendChild(main);

    if (!t.revoked_at) {
      const acts = document.createElement("div");
      acts.className = "item-row-actions";

      const rot = document.createElement("button");
      rot.type = "button";
      rot.className = "btn btn-secondary btn-sm";
      rot.textContent = "Rotate";
      rot.addEventListener("click", async () => {
        const r = await api.post(`/api/v1/tokens/${t.id}/rotate`, {}, api.csrf);
        if (r.ok) { showTokenOnce(r.data.data.token); toast("Token rotated", true); }
        else toast(errMsg(r.data, "rotation failed"), false);
        loadTokens();
      });

      const rev = document.createElement("button");
      rev.type = "button";
      rev.className = "btn btn-danger-soft btn-sm";
      rev.textContent = "Revoke";
      rev.addEventListener("click", async () => {
        const r = await api.del(`/api/v1/tokens/${t.id}`, api.csrf);
        toast(r.ok ? "Token revoked" : errMsg(r.data, "failed to revoke"), r.ok);
        loadTokens();
      });

      acts.append(rot, rev);
      li.appendChild(acts);
    }
    list.appendChild(li);
  }
}

function showTokenOnce(tok) {
  const pre = $("token-once");
  pre.textContent = `Save it now (shown only once):\n${tok}`;
  pre.hidden = false;
}

function generateClientId() {
  // Follow MCP Studio's internal key rule (prefix + 16-byte / 128-bit random hex, equivalent to UUIDv4 entropy)
  const bytes = new Uint8Array(16);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `mcs_client_${hex}`;
}

function normalizeIssuerPath(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed || trimmed === "/") return "";
  const stripped = trimmed.replace(/^\/+|\/+$/g, "");
  return stripped ? `/${stripped}` : "";
}

function extractIssuerPath(issuerUrl, host) {
  const raw = (issuerUrl || "").trim();
  if (!raw) return "";
  if (host) {
    const prefix = `https://${host}`;
    if (raw === prefix) return "";
    if (raw.startsWith(`${prefix}/`)) {
      return normalizeIssuerPath(raw.slice(prefix.length));
    }
  }
  try {
    const u = new URL(raw);
    return normalizeIssuerPath(u.pathname);
  } catch (err) {
    console.warn("[workspace] failed to parse issuer URL", {
      value: raw,
      error: err instanceof Error ? err.message : String(err),
    });
    return "";
  }
}

function syncOAuthIssuerUI() {
  const f = $("oauth-form");
  const originEl = $("oauth-issuer-origin");
  const previewEl = $("oauth-issuer-preview");
  if (!f || !originEl || !previewEl) return;
  originEl.textContent = savedHostname ? `https://${savedHostname}` : "https://(hostname-not-set)";
  const pathPart = normalizeIssuerPath(f.issuer_path.value);
  if (!savedHostname) {
    previewEl.textContent = "Set the hostname first in the Hostname, Tunnel & CORS tab.";
  } else if (!pathPart || pathPart === "/mcp") {
    const origin = `https://${savedHostname}`;
    previewEl.textContent = `Issuer: ${origin} · Authorization endpoint: ${origin}/oauth/authorize`;
  } else {
    previewEl.textContent = `Issuer URL: https://${savedHostname}${pathPart}`;
  }
}

function normalizeScopesStr(raw) {
  return (raw || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .join(" ");
}

function isOAuthDirty() {
  const f = $("oauth-form");
  if (!f || !savedHostname) return false;
  if (!savedOAuthConfigured) return true;
  const curIssuer = `https://${savedHostname}${normalizeIssuerPath(f.issuer_path.value)}`;
  const curClientId = f.client_id.value.trim();
  const curAudience = f.audience.value.trim();
  const curTtlDays = f.access_token_ttl_days ? f.access_token_ttl_days.value.trim() : "";
  const curScopes = normalizeScopesStr(f.scopes.value);
  return (
    curIssuer !== savedOAuthIssuer ||
    curClientId !== savedOAuthClientId ||
    curAudience !== savedOAuthAudience ||
    curTtlDays !== savedOAuthTtlDays ||
    curScopes !== savedOAuthScopes
  );
}

function syncOAuthClientIdUI() {
  const f = $("oauth-form");
  const badge = $("oauth-client-id-badge");
  const regenBtn = $("btn-regen-client-id");
  const toggleBtn = $("btn-toggle-client-id");
  if (!f || !badge || !regenBtn || !toggleBtn) return;

  const canEdit = publicHealthy && !oauthHealthChecking;
  if (clientIdCustomMode) {
    f.client_id.readOnly = false;
    badge.className = "badge badge-amber";
    badge.textContent = "Custom";
    regenBtn.hidden = false;
    regenBtn.disabled = !canEdit;
    toggleBtn.textContent = "Auto";
  } else {
    f.client_id.readOnly = true;
    if (!f.client_id.value.trim()) {
      f.client_id.value = generateClientId();
    }
    badge.className = savedOAuthClientId ? "badge badge-emerald" : "badge badge-slate";
    badge.textContent = savedOAuthClientId ? "Saved" : "Auto";
    regenBtn.hidden = true;
    regenBtn.disabled = true;
    toggleBtn.textContent = "Change";
  }
}

function syncOAuthAccessUI() {
  const f = $("oauth-form");
  const hcBadge = $("oauth-hc-badge");
  const hcNote = $("oauth-hc-note");
  const recheckBtn = $("btn-oauth-recheck");
  const saveBtn = $("btn-save-oauth");
  const modeSaveBtn = $("btn-save-auth-mode");
  if (!f || !hcBadge || !hcNote || !saveBtn) return;

  const canEdit = publicHealthy && !oauthHealthChecking;

  if (oauthHealthChecking) {
    hcBadge.className = "badge badge-slate";
    hcBadge.textContent = "Checking...";
    hcNote.textContent = "Verifying DNS and the public endpoint healthcheck before unlocking the OAuth configuration...";
  } else if (publicHealthy) {
    hcBadge.className = "badge badge-emerald";
    hcBadge.textContent = oauthHealthDetail || "Healthy";
    hcNote.textContent = "The public endpoint is active & healthy. The OAuth form is ready to fill in or update.";
  } else {
    hcBadge.className = oauthHealthStatus === "origin_unreachable" ? "badge badge-amber" : "badge badge-rose";
    hcBadge.textContent = oauthHealthDetail || "Not healthy yet";
    hcNote.textContent =
      "The public healthcheck must pass (Healthy) before filling in or saving OAuth. Make sure the local listener is running and the tunnel/DNS is active.";
  }

  if (recheckBtn) recheckBtn.disabled = oauthHealthChecking || !savedHostname;

  f.issuer_path.disabled = !canEdit;
  f.client_id.disabled = !canEdit;
  f.audience.disabled = !canEdit;
  if (f.access_token_ttl_days) f.access_token_ttl_days.disabled = !canEdit;
  if (oauthScopeBuilder) oauthScopeBuilder.setDisabled(!canEdit);
  $("btn-toggle-client-id").disabled = !canEdit;
  syncOAuthClientIdUI();

  if (!canEdit) {
    saveBtn.hidden = true;
    saveBtn.disabled = true;
  } else {
    const dirty = isOAuthDirty();
    saveBtn.hidden = !dirty;
    saveBtn.disabled = !dirty;
  }

  if (modeSaveBtn) {
    const hasNewOAuth = currentAuthMethods.some((m) => m.method === "oauth" && m.enabled)
      && !savedAuthMethods.some((m) => m.method === "oauth" && m.enabled);
    modeSaveBtn.disabled = currentAuthMethods.length === 0 || (hasNewOAuth && !canEdit);
  }
}

async function loadOAuth() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/oauth`);
  const f = $("oauth-form");
  clientIdCustomMode = false;
  if (!res.ok || !res.data.data) {
    savedOAuthConfigured = false;
    savedOAuthIssuer = "";
    savedOAuthClientId = "";
    savedOAuthAudience = "mcp-studio";
    savedOAuthTtlDays = "";
    savedOAuthScopes = DEFAULT_SCOPES.join(" ");
    f.issuer_path.value = "";
    f.client_id.value = generateClientId();
    f.audience.value = savedOAuthAudience;
    if (f.access_token_ttl_days) f.access_token_ttl_days.value = "";
    if (oauthScopeBuilder) oauthScopeBuilder.setValues(DEFAULT_SCOPES);
    else f.scopes.value = savedOAuthScopes;
    syncOAuthIssuerUI();
    syncOAuthAccessUI();
    loadWsOAuthClients();
    loadWsOAuthRefreshTokens();
    return;
  }
  const c = res.data.data;
  savedOAuthConfigured = true;
  savedOAuthIssuer = (c.issuer || "").trim();
  savedOAuthClientId = (c.client_id || "").trim();
  savedOAuthAudience = (c.audience || "mcp-studio").trim();
  savedOAuthTtlDays = c.access_token_ttl_secs
    ? String(Math.max(1, Math.round(c.access_token_ttl_secs / 86400)))
    : "";
  const loadedScopes = (c.scopes && c.scopes.length ? c.scopes : DEFAULT_SCOPES)
    .map((s) => (s === "tools:write" ? "virtual:write" : s));
  savedOAuthScopes = loadedScopes.join(" ");

  f.issuer_path.value = extractIssuerPath(savedOAuthIssuer, savedHostname);
  f.client_id.value = savedOAuthClientId || generateClientId();
  f.audience.value = savedOAuthAudience;
  if (f.access_token_ttl_days) f.access_token_ttl_days.value = savedOAuthTtlDays;
  if (oauthScopeBuilder) oauthScopeBuilder.setValues(loadedScopes);
  else f.scopes.value = savedOAuthScopes;
  syncOAuthIssuerUI();
  syncOAuthAccessUI();
  loadWsOAuthClients();
  loadWsOAuthRefreshTokens();
}

async function loadWsOAuthClients() {
  const list = $("ws-oauth-client-list");
  if (!list || !currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/clients`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const clients = res.data.data || [];
  if (!clients.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No dynamic OAuth clients registered.";
    list.appendChild(li);
    return;
  }
  for (const c of clients) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = c.client_name ? `${c.client_name} (${c.client_id})` : c.client_id;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    const lastTs = c.last_used_at || c.created_at;
    meta.textContent = `${c.token_endpoint_auth_method || "none"} · ${c.last_used_at ? "used" : "created"} ${new Date(lastTs).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-soft btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/clients/${encodeURIComponent(c.client_id)}`,
        api.csrf,
      );
      toast(r.ok ? "OAuth client deleted" : errMsg(r.data, "Failed to delete OAuth client"), r.ok);
      loadWsOAuthClients();
      loadWsOAuthRefreshTokens();
    });
    acts.appendChild(delBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadWsOAuthRefreshTokens() {
  const list = $("ws-oauth-rt-list");
  if (!list || !currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/refresh-tokens`);
  list.textContent = "";
  if (!res.ok || !res.data) return;
  const tokens = res.data.data || [];
  if (!tokens.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No active OAuth refresh tokens.";
    list.appendChild(li);
    return;
  }
  for (const rt of tokens) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("div");
    main.className = "item-row-main";
    const title = document.createElement("strong");
    title.textContent = `${rt.client_id} (${String(rt.token_id || "").slice(0, 10)}…)`;
    const meta = document.createElement("span");
    meta.className = "muted xs";
    meta.textContent = `expires ${new Date(rt.expires_at).toLocaleDateString()}`;
    main.append(title, meta);
    li.appendChild(main);

    const acts = document.createElement("div");
    acts.className = "item-row-actions";
    const revBtn = document.createElement("button");
    revBtn.type = "button";
    revBtn.className = "btn btn-danger-soft btn-sm";
    revBtn.textContent = "Revoke";
    revBtn.addEventListener("click", async () => {
      const r = await api.del(
        `/api/v1/workspaces/${encodeURIComponent(currentWs.id)}/oauth/refresh-tokens/${encodeURIComponent(rt.token_id)}`,
        api.csrf,
      );
      toast(r.ok ? "Refresh token revoked" : errMsg(r.data, "Failed to revoke refresh token"), r.ok);
      loadWsOAuthRefreshTokens();
    });
    acts.appendChild(revBtn);
    li.appendChild(acts);
    list.appendChild(li);
  }
}

async function loadHeaders() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/headers`);
  responseHeaders = (res.ok && res.data.data.response_headers) || {};
  renderHeaders();
}

function renderHeaders() {
  const list = $("header-list");
  list.textContent = "";
  const entries = Object.entries(responseHeaders);
  if (!entries.length) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No custom response headers yet.";
    list.appendChild(li);
    return;
  }
  for (const [k, v] of entries) {
    const li = document.createElement("li");
    li.className = "item-row";
    const main = document.createElement("code");
    main.textContent = `${k}: ${v}`;
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "btn btn-danger-soft btn-sm";
    rm.textContent = "Delete";
    rm.addEventListener("click", async () => {
      delete responseHeaders[k];
      await saveHeaders();
    });
    li.append(main, rm);
    list.appendChild(li);
  }
}

async function saveHeaders() {
  if (!currentWs) return;
  const res = await api.put(
    `/api/v1/workspaces/${currentWs.id}/headers`,
    { response_headers: responseHeaders },
    api.csrf,
  );
  if (res.ok) {
    responseHeaders = res.data.data.response_headers || {};
    toast("Header saved", true);
  } else {
    toast(errMsg(res.data, "failed to save header"), false);
  }
  renderHeaders();
}

const AUTH_METHOD_META = {
  bearer: {
    title: "Bearer API Tokens",
    desc: "Opaque mcs_* tokens scoped per agent or client.",
  },
  oauth: {
    title: "OAuth2 / OIDC Provider",
    desc: "JWT / OIDC access tokens with RFC 9728 discovery.",
  },
  none: {
    title: "No Auth (Loopback Only)",
    desc: "Unauthenticated local development access (locked to Local Only).",
  },
};

async function loadAuthMethods() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/auth`);
  if (!res.ok || !res.data?.data) return;
  const list = Array.isArray(res.data.data.auth_methods) ? res.data.data.auth_methods : [];
  if (list.length > 0) {
    currentAuthMethods = list.map((m) => ({
      method: m.method,
      applies_to: m.method === "none" ? "local_only" : (m.applies_to || "all"),
      enabled: Boolean(m.enabled),
    }));
  } else {
    const fallback = res.data.data.mode || currentWs.auth_mode || "bearer";
    currentAuthMethods = [{
      method: fallback,
      applies_to: fallback === "none" ? "local_only" : "all",
      enabled: true,
    }];
  }
  savedAuthMethods = currentAuthMethods.map((m) => Object.assign({}, m));
  renderAuthMethods();
  syncAuthModeUI();
}

function renderAuthMethods() {
  const listEl = $("auth-methods-list");
  if (!listEl) return;
  listEl.replaceChildren();

  const existing = new Set(currentAuthMethods.map((m) => m.method));
  const addSel = $("add-auth-select");
  const addBtn = $("btn-add-auth");
  if (addSel) {
    const persistedOAuth = savedAuthMethods.some((m) => m.method === "oauth");
    const allowOAuth = domainResolved || persistedOAuth;
    let firstAvailable = null;
    for (const opt of addSel.options) {
      const blocked = existing.has(opt.value) || (opt.value === "oauth" && !allowOAuth);
      opt.disabled = blocked;
      opt.hidden = existing.has(opt.value);
      if (!blocked && !firstAvailable) firstAvailable = opt.value;
    }
    if (firstAvailable && addSel.options[addSel.selectedIndex]?.disabled) {
      addSel.value = firstAvailable;
    }
    if (addBtn) addBtn.disabled = !firstAvailable;
  }

  for (let idx = 0; idx < currentAuthMethods.length; idx += 1) {
    const item = currentAuthMethods[idx];
    const meta = AUTH_METHOD_META[item.method] || { title: item.method, desc: "" };
    const li = document.createElement("li");
    li.className = "item-row";

    const info = document.createElement("div");
    const titleEl = document.createElement("strong");
    titleEl.textContent = meta.title;
    const descEl = document.createElement("div");
    descEl.className = "muted xs";
    descEl.textContent = meta.desc;
    info.appendChild(titleEl);
    info.appendChild(descEl);

    const controls = document.createElement("div");
    controls.className = "item-row-actions";

    const scopeSel = document.createElement("select");
    scopeSel.setAttribute("aria-label", `Applies To for ${meta.title}`);
    const scopeOpts = [
      ["all", "All (Local & Public)"],
      ["local_only", "Local Only"],
      ["public_only", "Public Only"],
    ];
    for (const [val, label] of scopeOpts) {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = label;
      if (item.method === "none" && val !== "local_only") {
        o.disabled = true;
      }
      scopeSel.appendChild(o);
    }
    scopeSel.value = item.method === "none" ? "local_only" : (item.applies_to || "all");
    scopeSel.disabled = item.method === "none";
    scopeSel.addEventListener("change", () => {
      currentAuthMethods[idx].applies_to = scopeSel.value;
      syncAuthModeUI();
    });

    const toggleLbl = document.createElement("label");
    toggleLbl.className = "checkbox-inline xs";
    const toggleCb = document.createElement("input");
    toggleCb.type = "checkbox";
    toggleCb.checked = Boolean(item.enabled);
    toggleCb.addEventListener("change", () => {
      currentAuthMethods[idx].enabled = toggleCb.checked;
      syncAuthModeUI();
    });
    const toggleTxt = document.createElement("span");
    toggleTxt.textContent = item.enabled ? "Enabled" : "Disabled";
    toggleCb.addEventListener("change", () => {
      toggleTxt.textContent = toggleCb.checked ? "Enabled" : "Disabled";
    });
    toggleLbl.appendChild(toggleCb);
    toggleLbl.appendChild(toggleTxt);

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn btn-ghost btn-sm";
    removeBtn.textContent = "Remove";
    removeBtn.disabled = currentAuthMethods.length <= 1;
    removeBtn.addEventListener("click", () => {
      if (currentAuthMethods.length <= 1) return;
      currentAuthMethods.splice(idx, 1);
      renderAuthMethods();
      syncAuthModeUI();
    });

    controls.appendChild(scopeSel);
    controls.appendChild(toggleLbl);
    controls.appendChild(removeBtn);

    li.appendChild(info);
    li.appendChild(controls);
    listEl.appendChild(li);
  }
}

function syncAuthModeUI() {
  const persistedOAuth = savedAuthMethods.some((m) => m.method === "oauth");
  const allowOAuth = domainResolved || persistedOAuth;
  const oauthHint = $("auth-oauth-hint");
  if (oauthHint) oauthHint.hidden = domainResolved;

  const hasBearer = currentAuthMethods.some((m) => m.method === "bearer");
  const hasOAuth = currentAuthMethods.some((m) => m.method === "oauth");
  const hasNone = currentAuthMethods.some((m) => m.method === "none");

  $("sec-panel-bearer").hidden = !hasBearer;
  $("sec-panel-oauth").hidden = !hasOAuth || !allowOAuth;
  $("sec-panel-none").hidden = !hasNone;

  if (hasOAuth && allowOAuth && savedHostname && !publicHealthy && !oauthHealthChecking) {
    runPublicHealthCheck(true);
  }
  renderAuthMethods();
  syncOAuthAccessUI();
}

