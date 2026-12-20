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
    note.textContent = "No language markers detected yet. Use Choose Folder -> Bootstrap Greenfield to initialize .git and .knowledges/.";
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

async function submitWorkspaceSettingsPatch(body) {
  if (!currentWs) return;
  const res = await api.patch(`/api/v1/workspaces/${currentWs.id}`, body, api.csrf);
  if (res.ok) {
    const warn = res.data?.data?.knowledge_dir_warning;
    toast(warn ? "Workspace settings saved (non-dot knowledge_dir active)" : "Workspace settings saved", true);
    await refreshWorkspaces();
    await openWorkspace(currentWs.id, "listener", false);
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

function fillGeneralForm(d) {
  const f = $("ws-edit-form");
  f.title.value = d.title || "";
  f.description.value = d.description || "";
  f.project_dir.value = d.project_dir || "";
  f.host.value = d.host || "127.0.0.1";
  f.preferred_port.value = d.preferred_port || "";
  f.symbol_source.value = d.symbol_source || "auto";
  if (f.tool_list_mode) {
    f.tool_list_mode.value = d.tool_list_mode === "flat" ? "flat" : "grouped";
    updateToolListModeSummary(f.tool_list_mode.value, d.tool_list_counts);
  }
  if (f.knowledge_dir) {
    f.knowledge_dir.value = d.knowledge_dir || ".knowledges";
    updateKnowledgeDirInlineWarning(f.knowledge_dir.value);
  }
  if (f.ignored_paths) {
    f.ignored_paths.value = Array.isArray(d.ignored_paths) ? d.ignored_paths.join("\n") : "";
  }
  f.auto_start.checked = Boolean(d.auto_start);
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

function syncCustomRoutingUI() {
  const originEl = $("custom-origin-target");
  if (originEl && currentWs) {
    const rt = currentWs.runtime || {};
    const port = rt.actual_port || currentWs.preferred_port || "auto";
    originEl.textContent = `http://${currentWs.host || "127.0.0.1"}:${port}`;
  }
  const hasHost = Boolean(savedHostname);
  const recheckBtn = $("btn-probe-custom");
  if (recheckBtn) recheckBtn.hidden = !hasHost;
  $("tunnel-conn-actions").hidden = false;
  $("tunnel-start").hidden = true;
  $("tunnel-stop").hidden = true;
  const noteEl = $("custom-probe-note");
  if (noteEl && !hasHost) {
    noteEl.textContent =
      "Enter a hostname in the Hostname Settings card next to this, then click Save Hostname to run DNS resolution & healthcheck.";
  }
}

function syncTunnelProviderUI(provider, runProbe = true) {
  const isCf = provider !== "external";
  $("cf-probe-box").hidden = !isCf;
  $("custom-routing-box").hidden = isCf;
  const cfRemoteCard = $("ws-cf-remote-card");
  if (cfRemoteCard) cfRemoteCard.hidden = !isCf;

  if (isCf) {
    // Hide the token & action buttons until the probe finishes to avoid flicker
    $("tunnel-cf-token-wrap").hidden = true;
    $("tunnel-conn-actions").hidden = true;
    $("tunnel-start").hidden = false;
    $("tunnel-stop").hidden = false;
    if (runProbe) {
      probeCloudflared();
    }
  } else {
    $("tunnel-cf-token-wrap").hidden = true;
    syncCustomRoutingUI();
    if (runProbe && savedHostname) {
      runPublicHealthCheck(true);
    }
  }
}

async function probeCloudflared() {
  const binEl = $("cf-probe-bin");
  const procEl = $("cf-probe-proc");
  const svcEl = $("cf-probe-svc");
  const noteEl = $("cf-probe-note");
  binEl.className = "badge badge-slate";
  binEl.textContent = "Checking...";
  procEl.className = "badge badge-slate";
  procEl.textContent = "Checking...";
  svcEl.className = "badge badge-slate";
  svcEl.textContent = "Checking...";
  noteEl.textContent = "";

  const res = await api.get("/api/v1/tunnel/cloudflared/status");
  if (!res.ok || !res.data || !res.data.data) {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Check failed";
    procEl.textContent = "-";
    svcEl.textContent = "-";
    if ($("tunnel-conn-form").provider.value === "cloudflare") {
      $("tunnel-cf-token-wrap").hidden = false;
      $("tunnel-conn-actions").hidden = false;
    }
    return;
  }
  const p = res.data.data;

  if (p.installed) {
    binEl.className = "badge badge-emerald";
    const ver = p.version ? p.version.replace(/^cloudflared\s+version\s+/i, "") : "installed";
    binEl.textContent = ver;
  } else {
    binEl.className = "badge badge-rose";
    binEl.textContent = "Not found";
  }

  const externalRunning = Boolean(p.service_running || p.cli_running);

  if (p.any_running) {
    procEl.className = "badge badge-emerald";
    const sources = [];
    if (p.service_running) sources.push("service");
    if (p.cli_running) sources.push("CLI");
    if (Array.isArray(p.processes) && p.processes.some((x) => x.source === "mcp_studio")) {
      sources.push("MCP Studio");
    }
    const ports = Array.isArray(p.listening_ports) && p.listening_ports.length
      ? ` · listen :${p.listening_ports.join(", :")}`
      : "";
    procEl.textContent = `Running (${sources.join(" + ") || "active"})${ports}`;
  } else {
    procEl.className = "badge badge-amber";
    procEl.textContent = "Not running";
  }

  const svc = p.startup_service || {};
  if (svc.configured) {
    svcEl.className = svc.enabled || svc.active ? "badge badge-emerald" : "badge badge-amber";
    const modeTxt = svc.run_mode ? ` · ${svc.run_mode}` : "";
    svcEl.textContent = `${svc.manager || "service"} (${svc.enabled ? "enabled" : "disabled"}${modeTxt})`;
  } else {
    svcEl.className = "badge badge-slate";
    svcEl.textContent = "Not set";
  }

  if ($("tunnel-conn-form").provider.value !== "cloudflare") {
    return;
  }

  if (externalRunning) {
    // cloudflared is managed outside MCP Studio (systemd service / CLI):
    // hide the token input & all Save Connection / Start / Stop buttons.
    $("tunnel-cf-token-wrap").hidden = true;
    $("tunnel-conn-actions").hidden = true;
    noteEl.textContent =
      "cloudflared is managed outside MCP Studio (service/CLI). The Save Connection, Start, and Stop controls are hidden automatically.";

    const wsRunning = Boolean(currentWs && currentWs.runtime && currentWs.runtime.status === "running");
    const authNone = Boolean(currentWs && currentWs.auth_mode === "none");
    let rtStatus = "running";
    let statusText = "Connected via external cloudflared (service/CLI).";
    if (authNone) {
      rtStatus = "degraded";
      statusText = "External cloudflared is active, but auth_mode is still 'none' (change it to bearer/oauth).";
    } else if (!wsRunning) {
      rtStatus = "degraded";
      statusText = "External cloudflared is active, waiting for the workspace local listener to start.";
    }
    const rtBadge = $("tunnel-rt-badge");
    rtBadge.className = statusBadgeClass(rtStatus);
    rtBadge.textContent = rtStatus;
    $("tunnel-status").textContent = statusText;

    if (currentWs && savedTunnelProvider !== "cloudflare") {
      savedTunnelProvider = "cloudflare";
      await saveTunnelConfig({ silent: true, skipReload: true });
      await refreshWorkspaces();
    }
  } else {
    // Not running outside MCP Studio -> show the token input & control buttons
    $("tunnel-cf-token-wrap").hidden = false;
    $("tunnel-conn-actions").hidden = false;
    $("tunnel-start").hidden = false;
    $("tunnel-stop").hidden = false;

    if (p.installed) {
      noteEl.textContent =
        "cloudflared is not running outside the system. Paste the TUNNEL_TOKEN from Cloudflare, then click Save Connection & Start so MCP Studio can run it.";
    } else {
      noteEl.textContent =
        "The cloudflared binary was not found in PATH. Install cloudflared or use the external provider.";
    }
  }
}

function syncCorsModeUI(mode) {
  $("cors-custom-fields").hidden = mode !== "custom";
}

async function loadCors() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/cors`);
  const f = $("cors-form");
  const c = (res.ok && res.data.data && res.data.data.cors) || { mode: "auto" };
  f.mode.value = c.mode || "auto";
  syncCorsModeUI(f.mode.value);
  f.allowed_origins.value = Array.isArray(c.allowed_origins) ? c.allowed_origins.join("\n") : "";
  f.allow_credentials.checked = Boolean(c.allow_credentials);
}

function syncHostnameSaveButton() {
  const hf = $("hostname-form");
  const btn = $("btn-save-hostname");
  const preview = $("hostname-url-preview");
  if (!hf || !btn) return;
  const currentVal = hf.hostname.value.trim().toLowerCase();
  if (preview) {
    preview.hidden = !currentVal;
    preview.textContent = currentVal ? `Public endpoint: https://${currentVal}/mcp` : "";
  }
  btn.hidden = savedHostname !== "" && currentVal === savedHostname;
}

function renderHostnameCheck(check) {
  const box = $("hostname-check-box");
  const topDnsBadge = $("tunnel-dns-badge");
  const dnsBadge = $("hc-dns-badge");
  const hcBadge = $("hc-health-badge");
  const noteEl = $("hc-detail-note");
  if (!box || !check) return;

  box.hidden = false;
  const dnsActive = check.dns_status === "active";
  if (topDnsBadge) {
    topDnsBadge.className = dnsActive ? "badge badge-emerald" : "badge badge-slate";
    topDnsBadge.textContent = `DNS: ${check.dns_status || "pending"}`;
  }
  if (dnsBadge) {
    dnsBadge.className = dnsActive ? "badge badge-emerald" : "badge badge-amber";
    const ips = Array.isArray(check.resolved_ips) && check.resolved_ips.length
      ? ` (${check.resolved_ips[0]})`
      : "";
    dnsBadge.textContent = `${check.dns_status || "pending"}${ips}`;
  }
  if (hcBadge) {
    if (check.health_status === "healthy") {
      hcBadge.className = "badge badge-emerald";
      hcBadge.textContent = check.health_detail || "Healthy";
    } else if (check.health_status === "origin_unreachable") {
      hcBadge.className = "badge badge-amber";
      hcBadge.textContent = "Origin not responding yet";
    } else if (check.health_status === "skipped") {
      hcBadge.className = "badge badge-slate";
      hcBadge.textContent = "Waiting for DNS";
    } else {
      hcBadge.className = "badge badge-rose";
      hcBadge.textContent = check.health_detail || "Unreachable";
    }
  }
  if (noteEl) {
    const parts = [];
    if (check.health_detail) parts.push(check.health_detail);
    if (!dnsActive && check.dns_instructions) parts.push(check.dns_instructions);
    noteEl.textContent = parts.join(" · ");
  }

  // Also sync to the Tunnel Connection card in Custom mode (external routing)
  const customDns = $("custom-probe-dns");
  const customHc = $("custom-probe-health");
  const customNote = $("custom-probe-note");
  if (customDns) {
    customDns.className = dnsActive ? "badge badge-emerald" : "badge badge-amber";
    const ips = Array.isArray(check.resolved_ips) && check.resolved_ips.length
      ? ` (${check.resolved_ips.join(", ")})`
      : "";
    customDns.textContent = `${check.dns_status || "pending"}${ips}`;
  }
  if (customHc) {
    if (check.health_status === "healthy") {
      customHc.className = "badge badge-emerald";
      customHc.textContent = check.health_detail || "Healthy";
    } else if (check.health_status === "origin_unreachable") {
      customHc.className = "badge badge-amber";
      customHc.textContent = "Origin not responding yet";
    } else if (check.health_status === "skipped") {
      customHc.className = "badge badge-slate";
      customHc.textContent = "Waiting for DNS";
    } else {
      customHc.className = "badge badge-rose";
      customHc.textContent = check.health_detail || "Unreachable";
    }
  }
  if (customNote) {
    const parts = [];
    if (check.health_detail) parts.push(check.health_detail);
    if (check.dns_instructions) parts.push(check.dns_instructions);
    customNote.textContent = parts.join(" · ");
  }
  if ($("tunnel-conn-form").provider.value === "external") {
    const rtBadge = $("tunnel-rt-badge");
    const statusTextEl = $("tunnel-status");
    const healthy = dnsActive && check.health_status === "healthy";
    if (rtBadge) {
      rtBadge.className = healthy ? "badge badge-emerald" : (dnsActive ? "badge badge-amber" : "badge badge-slate");
      rtBadge.textContent = healthy ? "running" : (dnsActive ? "degraded" : "pending");
    }
    if (statusTextEl) {
      statusTextEl.textContent = healthy
        ? "External routing verified (DNS active & endpoint healthy)."
        : (check.health_detail || "Waiting for DNS & public endpoint healthcheck.");
    }
  }
}

async function runPublicHealthCheck(silent = true) {
  if (!currentWs || !savedHostname) {
    publicHealthy = false;
    oauthHealthChecking = false;
    oauthHealthStatus = "skipped";
    oauthHealthDetail = "Hostname not set";
    syncOAuthAccessUI();
    return;
  }
  oauthHealthChecking = true;
  syncOAuthAccessUI();

  const hcBadge = $("hc-health-badge");
  if (hcBadge && !silent) {
    hcBadge.className = "badge badge-slate";
    hcBadge.textContent = "Checking...";
  }
  const res = await api.post(`/api/v1/workspaces/${currentWs.id}/tunnel/verify`, {}, api.csrf);
  oauthHealthChecking = false;
  if (!res.ok || !res.data || !res.data.data) {
    publicHealthy = false;
    oauthHealthStatus = "unreachable";
    oauthHealthDetail = errMsg(res.data, "Failed to check healthcheck");
    syncOAuthAccessUI();
    if (!silent) toast(oauthHealthDetail, false);
    return;
  }
  const d = res.data.data;
  renderHostnameCheck(d);
  const provider = $("tunnel-conn-form").provider.value;
  domainResolved = provider !== "none" && Boolean(savedHostname) && d.dns_status === "active";
  publicHealthy = domainResolved && d.health_status === "healthy";
  oauthHealthStatus = d.health_status || "unreachable";
  oauthHealthDetail = d.health_detail || d.dns_status || "";
  syncAuthModeUI();
  if (!silent) {
    const ok = d.health_status === "healthy";
    toast(`Healthcheck: ${d.health_detail || d.dns_status}`, ok);
  }
}

async function loadTunnel() {
  if (!currentWs) return;
  const res = await api.get(`/api/v1/workspaces/${currentWs.id}/tunnel`);
  if (!res.ok) return;
  const d = res.data.data;
  const cf = $("tunnel-conn-form");
  const hf = $("hostname-form");
  const rawProvider = d.config.provider || "cloudflare";
  const provider = rawProvider === "external" ? "external" : "cloudflare";
  savedTunnelProvider = rawProvider;
  const hostname = (d.config.hostname || "").trim();
  const hasToken = Boolean(d.config.has_token);

  cf.provider.value = provider;
  syncTunnelProviderUI(provider, false);
  cf.token.value = "";
  cf.token.placeholder = hasToken
    ? "Token saved (enter a new one to replace)"
    : "Paste TUNNEL_TOKEN from Cloudflare";
  $("tunnel-token-label").textContent = hasToken
    ? "Tunnel Token (saved)"
    : "Tunnel Token (TUNNEL_TOKEN)";
  $("tunnel-clear-token").hidden = !hasToken;

  savedHostname = hostname.toLowerCase();
  hf.hostname.value = hostname;
  syncHostnameSaveButton();
  if (savedOAuthIssuer) {
    $("oauth-form").issuer_path.value = extractIssuerPath(savedOAuthIssuer, savedHostname);
  }
  syncOAuthIssuerUI();

  const rt = d.runtime || {};
  const rtStatus = rt.runtime_status || "stopped";
  const dnsStatus = rt.dns_status || "pending";
  const rtBadge = $("tunnel-rt-badge");
  rtBadge.className = statusBadgeClass(rtStatus);
  rtBadge.textContent = rtStatus;

  const dnsBadge = $("tunnel-dns-badge");
  dnsBadge.className = dnsStatus === "active" ? "badge badge-emerald" : "badge badge-slate";
  dnsBadge.textContent = `DNS: ${dnsStatus}`;

  $("dns-info-text").textContent = d.dns_instructions || "Just enter the public hostname; the HTTPS URL and healthcheck run automatically when saved.";
  domainResolved = provider !== "none" && Boolean(hostname) && dnsStatus === "active";
  syncAuthModeUI();
  $("tunnel-status").textContent = rt.last_error
    ? `Error: ${rt.last_error}`
    : (rtStatus === "running" ? "Public connection is active and connected to the local listener." : "Public connection is not active yet.");

  $("hostname-check-box").hidden = !hostname;
  if (hostname) {
    runPublicHealthCheck(true);
  }

  if (provider === "cloudflare") {
    await Promise.all([probeCloudflared(), loadWorkspaceCfRemote()]);
  }
}

async function saveTunnelConfig(options = {}) {
  if (!currentWs) return false;
  const cf = $("tunnel-conn-form");
  const hf = $("hostname-form");
  let provider = cf.provider.value;
  const hostname = hf.hostname.value.trim().toLowerCase() || null;

  if (options.autoPromoteProvider && provider === "none" && hostname) {
    provider = "cloudflare";
    cf.provider.value = provider;
    syncTunnelProviderUI(provider, true);
  }

  const body = {
    provider,
    hostname,
    public_url: null,
    command: null,
  };
  if (Object.prototype.hasOwnProperty.call(options, "token")) {
    body.token = options.token;
  } else {
    const tok = cf.token.value.trim();
    if (provider === "cloudflare" && tok) {
      body.token = tok;
    }
  }
  const res = await api.put(`/api/v1/workspaces/${currentWs.id}/tunnel`, body, api.csrf);
  const check = res.data && res.data.data && res.data.data.check;
  if (!options.silent) {
    if (res.ok && check) {
      toast(`Hostname saved · ${check.health_detail || `DNS ${check.dns_status}`}`, true);
    } else {
      toast(res.ok ? (options.okMsg || "Configuration saved") : errMsg(res.data, "Failed to save configuration"), res.ok);
    }
  }
  if (res.ok) {
    savedTunnelProvider = provider;
    savedHostname = hostname || "";
    syncHostnameSaveButton();
    syncOAuthIssuerUI();
    if (check) {
      domainResolved = provider !== "none" && Boolean(savedHostname) && check.dns_status === "active";
      publicHealthy = domainResolved && check.health_status === "healthy";
      oauthHealthStatus = check.health_status || "skipped";
      oauthHealthDetail = check.health_detail || "";
      syncAuthModeUI();
    } else if (!savedHostname || provider === "none") {
      domainResolved = false;
      publicHealthy = false;
      oauthHealthStatus = "skipped";
      oauthHealthDetail = "Hostname not set";
      syncAuthModeUI();
    }
    if (check) {
      renderHostnameCheck(check);
    }
    if (!options.skipReload) {
      await Promise.all([loadTunnel(), refreshWorkspaces()]);
    } else if (provider === "cloudflare") {
      await loadWorkspaceCfRemote();
    }
  }
  return res.ok;
}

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

  form.connect_timeout_secs.value = String(cfg.connect_timeout_secs || 30);
  form.tls_timeout_secs.value = String(cfg.tls_timeout_secs || 10);
  form.tcp_keep_alive_secs.value = String(cfg.tcp_keep_alive_secs || 30);
  form.keep_alive_timeout_secs.value = String(cfg.keep_alive_timeout_secs || 90);
  form.keep_alive_connections.value = String(cfg.keep_alive_connections || 100);
  form.http_host_header.value = cfg.http_host_header || "";
  form.no_tls_verify.checked = Boolean(cfg.no_tls_verify);
  form.no_happy_eyeballs.checked = Boolean(cfg.no_happy_eyeballs);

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
    connect_timeout_secs: parseInt(f.connect_timeout_secs.value, 10) || 30,
    tls_timeout_secs: parseInt(f.tls_timeout_secs.value, 10) || 10,
    tcp_keep_alive_secs: parseInt(f.tcp_keep_alive_secs.value, 10) || 30,
    keep_alive_timeout_secs: parseInt(f.keep_alive_timeout_secs.value, 10) || 90,
    keep_alive_connections: parseInt(f.keep_alive_connections.value, 10) || 100,
    http_host_header: f.http_host_header.value.trim() || null,
    no_tls_verify: f.no_tls_verify.checked,
    no_happy_eyeballs: f.no_happy_eyeballs.checked,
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

async function runCfRemoteSync(apiPath, prefix, beforeSyncHook = null) {
  const syncBtn = $(`${prefix}-btn-sync`);
  if (syncBtn) {
    syncBtn.disabled = true;
    syncBtn.textContent = "Syncing...";
  }
  setCfRemoteMsg(prefix, "Syncing ingress rules and DNS CNAME to Cloudflare...", "neutral");

  try {
    if (beforeSyncHook) {
      const preOk = await beforeSyncHook();
      if (!preOk) return;
    }
    const saved = await saveCfRemotePanel(apiPath, prefix, {}, true);
    if (!saved) return;

    const res = await api.post(`${apiPath}/sync`, {}, api.csrf);
    if (!res.ok || !res.data || !res.data.data) {
      const msg = errMsg(res.data, "Cloudflare sync failed.");
      setCfRemoteMsg(prefix, msg, "error");
      toast(msg, false);
      await loadCfRemotePanel(apiPath, prefix);
      return;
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

