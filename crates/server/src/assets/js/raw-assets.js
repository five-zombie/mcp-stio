// Workspace Raw Assets tab (#tab-raw-assets, F42 / T-42.5 / FR-17).
// Operator-only upload (streaming XHR), safe preview, Range video, doc extraction, rename, and delete.
// Strict CSP-safe DOM API only (createElement/textContent, zero web storage, zero inline styles, zero CDN).

const RA_DEFAULT_QUOTA_BYTES = 250 * 1024 * 1024;
const RA_TEXT_SLICE_LIMIT = 64 * 1024;
const RA_DEFAULT_LIMITS = {
  images: 5 * 1024 * 1024,
  svgs: 2 * 1024 * 1024,
  html: 5 * 1024 * 1024,
  videos: 50 * 1024 * 1024,
  raws_doc: 15 * 1024 * 1024,
  raws_text: 10 * 1024 * 1024,
  quota_total: RA_DEFAULT_QUOTA_BYTES,
};

const RA_EXT_CATEGORY = {
  png: "images",
  jpg: "images",
  jpeg: "images",
  webp: "images",
  gif: "images",
  svg: "svgs",
  html: "html",
  htm: "html",
  mp4: "videos",
  webm: "videos",
  mov: "videos",
  pdf: "raws",
  docx: "raws",
  pptx: "raws",
  xlsx: "raws",
  odt: "raws",
  odp: "raws",
  ods: "raws",
  rtf: "raws",
  txt: "raws",
  md: "raws",
  csv: "raws",
  glb: "raws",
};

const RA_TEXT_RAW_EXTS = new Set(["txt", "md", "csv", "rtf"]);
const RA_OFFICE_RAW_EXTS = new Set(["docx", "pptx", "xlsx", "odt", "odp", "ods", "rtf"]);
const RA_EXTRACTABLE_RAW_EXTS = new Set(["pdf", "docx", "pptx", "xlsx", "odt", "odp", "ods", "rtf"]);
const RA_3D_PREVIEW_EXTS = new Set(["glb", "gltf", "obj", "stl", "fbx"]);

let raItems = [];
let raGlbViewer = null;
let raExtraRawExts = [];
let raDefaultExts = Object.keys(RA_EXT_CATEGORY);
let raSelectedPath = null;
let raFilterCategory = "";
let raSearchQuery = "";
let raLimits = Object.assign({}, RA_DEFAULT_LIMITS);
let raExtractors = { pdftotext: false, ffprobe: false, ffmpeg: false };
let raUsedBytes = 0;
let raQuotaBytes = RA_DEFAULT_QUOTA_BYTES;
let raGitWarning = null;
let raLoadedForWsId = null;
let raDirty = true;
let raDisabledReason = null;
let raUploading = false;
let raSelectedFile = null;
let raSvgMode = "preview";
let raHtmlMode = "source";
let raExtractState = {
  page: 1,
  totalPages: null,
  sheet: "",
  sheets: [],
  offset: 0,
  totalBytes: 0,
  truncated: false,
  text: "",
};
let raDeletingItem = null;
let raRenamingItem = null;
let raListSeq = 0;
let raDetailSeq = 0;
let raFrameNonce = 0;

function raExtLower(filename) {
  const s = String(filename || "");
  const dot = s.lastIndexOf(".");
  if (dot <= 0 || dot === s.length - 1) return "";
  return s.slice(dot + 1).toLowerCase();
}

function raFormatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB"];
  let val = n / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
}

function raFormatTimestamp(ms) {
  if (!ms) return "-";
  try {
    return new Date(ms).toLocaleString();
  } catch (err) {
    console.warn("[raw-assets] failed to format timestamp", {
      value: ms,
      error: err instanceof Error ? err.message : String(err),
    });
    return "-";
  }
}

function raFormatDuration(sec) {
  if (typeof sec !== "number" || !Number.isFinite(sec) || sec < 0) return "-";
  const total = Math.floor(sec);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (v) => String(v).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

function raCategoryBadgeClass(cat) {
  if (cat === "images") return "badge badge-sky";
  if (cat === "svgs") return "badge badge-emerald";
  if (cat === "html") return "badge badge-amber";
  if (cat === "videos") return "badge badge-rose";
  return "badge badge-slate";
}

function raLimitFor(cat, filename) {
  if (cat === "images") return Number(raLimits.images) || RA_DEFAULT_LIMITS.images;
  if (cat === "svgs") return Number(raLimits.svgs) || RA_DEFAULT_LIMITS.svgs;
  if (cat === "html") return Number(raLimits.html) || RA_DEFAULT_LIMITS.html;
  if (cat === "videos") return Number(raLimits.videos) || RA_DEFAULT_LIMITS.videos;
  const ext = raExtLower(filename);
  if (RA_TEXT_RAW_EXTS.has(ext)) {
    return Number(raLimits.raws_text) || RA_DEFAULT_LIMITS.raws_text;
  }
  return Number(raLimits.raws_doc) || RA_DEFAULT_LIMITS.raws_doc;
}

function raAssetBaseUrl(wsId) {
  return `/api/v1/workspaces/${encodeURIComponent(wsId)}/raw-assets`;
}

function raContentUrl(wsId, relPath, download = false) {
  const qs = `path=${encodeURIComponent(relPath)}${download ? "&download=1" : ""}`;
  return `${raAssetBaseUrl(wsId)}/content?${qs}`;
}

function raExtractUrl(wsId, relPath, opts = {}) {
  const params = [`path=${encodeURIComponent(relPath)}`];
  if (opts.page && opts.page > 0) params.push(`page=${encodeURIComponent(String(opts.page))}`);
  if (opts.sheet) params.push(`sheet=${encodeURIComponent(opts.sheet)}`);
  if (opts.offset && opts.offset > 0) params.push(`offset=${encodeURIComponent(String(opts.offset))}`);
  if (opts.limit && opts.limit > 0) params.push(`limit=${encodeURIComponent(String(opts.limit))}`);
  return `${raAssetBaseUrl(wsId)}/extract?${params.join("&")}`;
}

function raVideoFrameUrl(wsId, relPath, atSec, maxWidth = 960) {
  const safeAt = Number.isFinite(atSec) && atSec >= 0 ? atSec : 0;
  return `${raAssetBaseUrl(wsId)}/video-frame?path=${encodeURIComponent(relPath)}&at_sec=${encodeURIComponent(String(safeAt))}&max_width=${encodeURIComponent(String(maxWidth))}`;
}

function setRaBanner(el, text, kind = "") {
  if (!el) return;
  el.textContent = text || "";
  el.hidden = !text;
  el.classList.remove("is-error", "is-ok");
  if (kind === "error") el.classList.add("is-error");
  if (kind === "ok") el.classList.add("is-ok");
}

function disposeRaGlbViewer() {
  if (raGlbViewer) {
    try {
      raGlbViewer.dispose();
    } catch (err) {
      console.warn("[raw-assets] failed disposing GLB viewer", { err: String(err) });
    }
    raGlbViewer = null;
  }
  const stage = $("ra-glb-stage");
  if (stage) stage.textContent = "";
}

function raClearMediaElements() {
  disposeRaGlbViewer();
  const img = $("ra-img-preview");
  if (img) {
    img.removeAttribute("src");
    img.alt = "";
  }
  const svgImg = $("ra-svg-img");
  if (svgImg) {
    svgImg.removeAttribute("src");
    svgImg.alt = "";
  }
  const htmlFrame = $("ra-html-frame");
  if (htmlFrame) {
    htmlFrame.removeAttribute("src");
  }
  const video = $("ra-video-player");
  if (video) {
    video.pause();
    video.removeAttribute("src");
    video.load();
  }
  const vFrame = $("ra-video-frame-img");
  if (vFrame) {
    vFrame.removeAttribute("src");
    vFrame.hidden = true;
  }
}

function raResetViewer() {
  raDetailSeq += 1;
  raClearMediaElements();
  const empty = $("ra-viewer-empty");
  const body = $("ra-viewer-body");
  if (empty) empty.hidden = false;
  if (body) body.hidden = true;
  for (const id of ["ra-view-image", "ra-view-svg", "ra-view-html", "ra-view-video", "ra-view-raw", "ra-view-glb"]) {
    const pane = $(id);
    if (pane) pane.hidden = true;
  }
  raExtractState = {
    page: 1,
    totalPages: null,
    sheet: "",
    sheets: [],
    offset: 0,
    totalBytes: 0,
    truncated: false,
    text: "",
  };
}

function raUpdateCountBadge(countText) {
  const badge = $("ws-tab-raw-assets-count");
  if (!badge) return;
  badge.textContent = String(countText);
  const num = Number(countText);
  badge.className = Number.isFinite(num) && num > 0 ? "badge badge-emerald" : "badge badge-slate";
}

function raComputeDisabledReason(ws) {
  if (!ws) return null;
  const hasDir = typeof ws.project_dir_configured === "boolean"
    ? ws.project_dir_configured
    : Boolean(String(ws.project_dir || "").trim());
  if (!hasDir) {
    return "Raw Assets is disabled because this workspace does not have a project_dir configured. Set a project folder in Listener & Path first.";
  }
  if (ws.project_dir_trusted === false) {
    const detail = typeof ws.project_dir_trust_error === "string" && ws.project_dir_trust_error.trim()
      ? ws.project_dir_trust_error.trim()
      : "project directory is outside trusted_dir_projects";
    return `Raw Assets is disabled: ${detail}. Update project_dir in Listener & Path or adjust trusted_dir_projects.`;
  }
  return null;
}

function raApplyDisabledState(reason) {
  raDisabledReason = reason || null;
  const disabled = Boolean(raDisabledReason);

  const banner = $("ra-disabled-banner");
  if (banner) {
    banner.textContent = raDisabledReason || "";
    banner.hidden = !disabled;
  }

  const dropzone = $("ra-dropzone");
  if (dropzone) {
    dropzone.classList.toggle("is-disabled", disabled);
    dropzone.classList.remove("is-dragover");
    dropzone.setAttribute("aria-disabled", disabled ? "true" : "false");
  }

  for (const id of [
    "btn-ra-focus-upload",
    "btn-refresh-raw-assets",
    "btn-ra-gitignore",
    "btn-ra-git-lfs",
    "ra-file-input",
    "ra-upload-category",
    "ra-upload-filename",
    "ra-upload-conflict",
    "ra-search",
  ]) {
    const el = $(id);
    if (el) el.disabled = disabled;
  }
  for (const btn of document.querySelectorAll("[data-ra-cat]")) {
    btn.disabled = disabled;
  }
  const btnUpload = $("btn-ra-upload");
  if (btnUpload && (disabled || !raSelectedFile || raUploading)) {
    btnUpload.disabled = true;
  }

  if (disabled) {
    raSelectedFile = null;
    raItems = [];
    raSelectedPath = null;
    raUsedBytes = 0;
    raGitWarning = null;
    const fi = $("ra-file-input");
    if (fi) fi.value = "";
    const fname = $("ra-upload-filename");
    if (fname) fname.value = "";
    const progressWrap = $("ra-upload-progress-wrap");
    if (progressWrap) progressWrap.hidden = true;
    setRaBanner($("ra-upload-msg"), "");
    raResetViewer();
    raRenderSummary();
    raRenderList();
    raUpdateCountBadge("-");
  }
}

function raAllowedExtsList() {
  const seen = new Set();
  const out = [];
  for (const ext of raDefaultExts.concat(raExtraRawExts)) {
    const norm = String(ext || "").trim().toLowerCase().replace(/^\./, "");
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
  }
  return out;
}

function raAllowedSummaryText() {
  const base = raAllowedExtsList().map((e) => e.toUpperCase());
  return `Allowed: ${base.join(", ")}.`;
}

function raSyncAllowedInput() {
  const exts = raAllowedExtsList();
  const fileInput = $("ra-file-input");
  if (fileInput) {
    fileInput.accept = exts.map((e) => `.${e}`).join(",");
  }
  const fileInfo = $("ra-upload-file-info");
  if (fileInfo && !raSelectedFile) {
    fileInfo.textContent = raAllowedSummaryText();
  }
}

function resetRawAssetsState() {
  raListSeq += 1;
  raItems = [];
  raExtraRawExts = [];
  raDefaultExts = Object.keys(RA_EXT_CATEGORY);
  raSelectedPath = null;
  raFilterCategory = "";
  raSearchQuery = "";
  raUsedBytes = 0;
  raQuotaBytes = RA_DEFAULT_QUOTA_BYTES;
  raGitWarning = null;
  raLoadedForWsId = null;
  raDirty = true;
  raSelectedFile = null;
  raDeletingItem = null;
  raRenamingItem = null;
  raSvgMode = "preview";
  raHtmlMode = "source";

  const search = $("ra-search");
  if (search) search.value = "";
  raSyncCategoryPills();
  raResetViewer();
  raRenderSummary();
  raRenderList();
  raUpdateCountBadge("-");

  const dirEl = $("ra-dir-heading");
  if (dirEl) {
    const kdir = (currentWs && currentWs.knowledge_dir) || knlDir || ".knowledges";
    dirEl.textContent = `${kdir}/raw-assets/`;
  }
  const fileInput = $("ra-file-input");
  if (fileInput) fileInput.value = "";
  const fnameInput = $("ra-upload-filename");
  if (fnameInput) fnameInput.value = "";
  raSyncAllowedInput();
  const progressWrap = $("ra-upload-progress-wrap");
  if (progressWrap) progressWrap.hidden = true;
  setRaBanner($("ra-upload-msg"), "");
  const btnUpload = $("btn-ra-upload");
  if (btnUpload) btnUpload.disabled = true;

  raApplyDisabledState(raComputeDisabledReason(currentWs));
}

function raRenderSummary() {
  const dirEl = $("ra-dir-heading");
  if (dirEl) {
    const kdir = (currentWs && currentWs.knowledge_dir) || knlDir || ".knowledges";
    dirEl.textContent = `${kdir}/raw-assets/`;
  }
  const bar = $("ra-quota-bar");
  const text = $("ra-quota-text");
  const quota = Math.max(1, Number(raQuotaBytes) || RA_DEFAULT_QUOTA_BYTES);
  const used = Math.max(0, Number(raUsedBytes) || 0);
  const pct = Math.min(100, Math.round((used / quota) * 100));
  if (bar) bar.value = pct;
  if (text) text.textContent = `${raFormatBytes(used)} / ${raFormatBytes(quota)} (${pct}%)`;

  const setExtBadge = (id, label, ok) => {
    const el = $(id);
    if (!el) return;
    el.textContent = `${label}: ${ok ? "ready" : "missing"}`;
    el.className = ok ? "badge badge-emerald" : "badge badge-slate";
  };
  setExtBadge("ra-ext-pdftotext", "pdftotext", Boolean(raExtractors.pdftotext));
  setExtBadge("ra-ext-ffprobe", "ffprobe", Boolean(raExtractors.ffprobe));
  setExtBadge("ra-ext-ffmpeg", "ffmpeg", Boolean(raExtractors.ffmpeg));

  const warnBox = $("ra-git-warning");
  if (warnBox) {
    warnBox.textContent = raGitWarning || "";
    warnBox.hidden = !raGitWarning;
  }
}

function raSyncCategoryPills() {
  for (const btn of document.querySelectorAll("[data-ra-cat]")) {
    const cat = btn.getAttribute("data-ra-cat") || "";
    const active = cat === raFilterCategory;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }
}

function raFilteredItems() {
  const needle = raSearchQuery.trim().toLowerCase();
  return raItems.filter((item) => {
    if (raFilterCategory && item.category !== raFilterCategory) return false;
    if (needle) {
      const hay = `${item.filename || ""} ${item.path || ""} ${item.category || ""}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
}

function raRenderList() {
  const container = $("ra-asset-list");
  if (!container) return;
  container.textContent = "";

  if (!currentWs) {
    const empty = document.createElement("p");
    empty.className = "muted xs";
    empty.textContent = "Open a workspace to manage raw assets.";
    container.appendChild(empty);
    return;
  }

  if (raDisabledReason) {
    const empty = document.createElement("p");
    empty.className = "muted xs ra-list-empty";
    empty.textContent = "Raw Assets unavailable until a trusted project_dir is configured.";
    container.appendChild(empty);
    return;
  }

  const visible = raFilteredItems();
  if (visible.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted xs ra-list-empty";
    empty.textContent = raItems.length === 0
      ? "No raw assets uploaded yet. Use the upload panel above to add reference files."
      : "No assets match the current category or search filter.";
    container.appendChild(empty);
    return;
  }

  for (const item of visible) {
    const row = document.createElement("div");
    row.className = `ra-asset-row${item.path === raSelectedPath ? " is-active" : ""}`;
    row.setAttribute("role", "option");
    row.setAttribute("aria-selected", item.path === raSelectedPath ? "true" : "false");
    row.tabIndex = 0;

    const main = document.createElement("div");
    main.className = "ra-asset-row-main";

    const name = document.createElement("div");
    name.className = "ra-asset-row-name mono";
    name.textContent = item.filename;
    name.title = item.path;

    const meta = document.createElement("div");
    meta.className = "ra-asset-row-meta xs muted";

    const catBadge = document.createElement("span");
    catBadge.className = raCategoryBadgeClass(item.category);
    catBadge.textContent = item.category;

    const sizeEl = document.createElement("span");
    sizeEl.textContent = raFormatBytes(item.size_bytes);

    meta.append(catBadge, sizeEl);
    main.append(name, meta);

    const actions = document.createElement("div");
    actions.className = "ra-asset-row-actions";

    const dl = document.createElement("a");
    dl.className = "btn btn-ghost btn-icon btn-sm";
    dl.href = raContentUrl(currentWs.id, item.path, true);
    dl.title = "Download";
    dl.setAttribute("aria-label", `Download ${item.filename}`);
    dl.appendChild(makeIcon("download"));
    dl.addEventListener("click", (e) => e.stopPropagation());

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-ghost btn-icon btn-sm";
    delBtn.title = "Delete";
    delBtn.setAttribute("aria-label", `Delete ${item.filename}`);
    delBtn.appendChild(makeIcon("trash"));
    delBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      openRaDeleteModal(item);
    });

    actions.append(dl, delBtn);
    row.append(main, actions);

    const selectRow = () => selectRawAsset(item.path);
    row.addEventListener("click", selectRow);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        selectRow();
      }
    });

    container.appendChild(row);
  }
}

async function loadWorkspaceRawAssets() {
  if (!currentWs) return;
  const wsId = currentWs.id;
  const initialReason = raComputeDisabledReason(currentWs);
  if (initialReason) {
    raListSeq += 1;
    raApplyDisabledState(initialReason);
    return;
  }
  raApplyDisabledState(null);
  const seq = ++raListSeq;
  const res = await api.get(raAssetBaseUrl(wsId));
  if (seq !== raListSeq || !currentWs || currentWs.id !== wsId) return;

  if (!res.ok) {
    const errCode = res.data && res.data.error && res.data.error.code;
    const msg = errMsg(res.data, "Failed to load raw assets");
    if (
      errCode === "untrusted_project_dir" ||
      errCode === "boundary_violation" ||
      (errCode === "invalid_params" && msg.includes("project_dir"))
    ) {
      raApplyDisabledState(`Raw Assets is disabled: ${msg}.`);
      return;
    }
    toast(msg, false);
    return;
  }

  const d = (res.data && res.data.data) || {};
  raItems = Array.isArray(d.items) ? d.items : [];
  raDefaultExts = Array.isArray(d.default_extensions)
    ? d.default_extensions.map((e) => String(e).toLowerCase())
    : Object.keys(RA_EXT_CATEGORY);
  raExtraRawExts = Array.isArray(d.extra_raw_extensions)
    ? d.extra_raw_extensions.map((e) => String(e).toLowerCase())
    : [];
  raSyncAllowedInput();
  raUsedBytes = Number(d.used_bytes) || 0;
  raQuotaBytes = Number(d.quota_bytes) || RA_DEFAULT_QUOTA_BYTES;
  if (d.limits_by_category && typeof d.limits_by_category === "object") {
    raLimits = Object.assign({}, RA_DEFAULT_LIMITS, d.limits_by_category);
  }
  if (d.extractors && typeof d.extractors === "object") {
    raExtractors = {
      pdftotext: Boolean(d.extractors.pdftotext),
      ffprobe: Boolean(d.extractors.ffprobe),
      ffmpeg: Boolean(d.extractors.ffmpeg),
    };
  }
  raGitWarning = typeof d.git_warning === "string" && d.git_warning.trim() ? d.git_warning : null;
  raLoadedForWsId = wsId;
  raDirty = false;

  raRenderSummary();
  raUpdateCountBadge(raItems.length);

  if (raSelectedPath && !raItems.some((it) => it.path === raSelectedPath)) {
    raSelectedPath = null;
    raResetViewer();
  }
  raRenderList();
  if (raSelectedPath) {
    const selected = raItems.find((it) => it.path === raSelectedPath);
    if (selected) renderSelectedRaHeader(selected);
  }
}

function renderSelectedRaHeader(item) {
  const empty = $("ra-viewer-empty");
  const body = $("ra-viewer-body");
  if (empty) empty.hidden = true;
  if (body) body.hidden = false;

  const fname = $("ra-viewer-filename");
  if (fname) fname.textContent = item.filename;

  const pathEl = $("ra-viewer-path");
  if (pathEl) pathEl.textContent = item.path;

  const catBadge = $("ra-viewer-category");
  if (catBadge) {
    catBadge.textContent = item.category;
    catBadge.className = raCategoryBadgeClass(item.category);
  }

  const mimeEl = $("ra-viewer-mime");
  if (mimeEl) mimeEl.textContent = item.mime_type || "-";

  const sizeEl = $("ra-viewer-size");
  if (sizeEl) sizeEl.textContent = raFormatBytes(item.size_bytes);

  const hashEl = $("ra-viewer-sha");
  if (hashEl) {
    const fullHash = String(item.sha256 || "");
    hashEl.textContent = fullHash ? `sha256:${fullHash.slice(0, 12)}` : "-";
    hashEl.title = fullHash;
  }

  const updEl = $("ra-viewer-updated");
  if (updEl) updEl.textContent = raFormatTimestamp(item.updated_at);

  const dl = $("ra-viewer-download");
  if (dl && currentWs) {
    dl.href = raContentUrl(currentWs.id, item.path, true);
  }
}

async function selectRawAsset(relPath) {
  if (!currentWs) return;
  const item = raItems.find((it) => it.path === relPath);
  if (!item) return;

  raSelectedPath = item.path;
  raRenderList();
  raClearMediaElements();
  renderSelectedRaHeader(item);

  for (const id of ["ra-view-image", "ra-view-svg", "ra-view-html", "ra-view-video", "ra-view-raw", "ra-view-glb"]) {
    const pane = $(id);
    if (pane) pane.hidden = true;
  }

  const wsId = currentWs.id;
  const seq = ++raDetailSeq;

  if (item.category === "images") {
    showRaImageViewer(wsId, item, seq);
  } else if (item.category === "svgs") {
    raSvgMode = "preview";
    await showRaSvgViewer(wsId, item, seq);
  } else if (item.category === "html") {
    raHtmlMode = "source";
    await showRaHtmlViewer(wsId, item, seq);
  } else if (item.category === "videos") {
    await showRaVideoViewer(wsId, item, seq);
  } else if (RA_3D_PREVIEW_EXTS.has(raExtLower(item.filename))) {
    await showRaGlbViewer(wsId, item, seq);
  } else {
    raExtractState = {
      page: 1,
      totalPages: null,
      sheet: "",
      sheets: [],
      offset: 0,
      totalBytes: Number(item.size_bytes) || 0,
      truncated: false,
      text: "",
    };
    await showRaRawDocViewer(wsId, item, seq, false);
  }
}

function showRaImageViewer(wsId, item, seq) {
  const pane = $("ra-view-image");
  const img = $("ra-img-preview");
  const dims = $("ra-img-dims");
  if (pane) pane.hidden = false;
  if (dims) dims.textContent = "Loading image preview…";
  if (!img) return;
  img.alt = item.filename;
  img.onload = () => {
    if (seq !== raDetailSeq) return;
    if (dims) dims.textContent = `${img.naturalWidth} × ${img.naturalHeight} px`;
  };
  img.onerror = () => {
    if (seq !== raDetailSeq) return;
    if (dims) dims.textContent = "Failed to load image preview.";
  };
  img.src = raContentUrl(wsId, item.path, false);
}

function syncRaSvgModeButtons() {
  const btnPrev = $("btn-ra-svg-preview");
  const btnRaw = $("btn-ra-svg-raw");
  const img = $("ra-svg-img");
  const raw = $("ra-svg-raw");
  const more = $("btn-ra-svg-more");
  if (btnPrev) btnPrev.className = raSvgMode === "preview" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (btnRaw) btnRaw.className = raSvgMode === "raw" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (img) img.hidden = raSvgMode !== "preview";
  if (raw) raw.hidden = raSvgMode !== "raw";
  if (more) more.hidden = raSvgMode !== "raw" || !raExtractState.truncated;
}

async function showRaSvgViewer(wsId, item, seq) {
  const pane = $("ra-view-svg");
  const img = $("ra-svg-img");
  const raw = $("ra-svg-raw");
  if (pane) pane.hidden = false;
  if (img) {
    img.alt = item.filename;
    img.src = raContentUrl(wsId, item.path, false);
  }
  if (raw) raw.textContent = "Click Raw XML to load source text.";
  raExtractState = { page: 1, totalPages: null, sheet: "", sheets: [], offset: 0, totalBytes: 0, truncated: false, text: "" };
  syncRaSvgModeButtons();
  if (raSvgMode === "raw") {
    await loadRaTextSourceSlice(wsId, item, "ra-svg-raw", "btn-ra-svg-more", seq, false);
  }
}

function syncRaHtmlModeButtons() {
  const btnSrc = $("btn-ra-html-source");
  const btnSand = $("btn-ra-html-sandbox");
  const raw = $("ra-html-raw");
  const frame = $("ra-html-frame");
  const more = $("btn-ra-html-more");
  if (btnSrc) btnSrc.className = raHtmlMode === "source" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (btnSand) btnSand.className = raHtmlMode === "sandbox" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
  if (raw) raw.hidden = raHtmlMode !== "source";
  if (frame) frame.hidden = raHtmlMode !== "sandbox";
  if (more) more.hidden = raHtmlMode !== "source" || !raExtractState.truncated;
}

async function showRaHtmlViewer(wsId, item, seq) {
  const pane = $("ra-view-html");
  if (pane) pane.hidden = false;
  const frame = $("ra-html-frame");
  if (frame) frame.removeAttribute("src");
  raExtractState = { page: 1, totalPages: null, sheet: "", sheets: [], offset: 0, totalBytes: 0, truncated: false, text: "" };
  syncRaHtmlModeButtons();
  await loadRaTextSourceSlice(wsId, item, "ra-html-raw", "btn-ra-html-more", seq, false);
}

async function loadRaTextSourceSlice(wsId, item, preId, moreBtnId, seq, append) {
  const pre = $(preId);
  const moreBtn = $(moreBtnId);
  if (!pre) return;
  if (!append) {
    raExtractState.offset = 0;
    raExtractState.text = "";
    pre.textContent = "Loading source…";
  }
  const offset = append ? raExtractState.offset : 0;
  const res = await api.get(raExtractUrl(wsId, item.path, { offset, limit: RA_TEXT_SLICE_LIMIT }));
  if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
  if (!res.ok) {
    pre.textContent = errMsg(res.data, "Failed to read file source.");
    if (moreBtn) moreBtn.hidden = true;
    return;
  }
  const d = (res.data && res.data.data) || {};
  const chunk = typeof d.text === "string" ? d.text : "";
  raExtractState.text = append ? `${raExtractState.text}${chunk}` : chunk;
  raExtractState.offset = (Number(d.offset) || offset) + chunk.length;
  raExtractState.totalBytes = Number(d.total_bytes) || item.size_bytes;
  raExtractState.truncated = Boolean(d.truncated);
  pre.textContent = raExtractState.text || "(empty file)";
  if (moreBtn) moreBtn.hidden = !raExtractState.truncated;
}

async function showRaVideoViewer(wsId, item, seq) {
  const pane = $("ra-view-video");
  const video = $("ra-video-player");
  const metaEl = $("ra-video-meta");
  const frameMsg = $("ra-video-frame-msg");
  const frameImg = $("ra-video-frame-img");
  const frameBtn = $("btn-ra-extract-frame");
  if (pane) pane.hidden = false;
  if (frameImg) {
    frameImg.removeAttribute("src");
    frameImg.hidden = true;
  }
  setRaBanner(frameMsg, raExtractors.ffmpeg ? "" : "ffmpeg not detected on host — frame sampling unavailable.");
  if (frameBtn) frameBtn.disabled = !raExtractors.ffmpeg;
  if (video) {
    video.src = raContentUrl(wsId, item.path, false);
  }
  if (metaEl) metaEl.textContent = "Probing video metadata…";

  const res = await api.get(raExtractUrl(wsId, item.path));
  if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
  if (!res.ok) {
    if (metaEl) metaEl.textContent = errMsg(res.data, "Unable to probe video metadata.");
    return;
  }
  const d = (res.data && res.data.data) || {};
  if (d.extractors && typeof d.extractors === "object") {
    raExtractors = {
      pdftotext: Boolean(d.extractors.pdftotext),
      ffprobe: Boolean(d.extractors.ffprobe),
      ffmpeg: Boolean(d.extractors.ffmpeg),
    };
    raRenderSummary();
    if (frameBtn) frameBtn.disabled = !raExtractors.ffmpeg;
    setRaBanner(frameMsg, raExtractors.ffmpeg ? "" : "ffmpeg not detected on host — frame sampling unavailable.");
  }
  if (!d.extractor_available || !d.video) {
    if (metaEl) metaEl.textContent = d.hint || "ffprobe is not installed on this host.";
    return;
  }
  const v = d.video;
  const parts = [];
  if (typeof v.duration_sec === "number") parts.push(`Duration: ${raFormatDuration(v.duration_sec)}`);
  if (v.width && v.height) parts.push(`${v.width}×${v.height}`);
  if (v.codec_name) parts.push(`Codec: ${v.codec_name}`);
  if (v.fps) parts.push(`${v.fps} fps`);
  if (v.format_name) parts.push(v.format_name);
  if (metaEl) metaEl.textContent = parts.length > 0 ? parts.join(" · ") : "Video metadata retrieved.";
}

function raExtractVideoFrame() {
  if (!currentWs || !raSelectedPath) return;
  const item = raItems.find((it) => it.path === raSelectedPath);
  if (!item || item.category !== "videos") return;
  const frameMsg = $("ra-video-frame-msg");
  const frameImg = $("ra-video-frame-img");
  const atInput = $("ra-video-frame-at");
  if (!raExtractors.ffmpeg) {
    setRaBanner(frameMsg, "ffmpeg not detected on host — frame sampling unavailable.", "error");
    return;
  }
  const parsed = Number.parseFloat(atInput ? atInput.value : "0");
  if (!Number.isFinite(parsed) || parsed < 0) {
    setRaBanner(frameMsg, "Timestamp must be a non-negative number of seconds.", "error");
    return;
  }
  if (!frameImg) return;
  const seq = raDetailSeq;
  raFrameNonce += 1;
  setRaBanner(frameMsg, `Extracting frame at ${parsed.toFixed(1)}s…`);
  frameImg.hidden = true;
  frameImg.onload = () => {
    if (seq !== raDetailSeq) return;
    frameImg.hidden = false;
    setRaBanner(frameMsg, `Frame extracted at ${parsed.toFixed(1)}s.`, "ok");
  };
  frameImg.onerror = () => {
    if (seq !== raDetailSeq) return;
    frameImg.hidden = true;
    setRaBanner(frameMsg, "Failed to extract video frame (timestamp may exceed duration or host busy).", "error");
  };
  const base = raVideoFrameUrl(currentWs.id, item.path, parsed, 960);
  frameImg.src = `${base}&_n=${encodeURIComponent(String(raFrameNonce))}`;
}

function raRenderRawControls(item) {
  const sheetWrap = $("ra-raw-sheet-wrap");
  const sheetSel = $("ra-raw-sheet-select");
  if (sheetWrap && sheetSel) {
    const sheets = Array.isArray(raExtractState.sheets) ? raExtractState.sheets : [];
    if (sheets.length > 0) {
      sheetWrap.hidden = false;
      sheetSel.textContent = "";
      for (const s of sheets) {
        const opt = document.createElement("option");
        opt.value = s;
        opt.textContent = s;
        opt.selected = s === raExtractState.sheet;
        sheetSel.appendChild(opt);
      }
    } else {
      sheetWrap.hidden = true;
    }
  }

  const ext = raExtLower(item.filename);
  const pager = $("ra-raw-pager");
  const prevBtn = $("btn-ra-raw-prev");
  const nextBtn = $("btn-ra-raw-next");
  const pageInfo = $("ra-raw-page-info");
  const moreBtn = $("btn-ra-raw-more");
  const showPageNav =
    (typeof raExtractState.totalPages === "number" && raExtractState.totalPages > 1) ||
    ext === "pdf";

  if (pager) pager.hidden = !showPageNav && !raExtractState.truncated;
  if (prevBtn) {
    prevBtn.hidden = !showPageNav;
    prevBtn.disabled = raExtractState.page <= 1;
  }
  if (nextBtn) {
    nextBtn.hidden = !showPageNav;
    nextBtn.disabled =
      typeof raExtractState.totalPages === "number" &&
      raExtractState.page >= raExtractState.totalPages;
  }
  if (pageInfo) {
    if (showPageNav) {
      pageInfo.hidden = false;
      pageInfo.textContent =
        typeof raExtractState.totalPages === "number"
          ? `Page ${raExtractState.page} of ${raExtractState.totalPages}`
          : `Page ${raExtractState.page}`;
    } else {
      pageInfo.hidden = true;
    }
  }
  if (moreBtn) {
    moreBtn.hidden = !raExtractState.truncated;
  }
}

async function showRaGlbViewer(wsId, item, seq) {
  const pane = $("ra-view-glb");
  const stage = $("ra-glb-stage");
  const metaEl = $("ra-glb-meta");
  const msgEl = $("ra-glb-msg");
  const gridChk = $("ra-glb-grid");
  const rotateChk = $("ra-glb-autorotate");
  const format = raExtLower(item.filename);
  const label = format.toUpperCase() || "3D";
  if (pane) pane.hidden = false;
  if (metaEl) metaEl.textContent = `Loading ${label}…`;
  setRaBanner(msgEl, "");
  if (stage) stage.textContent = "";

  if (!window.McpGlbViewer || typeof window.McpGlbViewer.mount !== "function") {
    if (metaEl) metaEl.textContent = "-";
    setRaBanner(msgEl, "3D viewer bundle is unavailable. Use Download to inspect locally.", "error");
    return;
  }

  let arrayBuffer;
  try {
    const resp = await fetch(raContentUrl(wsId, item.path, false), {
      credentials: "same-origin",
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    arrayBuffer = await resp.arrayBuffer();
  } catch (err) {
    if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
    if (metaEl) metaEl.textContent = "-";
    setRaBanner(msgEl, `Failed to load ${label}: ${String(err && err.message ? err.message : err)}`, "error");
    return;
  }
  if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;

  disposeRaGlbViewer();
  raGlbViewer = window.McpGlbViewer.mount(stage, arrayBuffer, {
    format,
    onLoaded(stats) {
      if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
      const parts = [
        `${stats.meshes} mesh${stats.meshes === 1 ? "" : "es"}`,
        `${stats.triangles} tris`,
      ];
      if (stats.animations > 0) {
        parts.push(`${stats.animations} anim${stats.animations === 1 ? "" : "s"}`);
      }
      if (metaEl) metaEl.textContent = parts.join(" · ");
      if (raGlbViewer && gridChk) raGlbViewer.setGridVisible(Boolean(gridChk.checked));
      if (raGlbViewer && rotateChk) raGlbViewer.setAutoRotate(Boolean(rotateChk.checked));
    },
    onError(message) {
      if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
      if (metaEl) metaEl.textContent = "-";
      setRaBanner(msgEl, message || `Failed to render ${label} preview.`, "error");
    },
  });
}

async function showRaRawDocViewer(wsId, item, seq, append) {
  const pane = $("ra-view-raw");
  const pre = $("ra-raw-text");
  const hintEl = $("ra-raw-hint");
  const ocrBadge = $("ra-raw-ocr-badge");
  const officeNote = $("ra-raw-office-note");
  const ext = raExtLower(item.filename);
  if (pane) pane.hidden = false;
  if (officeNote) officeNote.hidden = !RA_OFFICE_RAW_EXTS.has(ext);
  if (ocrBadge) ocrBadge.hidden = true;
  if (!RA_EXTRACTABLE_RAW_EXTS.has(ext)) {
    setRaBanner(
      hintEl,
      "Binary/custom raw asset (download-only). Use Download to inspect this file locally.",
      "info"
    );
    if (pre) {
      pre.textContent = "";
      pre.hidden = true;
    }
    raExtractState.truncated = false;
    raExtractState.sheets = [];
    raRenderRawControls(item);
    return;
  }
  if (pre) pre.hidden = false;
  setRaBanner(hintEl, "");
  if (pre && !append) pre.textContent = "Extracting document text…";

  const reqOpts = {
    page: raExtractState.page,
    sheet: raExtractState.sheet || undefined,
    offset: append ? raExtractState.offset : 0,
    limit: RA_TEXT_SLICE_LIMIT,
  };
  const res = await api.get(raExtractUrl(wsId, item.path, reqOpts));
  if (seq !== raDetailSeq || !currentWs || currentWs.id !== wsId) return;
  if (!res.ok) {
    setRaBanner(hintEl, errMsg(res.data, "Failed to extract document text."), "error");
    if (pre) pre.textContent = "";
    raRenderRawControls(item);
    return;
  }
  const d = (res.data && res.data.data) || {};
  if (d.extractors && typeof d.extractors === "object") {
    raExtractors = {
      pdftotext: Boolean(d.extractors.pdftotext),
      ffprobe: Boolean(d.extractors.ffprobe),
      ffmpeg: Boolean(d.extractors.ffmpeg),
    };
    raRenderSummary();
  }
  const chunk = typeof d.text === "string" ? d.text : "";
  raExtractState.page = Number(d.page) || raExtractState.page || 1;
  raExtractState.totalPages = typeof d.total_pages === "number" ? d.total_pages : null;
  raExtractState.sheet = typeof d.sheet === "string" ? d.sheet : raExtractState.sheet;
  raExtractState.sheets = Array.isArray(d.sheets) ? d.sheets : [];
  raExtractState.text = append ? `${raExtractState.text}${chunk}` : chunk;
  raExtractState.offset = (Number(d.offset) || reqOpts.offset) + chunk.length;
  raExtractState.totalBytes = Number(d.total_bytes) || item.size_bytes;
  raExtractState.truncated = Boolean(d.truncated);

  if (ocrBadge) ocrBadge.hidden = !d.needs_ocr;
  if (!d.extractor_available) {
    setRaBanner(hintEl, d.hint || "Document extractor is unavailable on this host.");
    if (pre) pre.textContent = "(no extracted text available — use Download to inspect locally)";
  } else {
    if (d.hint) setRaBanner(hintEl, d.hint);
    if (pre) {
      pre.textContent = raExtractState.text
        ? raExtractState.text
        : (d.needs_ocr ? "(no selectable text found on this page — scanned PDF may need OCR)" : "(empty text)");
    }
  }
  raRenderRawControls(item);
}

function raHandleFilePicked(file) {
  if (raDisabledReason) return;
  const fileInfo = $("ra-upload-file-info");
  const catSel = $("ra-upload-category");
  const fnameInput = $("ra-upload-filename");
  const btnUpload = $("btn-ra-upload");
  const msg = $("ra-upload-msg");
  setRaBanner(msg, "");

  if (!file) {
    raSelectedFile = null;
    if (btnUpload) btnUpload.disabled = true;
    if (fileInfo) fileInfo.textContent = "No file selected.";
    return;
  }

  raSelectedFile = file;
  if (fnameInput) fnameInput.value = file.name;
  const ext = raExtLower(file.name);
  const detected = RA_EXT_CATEGORY[ext] || (raExtraRawExts.includes(ext) ? "raws" : "");
  if (detected && catSel) {
    catSel.value = detected;
  }
  const activeCat = (catSel && catSel.value) || detected || "raws";
  const maxBytes = raLimitFor(activeCat, file.name);
  if (!detected) {
    if (fileInfo) {
      fileInfo.textContent = `${file.name} (${raFormatBytes(file.size)}) — unsupported extension (.${ext || "none"}). Server enforces allowlist.`;
    }
    setRaBanner(msg, `Extension ".${ext || "none"}" is not in the Raw Assets allowlist.`, "error");
    if (btnUpload) btnUpload.disabled = true;
    return;
  }
  const tooLarge = file.size > maxBytes;
  if (fileInfo) {
    fileInfo.textContent = `${file.name} (${raFormatBytes(file.size)}) · Category: ${activeCat} · Limit: ${raFormatBytes(maxBytes)}`;
  }
  if (tooLarge) {
    setRaBanner(msg, `File exceeds the ${raFormatBytes(maxBytes)} limit for ${activeCat}.`, "error");
  }
  if (btnUpload) btnUpload.disabled = tooLarge || raUploading || Boolean(raDisabledReason);
}

function uploadSelectedRawAsset() {
  if (!currentWs || raDisabledReason || !raSelectedFile || raUploading) return;
  const wsId = currentWs.id;
  const catSel = $("ra-upload-category");
  const conflictSel = $("ra-upload-conflict");
  const fnameInput = $("ra-upload-filename");
  const btnUpload = $("btn-ra-upload");
  const progressWrap = $("ra-upload-progress-wrap");
  const progressBar = $("ra-upload-progress");
  const progressLabel = $("ra-upload-progress-label");
  const msg = $("ra-upload-msg");

  const category = (catSel && catSel.value) || "";
  const onConflict = (conflictSel && conflictSel.value) || "reject";
  const filename = ((fnameInput && fnameInput.value) || raSelectedFile.name || "").trim();
  if (!filename) {
    setRaBanner(msg, "Filename is required.", "error");
    return;
  }

  const file = raSelectedFile;
  const url = `${raAssetBaseUrl(wsId)}?category=${encodeURIComponent(category)}&filename=${encodeURIComponent(filename)}&on_conflict=${encodeURIComponent(onConflict)}`;

  raUploading = true;
  if (btnUpload) btnUpload.disabled = true;
  if (progressWrap) progressWrap.hidden = false;
  if (progressBar) progressBar.value = 0;
  if (progressLabel) progressLabel.textContent = `0% — 0 B / ${raFormatBytes(file.size)}`;
  setRaBanner(msg, `Uploading ${filename}…`);

  const xhr = new XMLHttpRequest();
  xhr.open("POST", url, true);
  xhr.withCredentials = true;
  xhr.setRequestHeader("Accept", "application/json");
  xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");
  if (api.csrf) {
    xhr.setRequestHeader("X-CSRF-Token", api.csrf);
  }

  xhr.upload.onprogress = (ev) => {
    if (!ev.lengthComputable || ev.total <= 0) return;
    const pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100));
    if (progressBar) progressBar.value = pct;
    if (progressLabel) progressLabel.textContent = `${pct}% — ${raFormatBytes(ev.loaded)} / ${raFormatBytes(ev.total)}`;
  };

  xhr.onload = async () => {
    raUploading = false;
    let parsed = null;
    if (xhr.responseText && xhr.responseText.trim().length > 0) {
      try {
        parsed = JSON.parse(xhr.responseText);
      } catch (err) {
        console.warn("[raw-assets] failed to parse upload response JSON", {
          status: xhr.status,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    if (xhr.status >= 200 && xhr.status < 300) {
      const created = parsed && parsed.data;
      if (progressBar) progressBar.value = 100;
      if (progressLabel) progressLabel.textContent = `100% — ${raFormatBytes(file.size)}`;
      setRaBanner(msg, `Uploaded ${(created && created.path) || filename}.`, "ok");
      toast(`Uploaded ${filename}`, true);
      raSelectedFile = null;
      const fi = $("ra-file-input");
      if (fi) fi.value = "";
      if (fnameInput) fnameInput.value = "";
      const fileInfo = $("ra-upload-file-info");
      if (fileInfo) fileInfo.textContent = "Ready for next upload.";
      if (btnUpload) btnUpload.disabled = true;
      await loadWorkspaceRawAssets();
      if (created && created.path) {
        await selectRawAsset(created.path);
      }
      return;
    }

    if (btnUpload) btnUpload.disabled = !raSelectedFile;
    if (xhr.status === 409) {
      setRaBanner(
        msg,
        `${errMsg(parsed, "Asset already exists (409 duplicate_asset)")}. Switch Conflict Policy to Overwrite or Auto-rename if intended.`,
        "error"
      );
      return;
    }
    setRaBanner(msg, errMsg(parsed, `Upload failed (HTTP ${xhr.status}).`), "error");
    toast(errMsg(parsed, `Upload failed (${xhr.status})`), false);
  };

  xhr.onerror = () => {
    raUploading = false;
    if (btnUpload) btnUpload.disabled = !raSelectedFile;
    setRaBanner(msg, "Network error while uploading asset.", "error");
    toast("Upload failed: network error", false);
  };

  xhr.onabort = () => {
    raUploading = false;
    if (btnUpload) btnUpload.disabled = !raSelectedFile;
    setRaBanner(msg, "Upload aborted.", "error");
  };

  xhr.send(file);
}

function openRaRenameModal(item) {
  if (!item) return;
  raRenamingItem = item;
  const modal = $("modal-ra-rename");
  const input = $("ra-rename-input");
  const desc = $("ra-rename-desc");
  const msg = $("ra-rename-msg");
  if (desc) desc.textContent = `Rename "${item.filename}" inside ${item.category}/. Extension must stay compatible.`;
  if (input) input.value = item.filename;
  setRaBanner(msg, "");
  if (modal) modal.hidden = false;
  if (input) input.focus();
}

function closeRaRenameModal() {
  raRenamingItem = null;
  const modal = $("modal-ra-rename");
  if (modal) modal.hidden = true;
}

async function submitRaRename(e) {
  e.preventDefault();
  if (!currentWs || !raRenamingItem) return;
  const input = $("ra-rename-input");
  const msg = $("ra-rename-msg");
  const newFilename = input ? input.value.trim() : "";
  if (!newFilename) {
    setRaBanner(msg, "New filename is required.", "error");
    return;
  }
  const btn = $("btn-confirm-ra-rename");
  if (btn) btn.disabled = true;
  const res = await api.patch(
    raAssetBaseUrl(currentWs.id),
    { path: raRenamingItem.path, new_filename: newFilename },
    api.csrf
  );
  if (btn) btn.disabled = false;
  if (!res.ok) {
    setRaBanner(msg, errMsg(res.data, "Failed to rename asset."), "error");
    return;
  }
  const updated = res.data && res.data.data && res.data.data.asset;
  const wasSelected = raSelectedPath === raRenamingItem.path;
  closeRaRenameModal();
  toast(`Renamed to ${(updated && updated.filename) || newFilename}`, true);
  await loadWorkspaceRawAssets();
  if (wasSelected && updated && updated.path) {
    await selectRawAsset(updated.path);
  }
}

function openRaDeleteModal(item) {
  if (!item) return;
  raDeletingItem = item;
  const modal = $("modal-ra-delete");
  const desc = $("ra-delete-desc");
  if (desc) {
    desc.textContent = `Delete "${item.path}" (${raFormatBytes(item.size_bytes)}) permanently from disk?`;
  }
  if (modal) modal.hidden = false;
}

function closeRaDeleteModal() {
  raDeletingItem = null;
  const modal = $("modal-ra-delete");
  if (modal) modal.hidden = true;
}

async function confirmRaDelete() {
  if (!currentWs || !raDeletingItem) return;
  const target = raDeletingItem;
  const btn = $("btn-confirm-ra-delete");
  if (btn) btn.disabled = true;
  const res = await api.del(
    `${raAssetBaseUrl(currentWs.id)}?path=${encodeURIComponent(target.path)}`,
    api.csrf
  );
  if (btn) btn.disabled = false;
  closeRaDeleteModal();
  if (!res.ok) {
    toast(errMsg(res.data, "Failed to delete asset"), false);
    return;
  }
  if (raSelectedPath === target.path) {
    raSelectedPath = null;
    raResetViewer();
  }
  toast(`Deleted ${target.filename}`, true);
  await loadWorkspaceRawAssets();
}

function handleRawAssetsUpdatedSse(ev) {
  if (!currentWs || raDisabledReason || !ev || ev.workspace_id !== currentWs.id) return;
  if (activeWorkspaceTab === "raw-assets") {
    loadWorkspaceRawAssets();
  } else {
    raDirty = true;
  }
}

async function applyRaGitConfig(mode) {
  if (!currentWs || raDisabledReason) return;
  const label = mode === "git_lfs" ? ".gitattributes (Git LFS)" : ".gitignore";
  const btn = mode === "git_lfs" ? $("btn-ra-git-lfs") : $("btn-ra-gitignore");
  if (btn) btn.disabled = true;
  const res = await api.post(
    `${raAssetBaseUrl(currentWs.id)}/git-config`,
    { mode },
    api.csrf
  );
  if (btn) btn.disabled = Boolean(raDisabledReason);
  if (!res.ok) {
    toast(errMsg(res.data, `Failed to update ${label}`), false);
    return;
  }
  const d = (res.data && res.data.data) || {};
  const msg = d.changed
    ? `Updated ${d.file || label}${d.hint ? ` (${d.hint})` : ""}`
    : `${d.file || label} already up to date`;
  toast(msg, true);
  await loadWorkspaceRawAssets();
}

function bindRawAssets() {
  $("btn-refresh-raw-assets")?.addEventListener("click", () => loadWorkspaceRawAssets());
  $("btn-ra-gitignore")?.addEventListener("click", () => applyRaGitConfig("gitignore"));
  $("btn-ra-git-lfs")?.addEventListener("click", () => applyRaGitConfig("git_lfs"));

  $("btn-ra-focus-upload")?.addEventListener("click", () => {
    if (raDisabledReason) return;
    const fi = $("ra-file-input");
    if (fi) fi.click();
  });

  const dropzone = $("ra-dropzone");
  const fileInput = $("ra-file-input");
  if (fileInput) {
    fileInput.addEventListener("change", () => {
      const f = fileInput.files && fileInput.files[0];
      raHandleFilePicked(f || null);
    });
  }
  if (dropzone) {
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (raDisabledReason) return;
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("is-dragover");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      if (raDisabledReason) return;
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) raHandleFilePicked(f);
    });
  }

  $("ra-upload-category")?.addEventListener("change", () => {
    if (raSelectedFile) raHandleFilePicked(raSelectedFile);
  });
  $("btn-ra-upload")?.addEventListener("click", uploadSelectedRawAsset);

  for (const btn of document.querySelectorAll("[data-ra-cat]")) {
    btn.addEventListener("click", () => {
      raFilterCategory = btn.getAttribute("data-ra-cat") || "";
      raSyncCategoryPills();
      raRenderList();
    });
  }

  $("ra-search")?.addEventListener("input", (e) => {
    raSearchQuery = e.target.value || "";
    raRenderList();
  });

  $("btn-ra-copy-path")?.addEventListener("click", async () => {
    if (!raSelectedPath) return;
    try {
      await navigator.clipboard.writeText(raSelectedPath);
      toast(`Copied MCP path: ${raSelectedPath}`, true);
    } catch (err) {
      console.warn("[raw-assets] clipboard write failed", {
        error: err instanceof Error ? err.message : String(err),
      });
      toast("Clipboard unavailable", false);
    }
  });

  $("btn-ra-rename")?.addEventListener("click", () => {
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (item) openRaRenameModal(item);
  });

  $("btn-ra-delete")?.addEventListener("click", () => {
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (item) openRaDeleteModal(item);
  });

  $("btn-ra-svg-preview")?.addEventListener("click", () => {
    raSvgMode = "preview";
    syncRaSvgModeButtons();
  });
  $("btn-ra-svg-raw")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (!item || item.category !== "svgs") return;
    raSvgMode = "raw";
    syncRaSvgModeButtons();
    if (!raExtractState.text) {
      await loadRaTextSourceSlice(currentWs.id, item, "ra-svg-raw", "btn-ra-svg-more", raDetailSeq, false);
    }
  });
  $("btn-ra-svg-more")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (item) await loadRaTextSourceSlice(currentWs.id, item, "ra-svg-raw", "btn-ra-svg-more", raDetailSeq, true);
  });

  $("btn-ra-html-source")?.addEventListener("click", () => {
    raHtmlMode = "source";
    syncRaHtmlModeButtons();
  });
  $("btn-ra-html-sandbox")?.addEventListener("click", () => {
    if (!currentWs || !raSelectedPath) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (!item || item.category !== "html") return;
    raHtmlMode = "sandbox";
    const frame = $("ra-html-frame");
    if (frame && !frame.getAttribute("src")) {
      frame.src = raContentUrl(currentWs.id, item.path, false);
    }
    syncRaHtmlModeButtons();
  });
  $("btn-ra-html-more")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (item) await loadRaTextSourceSlice(currentWs.id, item, "ra-html-raw", "btn-ra-html-more", raDetailSeq, true);
  });

  $("btn-ra-extract-frame")?.addEventListener("click", raExtractVideoFrame);

  $("ra-raw-sheet-select")?.addEventListener("change", async (e) => {
    if (!currentWs || !raSelectedPath) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (!item) return;
    raExtractState.sheet = e.target.value || "";
    raExtractState.offset = 0;
    await showRaRawDocViewer(currentWs.id, item, ++raDetailSeq, false);
  });
  $("btn-ra-raw-prev")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath || raExtractState.page <= 1) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (!item) return;
    raExtractState.page -= 1;
    raExtractState.offset = 0;
    await showRaRawDocViewer(currentWs.id, item, ++raDetailSeq, false);
  });
  $("btn-ra-raw-next")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath) return;
    if (typeof raExtractState.totalPages === "number" && raExtractState.page >= raExtractState.totalPages) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (!item) return;
    raExtractState.page += 1;
    raExtractState.offset = 0;
    await showRaRawDocViewer(currentWs.id, item, ++raDetailSeq, false);
  });
  $("btn-ra-raw-more")?.addEventListener("click", async () => {
    if (!currentWs || !raSelectedPath || !raExtractState.truncated) return;
    const item = raItems.find((it) => it.path === raSelectedPath);
    if (item) await showRaRawDocViewer(currentWs.id, item, raDetailSeq, true);
  });

  $("btn-ra-glb-reset")?.addEventListener("click", () => {
    if (raGlbViewer) raGlbViewer.resetCamera();
  });
  $("ra-glb-grid")?.addEventListener("change", (e) => {
    if (raGlbViewer) raGlbViewer.setGridVisible(Boolean(e.target.checked));
  });
  $("ra-glb-autorotate")?.addEventListener("change", (e) => {
    if (raGlbViewer) raGlbViewer.setAutoRotate(Boolean(e.target.checked));
  });

  $("ra-rename-form")?.addEventListener("submit", submitRaRename);
  $("btn-close-ra-rename")?.addEventListener("click", closeRaRenameModal);
  $("btn-cancel-ra-rename")?.addEventListener("click", closeRaRenameModal);
  $("modal-ra-rename")?.addEventListener("click", (e) => {
    if (e.target === $("modal-ra-rename")) closeRaRenameModal();
  });

  $("btn-close-ra-delete")?.addEventListener("click", closeRaDeleteModal);
  $("btn-cancel-ra-delete")?.addEventListener("click", closeRaDeleteModal);
  $("btn-confirm-ra-delete")?.addEventListener("click", confirmRaDelete);
  $("modal-ra-delete")?.addEventListener("click", (e) => {
    if (e.target === $("modal-ra-delete")) closeRaDeleteModal();
  });
}
