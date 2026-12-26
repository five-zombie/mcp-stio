// Global Settings — Orphan Directories tab & 2-step permanent deletion confirmation modal.
// Strict CSP-safe DOM API only (createElement/textContent, zero inline styles, zero web storage).

let orphanPendingDelete = null;
let orphanDeleting = false;

function formatOrphanModified(ms) {
  const n = Number(ms) || 0;
  if (n <= 0) return "-";
  try {
    return new Date(n).toLocaleString();
  } catch (err) {
    console.warn("[orphan-dirs] failed to format modified_at_ms", { ms, err: String(err) });
    return "-";
  }
}

function renderOrphanDirs(data) {
  const listEl = $("orphan-dirs-list");
  const noticeEl = $("orphan-dirs-notice");
  if (!listEl) return;
  listEl.textContent = "";

  const configured = Boolean(data && data.trusted_roots_configured);
  const items = Array.isArray(data && data.items) ? data.items : [];

  if (noticeEl) {
    if (!configured) {
      noticeEl.hidden = false;
      noticeEl.textContent =
        "trusted_dir_projects is not configured. Configure trusted project roots to scan or delete orphan directories.";
    } else {
      noticeEl.hidden = true;
      noticeEl.textContent = "";
    }
  }

  if (!configured) {
    const empty = document.createElement("p");
    empty.className = "muted xs";
    empty.textContent = "Scanning is disabled until trusted_dir_projects is configured.";
    listEl.appendChild(empty);
    return;
  }

  if (items.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted xs";
    empty.textContent = "No orphan project directories found under trusted_dir_projects.";
    listEl.appendChild(empty);
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "docs-table-wrap";
  const table = document.createElement("table");
  table.className = "orphan-table";
  const thead = document.createElement("thead");
  const hrow = document.createElement("tr");
  for (const [label, cls] of [
    ["Directory", ""],
    ["Full Path", ""],
    ["Last Modified", "orphan-col-nowrap"],
    ["Action", "orphan-col-action"],
  ]) {
    const th = document.createElement("th");
    if (cls) th.className = cls;
    th.textContent = label;
    hrow.appendChild(th);
  }
  thead.appendChild(hrow);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const item of items) {
    const tr = document.createElement("tr");

    const tdName = document.createElement("td");
    tdName.className = "orphan-col-nowrap";
    const nameStrong = document.createElement("strong");
    nameStrong.textContent = item.name || "";
    tdName.appendChild(nameStrong);
    tr.appendChild(tdName);

    const tdPath = document.createElement("td");
    tdPath.className = "orphan-col-path";
    const pathCode = document.createElement("code");
    pathCode.className = "xs";
    pathCode.textContent = item.path || "";
    tdPath.appendChild(pathCode);
    tr.appendChild(tdPath);

    const tdMod = document.createElement("td");
    tdMod.className = "muted xs orphan-col-nowrap";
    tdMod.textContent = formatOrphanModified(item.modified_at_ms);
    tr.appendChild(tdMod);

    const tdAct = document.createElement("td");
    tdAct.className = "orphan-col-action";
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => openOrphanDeleteModal(item));
    tdAct.appendChild(delBtn);
    tr.appendChild(tdAct);

    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  listEl.appendChild(wrap);
}

async function loadOrphanDirs() {
  const listEl = $("orphan-dirs-list");
  if (listEl) {
    listEl.textContent = "";
    const loading = document.createElement("p");
    loading.className = "muted xs";
    loading.textContent = "Scanning trusted_dir_projects...";
    listEl.appendChild(loading);
  }
  const res = await api.get("/api/v1/workspaces/orphan-dirs");
  if (!res.ok) {
    toast(errMsg(res.data, "Failed to scan orphan directories"), false);
    if (listEl) {
      listEl.textContent = "";
      const errP = document.createElement("p");
      errP.className = "muted xs";
      errP.textContent = errMsg(res.data, "Failed to scan orphan directories");
      listEl.appendChild(errP);
    }
    return;
  }
  renderOrphanDirs((res.data && res.data.data) || {});
}

function setOrphanDeleteStep(step) {
  const s1 = $("orphan-del-step-1");
  const s2 = $("orphan-del-step-2");
  const msg = $("orphan-del-msg");
  if (s1) s1.hidden = step !== 1;
  if (s2) s2.hidden = step !== 2;
  if (msg) {
    msg.hidden = true;
    msg.textContent = "";
  }
}

function openOrphanDeleteModal(item) {
  orphanPendingDelete = item;
  const modal = $("modal-orphan-delete");
  const nameEl = $("orphan-del-name");
  const pathEl = $("orphan-del-path");
  const modEl = $("orphan-del-mod");
  const finalPathEl = $("orphan-del-final-path");
  const input = $("orphan-del-confirm-input");
  const nextBtn = $("btn-orphan-del-next");
  const ack = $("orphan-del-ack");
  const confirmBtn = $("btn-orphan-del-confirm");

  if (nameEl) nameEl.textContent = item.name || "";
  if (pathEl) pathEl.textContent = item.path || "";
  if (modEl) modEl.textContent = formatOrphanModified(item.modified_at_ms);
  if (finalPathEl) finalPathEl.textContent = item.path || "";
  if (input) input.value = "";
  if (nextBtn) nextBtn.disabled = true;
  if (ack) ack.checked = false;
  if (confirmBtn) confirmBtn.disabled = true;
  setOrphanDeleteStep(1);
  if (modal) modal.hidden = false;
  if (input) input.focus();
}

function closeOrphanDeleteModal() {
  if (orphanDeleting) return;
  const modal = $("modal-orphan-delete");
  if (modal) modal.hidden = true;
  orphanPendingDelete = null;
}

async function confirmOrphanDelete() {
  if (!orphanPendingDelete || orphanDeleting) return;
  const input = $("orphan-del-confirm-input");
  const ack = $("orphan-del-ack");
  const msg = $("orphan-del-msg");
  const confirmBtn = $("btn-orphan-del-confirm");
  const confirmName = input ? input.value.trim() : "";
  if (confirmName !== orphanPendingDelete.name || !(ack && ack.checked)) {
    return;
  }

  orphanDeleting = true;
  if (confirmBtn) confirmBtn.disabled = true;
  const res = await api.del("/api/v1/workspaces/orphan-dirs", api.csrf, {
    path: orphanPendingDelete.path,
    confirm_name: confirmName,
    acknowledged: true,
  });
  orphanDeleting = false;

  if (!res.ok) {
    if (msg) {
      msg.hidden = false;
      msg.textContent = errMsg(res.data, "Failed to delete orphan directory");
    }
    if (confirmBtn) confirmBtn.disabled = !(ack && ack.checked);
    return;
  }

  const deletedName = orphanPendingDelete.name;
  closeOrphanDeleteModal();
  toast(`Deleted orphan directory '${deletedName}'`, true);
  await loadOrphanDirs();
}

function initOrphanDirs() {
  $("btn-refresh-orphan-dirs")?.addEventListener("click", () => loadOrphanDirs());
  $("btn-close-orphan-del")?.addEventListener("click", () => closeOrphanDeleteModal());
  $("btn-cancel-orphan-del")?.addEventListener("click", () => closeOrphanDeleteModal());
  $("btn-orphan-del-back")?.addEventListener("click", () => setOrphanDeleteStep(1));

  $("orphan-del-confirm-input")?.addEventListener("input", () => {
    const input = $("orphan-del-confirm-input");
    const nextBtn = $("btn-orphan-del-next");
    if (!nextBtn || !orphanPendingDelete) return;
    nextBtn.disabled = (input ? input.value.trim() : "") !== orphanPendingDelete.name;
  });

  $("btn-orphan-del-next")?.addEventListener("click", () => {
    const input = $("orphan-del-confirm-input");
    if (!orphanPendingDelete || (input ? input.value.trim() : "") !== orphanPendingDelete.name) {
      return;
    }
    setOrphanDeleteStep(2);
    const ack = $("orphan-del-ack");
    const confirmBtn = $("btn-orphan-del-confirm");
    if (ack) ack.checked = false;
    if (confirmBtn) confirmBtn.disabled = true;
  });

  $("orphan-del-ack")?.addEventListener("change", () => {
    const ack = $("orphan-del-ack");
    const confirmBtn = $("btn-orphan-del-confirm");
    if (confirmBtn) confirmBtn.disabled = !(ack && ack.checked) || orphanDeleting;
  });

  $("btn-orphan-del-confirm")?.addEventListener("click", () => confirmOrphanDelete());
}
