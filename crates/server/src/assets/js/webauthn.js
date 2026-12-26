// WebAuthn / Passkey browser helper for Global Settings enrollment and login 2FA.
// Strict CSP-safe DOM API only (createElement/textContent, zero inline styles, zero web storage).

function b64urlToBytes(b64url) {
  const padded = String(b64url || "")
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(String(b64url || "").length / 4) * 4, "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function formatWebauthnTs(ms) {
  const n = Number(ms) || 0;
  if (n <= 0) return "Never";
  try {
    return new Date(n).toLocaleString();
  } catch (err) {
    console.warn("[webauthn] failed to format timestamp", { ms, err: String(err) });
    return "-";
  }
}

function webauthnAvailableInBrowser() {
  return Boolean(window.PublicKeyCredential && navigator.credentials);
}

function formatWebauthnError(err, mode) {
  const name = err && err.name ? String(err.name) : "";
  if (name === "NotAllowedError") {
    return mode === "register"
      ? "Passkey registration was cancelled, timed out, or blocked by the browser."
      : "Passkey verification was cancelled, timed out, or no matching passkey is available on this device.";
  }
  if (name === "AbortError") {
    return mode === "register"
      ? "Passkey registration was aborted. Please try again."
      : "Passkey verification was aborted. Please try again.";
  }
  if (name === "InvalidStateError") {
    return mode === "register"
      ? "This passkey is already registered for this account."
      : "The selected passkey is not valid for this account.";
  }
  return String(err && err.message ? err.message : err);
}

function renderWebauthnList(items) {
  const listEl = $("webauthn-list");
  if (!listEl) return;
  listEl.textContent = "";
  if (!Array.isArray(items) || items.length === 0) {
    const li = document.createElement("li");
    li.className = "muted xs";
    li.textContent = "No passkeys registered yet.";
    listEl.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.className = "item-row";

    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = item.label || "Passkey";
    info.appendChild(title);

    const meta = document.createElement("div");
    meta.className = "muted xs";
    meta.textContent = `RP: ${item.rp_id || "-"} · Added: ${formatWebauthnTs(item.created_at)} · Last used: ${formatWebauthnTs(item.last_used_at)}`;
    info.appendChild(meta);
    li.appendChild(info);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-soft btn-sm";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const res = await api.del(
        `/api/v1/account/webauthn/${encodeURIComponent(item.id)}`,
        api.csrf
      );
      if (!res.ok) {
        toast(errMsg(res.data, "Failed to remove passkey"), false);
        return;
      }
      toast("Passkey removed", true);
      await refreshWebauthnList();
    });
    li.appendChild(delBtn);
    listEl.appendChild(li);
  }
}

async function refreshWebauthnList() {
  const listEl = $("webauthn-list");
  if (!listEl) return;
  const res = await api.get("/api/v1/account/webauthn");
  if (!res.ok) {
    return;
  }
  renderWebauthnList((res.data && res.data.data && res.data.data.items) || []);
}

function serializeRegistrationCredential(cred) {
  const resp = cred.response;
  const out = {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bytesToB64url(resp.attestationObject),
      clientDataJSON: bytesToB64url(resp.clientDataJSON),
    },
    extensions: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
  };
  if (typeof resp.getTransports === "function") {
    out.response.transports = resp.getTransports();
  }
  return out;
}

function serializeAuthenticationCredential(cred) {
  const resp = cred.response;
  const out = {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bytesToB64url(resp.authenticatorData),
      clientDataJSON: bytesToB64url(resp.clientDataJSON),
      signature: bytesToB64url(resp.signature),
    },
    extensions: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
  };
  if (resp.userHandle) {
    out.response.userHandle = bytesToB64url(resp.userHandle);
  }
  return out;
}

async function registerPasskey(e) {
  e.preventDefault();
  const f = e.target;
  const msgEl = $("webauthn-msg");
  const btn = $("webauthn-register-btn");
  if (msgEl) {
    msgEl.hidden = true;
    msgEl.textContent = "";
  }
  if (!webauthnAvailableInBrowser()) {
    if (msgEl) {
      msgEl.hidden = false;
      msgEl.textContent = "WebAuthn is not supported in this browser or context (requires HTTPS or http://localhost).";
    }
    return;
  }

  const label = f.label ? f.label.value.trim() : "";
  if (btn) btn.disabled = true;
  try {
    const startRes = await api.post("/api/v1/account/webauthn/register/start", { label }, api.csrf);
    if (!startRes.ok) {
      throw new Error(errMsg(startRes.data, "Failed to start passkey registration"));
    }
    const { state_id, options } = (startRes.data && startRes.data.data) || {};
    const pub = Object.assign({}, options.publicKey);
    pub.challenge = b64urlToBytes(pub.challenge);
    pub.user = Object.assign({}, pub.user, { id: b64urlToBytes(pub.user.id) });
    if (Array.isArray(pub.excludeCredentials)) {
      pub.excludeCredentials = pub.excludeCredentials.map((c) =>
        Object.assign({}, c, { id: b64urlToBytes(c.id) })
      );
    }

    const cred = await navigator.credentials.create({ publicKey: pub });
    if (!cred) throw new Error("Passkey creation was cancelled");

    const finishRes = await api.post(
      "/api/v1/account/webauthn/register/finish",
      { state_id, credential: serializeRegistrationCredential(cred) },
      api.csrf
    );
    if (!finishRes.ok) {
      throw new Error(errMsg(finishRes.data, "Passkey verification failed"));
    }
    f.reset();
    toast("Passkey registered successfully", true);
    await refreshWebauthnList();
  } catch (err) {
    const text = formatWebauthnError(err, "register");
    if (msgEl) {
      msgEl.hidden = false;
      msgEl.textContent = text;
    } else {
      toast(text, false);
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

// Ephemeral in-memory credentials held only during MFA step 2 (never persisted to web storage).
let pendingLoginCreds = null;

function setAuthButtonBusy(btn, busy, busyLabel) {
  if (!btn) return;
  const labelEl = btn.querySelector("span:last-child");
  if (busy) {
    if (labelEl && btn.dataset.origLabel === undefined) {
      btn.dataset.origLabel = labelEl.textContent || "";
    }
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.setAttribute("aria-busy", "true");
    if (labelEl && busyLabel) labelEl.textContent = busyLabel;
  } else {
    btn.disabled = false;
    btn.classList.remove("is-loading");
    btn.removeAttribute("aria-busy");
    if (labelEl && btn.dataset.origLabel !== undefined) {
      labelEl.textContent = btn.dataset.origLabel;
      delete btn.dataset.origLabel;
    }
  }
}

function clearPendingLoginCreds() {
  if (pendingLoginCreds) {
    pendingLoginCreds.username = "";
    pendingLoginCreds.password = "";
    pendingLoginCreds = null;
  }
}

function showLoginMfaCard(username, password) {
  pendingLoginCreds = { username, password };
  const loginCard = $("login-card");
  const mfaCard = $("login-mfa-card");
  const loginForm = $("login-form");
  const mfaForm = $("login-mfa-form");
  const loginMsg = $("login-msg");
  const mfaMsg = $("login-mfa-msg");
  if (loginForm) loginForm.reset();
  if (mfaForm) mfaForm.reset();
  if (loginMsg) loginMsg.textContent = "";
  if (mfaMsg) mfaMsg.textContent = "";
  if (loginCard) loginCard.hidden = true;
  if (mfaCard) mfaCard.hidden = false;
  mfaForm?.otp?.focus();
}

function resetLoginFlow() {
  clearPendingLoginCreds();
  const loginCard = $("login-card");
  const mfaCard = $("login-mfa-card");
  const loginForm = $("login-form");
  const mfaForm = $("login-mfa-form");
  const loginMsg = $("login-msg");
  const mfaMsg = $("login-mfa-msg");
  if (loginForm) loginForm.reset();
  if (mfaForm) mfaForm.reset();
  if (loginMsg) loginMsg.textContent = "";
  if (mfaMsg) mfaMsg.textContent = "";
  if (mfaCard) mfaCard.hidden = true;
  if (loginCard) loginCard.hidden = false;
}

async function loginWithPasskey() {
  const mfaForm = $("login-mfa-form");
  const submitBtn = mfaForm?.querySelector('button[type="submit"]');
  const msgEl = $("login-mfa-msg");
  const btn = $("login-webauthn-btn");
  if (!pendingLoginCreds || !pendingLoginCreds.username || !pendingLoginCreds.password) {
    resetLoginFlow();
    const loginMsg = $("login-msg");
    if (loginMsg) loginMsg.textContent = "Enter your username and password first.";
    return;
  }
  if (msgEl) msgEl.textContent = "";
  if (!webauthnAvailableInBrowser()) {
    if (msgEl) msgEl.textContent = "WebAuthn is not available in this browser context.";
    return;
  }
  setAuthButtonBusy(btn, true, "Waiting for passkey…");
  if (submitBtn) submitBtn.disabled = true;
  try {
    const startRes = await api.post("/api/v1/auth/webauthn/login/start", {
      username: pendingLoginCreds.username,
      password: pendingLoginCreds.password,
    });
    if (!startRes.ok) {
      if (startRes.data?.error?.code === "invalid_credentials") {
        resetLoginFlow();
        const loginMsg = $("login-msg");
        if (loginMsg) loginMsg.textContent = errMsg(startRes.data, "Invalid username or password.");
        return;
      }
      throw new Error(errMsg(startRes.data, "Failed to start passkey verification"));
    }
    const { state_id, options } = (startRes.data && startRes.data.data) || {};
    const pub = Object.assign({}, options.publicKey);
    pub.challenge = b64urlToBytes(pub.challenge);
    if (Array.isArray(pub.allowCredentials)) {
      pub.allowCredentials = pub.allowCredentials.map((c) =>
        Object.assign({}, c, { id: b64urlToBytes(c.id) })
      );
    }

    const cred = await navigator.credentials.get({ publicKey: pub });
    if (!cred) throw new Error("Passkey verification was cancelled");

    const finishRes = await api.post("/api/v1/auth/webauthn/login/finish", {
      state_id,
      credential: serializeAuthenticationCredential(cred),
      remember_mfa: Boolean(mfaForm && mfaForm.remember_mfa && mfaForm.remember_mfa.checked),
    });
    if (!finishRes.ok) {
      throw new Error(errMsg(finishRes.data, "Passkey verification failed"));
    }
    resetLoginFlow();
    await loadDashboard();
  } catch (err) {
    if (msgEl) msgEl.textContent = formatWebauthnError(err, "login");
  } finally {
    setAuthButtonBusy(btn, false);
    if (submitBtn) submitBtn.disabled = false;
  }
}

function initWebauthn() {
  $("webauthn-register-form")?.addEventListener("submit", registerPasskey);
  $("login-webauthn-btn")?.addEventListener("click", loginWithPasskey);
  $("login-mfa-back-btn")?.addEventListener("click", () => {
    resetLoginFlow();
    $("login-form")?.username?.focus();
  });
}
