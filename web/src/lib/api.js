import { $reactive } from "jq79";

export const store = $reactive({
  loading: true,
  setupMode: false,
  pendingSetupEmail: null,
  setupDefaults: {
    owner_email: "",
    smtp_host: "",
    smtp_port: 587,
    smtp_from: "",
    smtp_username: "",
    smtp_tls: "starttls",
  },
  user: null,
  // Running version and update-check result, from /api/admin/state.
  version: null,
  path: routePath(window.location.pathname),
  toasts: [],
  // Pending confirmation shown by the app-level confirm dialog (see confirmAction).
  confirm: null,
  // What the confirm dialog shows. Unlike `confirm`, it is not cleared when the
  // dialog settles, so the text stays put while the close transition runs.
  confirmView: { title: "", body: "", confirmLabel: "Confirm", tone: "danger" },
  // Pending "Confirm it's you" (see confirmIdentity), and the ways to answer it.
  identity: null,
  identityWays: [],
  openNewDeployModal: false,
  // True while the create-deploy dialog is shown over the current view.
  newDeployOverlay: false,
});

let nextToastId = 1;

export function notify(kind, text) {
  const id = nextToastId++;
  store.toasts = [...store.toasts, { id, kind, text }];
  window.setTimeout(() => dismissToast(id), kind === "err" ? 10000 : 5000);
}

export function dismissToast(id) {
  store.toasts = store.toasts.filter((t) => t.id !== id);
}

/**
 * Ask the user to confirm an action in the app-level confirm dialog.
 * Resolves to true only when the confirm button is pressed; Esc, the close
 * button, the backdrop or a swipe down resolve to false.
 */
export function confirmAction({ title, body = "", confirmLabel = "Delete", tone = "danger" }) {
  if (store.confirm) settleConfirm(false);
  return new Promise((resolve) => {
    store.confirm = { title, body, confirmLabel, tone, resolve };
    store.confirmView = { title, body, confirmLabel, tone };
    window.requestAnimationFrame(() => {
      const dlg = document.getElementById("confirm-dialog");
      if (dlg && !dlg.open) dlg.showModal();
    });
  });
}

export function settleConfirm(ok) {
  const pending = store.confirm;
  store.confirm = null;
  const dlg = document.getElementById("confirm-dialog");
  if (dlg && dlg.open) dlg.close();
  if (pending) pending.resolve(Boolean(ok));
}

/**
 * Ask the user to prove it is them, with a passkey or an emailed code, before a
 * sensitive change. Resolves to the single-use token of the confirmation, or to
 * null if they cancel.
 */
function confirmIdentity(ways) {
  if (store.identity) settleIdentity(null);
  return new Promise((resolve) => {
    store.identity = { resolve };
    store.identityWays = ways;
    window.requestAnimationFrame(() => {
      const dlg = document.getElementById("identity-dialog");
      if (dlg && !dlg.open) dlg.showModal();
    });
  });
}

export function settleIdentity(token) {
  const pending = store.identity;
  store.identity = null;
  const dlg = document.getElementById("identity-dialog");
  if (dlg && dlg.open) dlg.close();
  if (pending) pending.resolve(token);
}

/**
 * Internal route form used by `store.path`: no trailing slash ("/" stays "/"),
 * so views can compare against "/keys" or match /^\/deploys\/(\d+)$/.
 */
export function routePath(path) {
  const trimmed = String(path || "/").replace(/\/+$/, "");
  return trimmed || "/";
}

/**
 * Canonical page URL: every page ends with a slash ("/keys/",
 * "/deploys/7/"), which maps cleanly onto static hosting rewrites.
 * A query string or hash is kept as-is.
 */
export function pageUrl(to) {
  const target = String(to || "/");
  const cut = target.search(/[?#]/);
  const path = routePath(cut === -1 ? target : target.slice(0, cut));
  const suffix = cut === -1 ? "" : target.slice(cut);
  return (path === "/" ? "/" : `${path}/`) + suffix;
}

export function navigate(to, replace = false) {
  const url = pageUrl(to);
  const path = routePath(url.split(/[?#]/)[0]);
  if (path === store.path && url === window.location.pathname + window.location.search) return;
  if (replace) {
    window.history.replaceState({}, "", url);
  } else {
    window.history.pushState({}, "", url);
  }
  store.path = path;
  revealActiveTabs();
}

/**
 * Scrolls each horizontally overflowing sub navigation (mobile) so its active
 * tab is in view, centred where possible. Runs after the view has re-rendered.
 */
export function revealActiveTabs() {
  const reveal = () => {
    for (const nav of document.querySelectorAll(".subnav")) {
      const active = nav.querySelector("a.active, a[aria-current='page']");
      if (!active || nav.scrollWidth <= nav.clientWidth) continue;
      const a = active.getBoundingClientRect();
      const n = nav.getBoundingClientRect();
      const target = nav.scrollLeft + (a.left - n.left) - (nav.clientWidth - a.width) / 2;
      nav.scrollTo({ left: Math.max(0, target), behavior: "smooth" });
    }
  };
  // Two frames: the first lets the store change render, the second lays it out.
  window.requestAnimationFrame(() => window.requestAnimationFrame(reveal));
}

// Normalise the address bar to the canonical form (the server redirects too,
// but the Vite dev server does not).
{
  const { pathname, search, hash } = window.location;
  const canonical = pageUrl(pathname);
  if (canonical !== pathname) window.history.replaceState({}, "", canonical + search + hash);
}

window.addEventListener("popstate", () => {
  store.path = routePath(window.location.pathname);
  revealActiveTabs();
});

/**
 * A JSON request to the server. A change that must be confirmed asks for it and
 * is then sent again; one refused because the session's CSRF token changed (it
 * does on each confirmation, maybe in another tab) is retried with the new one.
 */
export async function apiRequest(url, options = {}) {
  try {
    return await sendRequest(url, options);
  } catch (err) {
    if (err.status !== 403 || !store.user) throw err;
    if (err.message === "invalid CSRF token") {
      const state = await sendRequest("/api/admin/state", { method: "GET" });
      if (!state.user || state.user.email !== store.user.email) throw err;
      if (state.user.csrf_token === store.user.csrf_token) throw err;
      store.user.csrf_token = state.user.csrf_token;
      return apiRequest(url, options);
    }
    if (!err.data?.confirm) throw err;
    const token = await confirmIdentity(err.data.confirm);
    if (!token) throw new Error("The change was not confirmed, so nothing was done.");
    return sendRequest(url, { ...options, headers: { ...options.headers, "X-Step-Up-Token": token } });
  }
}

async function sendRequest(url, options) {
  const headers = {
    Accept: "application/json",
    ...(options.headers || {}),
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (store.user?.csrf_token && options.method && options.method !== "GET") {
    headers["X-CSRF-Token"] = store.user.csrf_token;
  }

  const res = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const newCsrf = res.headers.get("X-CSRF-Token");
  if (newCsrf && store.user) store.user.csrf_token = newCsrf;

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function apiGet(url) {
  return apiRequest(url, { method: "GET" });
}

export function apiPost(url, body = {}) {
  return apiRequest(url, { method: "POST", body });
}

export async function refreshState() {
  store.loading = true;
  try {
    const data = await apiGet("/api/admin/state");
    store.setupMode = Boolean(data.setup_mode);
    store.pendingSetupEmail = data.pending_setup_email || null;
    if (data.setup_defaults) {
      store.setupDefaults = data.setup_defaults;
    }
    store.user = data.user || null;
    store.version = data.version || null;

    if (store.setupMode) {
      if (store.path !== "/setup") navigate("/setup/", true);
    } else if (!store.user) {
      if (store.path !== "/login") navigate("/login/", true);
    } else if (store.path === "/setup" || store.path === "/login") {
      navigate("/", true);
    }
  } catch (e) {
    notify("err", e.message || "Unable to reach deploymatic server.");
  } finally {
    store.loading = false;
  }
}

export async function logout() {
  try {
    await apiPost("/api/admin/auth/logout");
  } catch (e) {
    notify("err", e.message);
  }
  store.user = null;
  navigate("/login/", true);
}

// --- WebAuthn helpers -------------------------------------------------------

function b64urlToBuf(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Asks for a passkey between a ceremony's `startPath` and `finishPath`. */
async function passkeyCeremony(startPath, body, finishPath) {
  if (!window.PublicKeyCredential) {
    throw new Error("This browser does not support WebAuthn passkeys.");
  }
  const start = await apiPost(startPath, body);
  const pk = start.options.publicKey;
  pk.challenge = b64urlToBuf(pk.challenge);
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({
      ...c,
      id: b64urlToBuf(c.id),
    }));
  }
  const cred = await navigator.credentials.get({ publicKey: pk });
  if (!cred) throw new Error("Passkey authentication canceled.");

  const payload = {
    // Only updates have one; the rest is kept in a cookie.
    challenge_id: start.challenge_id,
    credential: {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bufToB64url(cred.response.authenticatorData),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        signature: bufToB64url(cred.response.signature),
        userHandle: cred.response.userHandle
          ? bufToB64url(cred.response.userHandle)
          : null,
      },
    },
  };
  return apiPost(finishPath, payload);
}

export async function loginWithPasskey(email) {
  await passkeyCeremony("/auth/passkey/start", { email }, "/auth/passkey/finish");
  await refreshState();
}

/** Owner only: asks GitHub for the latest release now. Returns the version info. */
export async function checkForUpdates() {
  store.version = await apiPost("/api/admin/update/check", {});
  return store.version;
}

/** Confirms a sensitive change with a passkey. Returns the token to make it with. */
export async function confirmWithPasskey() {
  const done = await passkeyCeremony("/api/admin/confirm/passkey/start", {}, "/api/admin/confirm/passkey/finish");
  return done.token;
}

/** Owner only: updates this server to `version`, confirmed with a passkey. */
export const updateServer = (version) =>
  passkeyCeremony("/api/admin/update/start", { version }, "/api/admin/update/finish");

/** Owner only: lets this server deploy into `namespace`, confirmed with a passkey. */
export const grantNamespace = (namespace) =>
  passkeyCeremony("/api/admin/cluster/grant/start", { namespace }, "/api/admin/cluster/grant/finish");

export async function registerPasskey(name) {
  if (!window.PublicKeyCredential) {
    throw new Error("This browser does not support WebAuthn passkeys.");
  }
  const start = await apiPost("/passkeys/register/start", {});
  const pk = start.options.publicKey;
  pk.challenge = b64urlToBuf(pk.challenge);
  pk.user.id = b64urlToBuf(pk.user.id);
  if (pk.excludeCredentials) {
    pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
      ...c,
      id: b64urlToBuf(c.id),
    }));
  }
  const cred = await navigator.credentials.create({ publicKey: pk });
  if (!cred) throw new Error("Passkey registration canceled.");

  const payload = {
    name: name || "Security key",
    credential: {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64url(cred.response.attestationObject),
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      },
    },
  };
  await apiPost("/passkeys/register/finish", payload);
}
