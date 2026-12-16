// Secure Chat page. Talks only to the local bridge (same origin).
// All crypto happens in Python; this page never sees keys, tokens or ciphertext
// plaintext. Every piece of text is inserted with textContent (no innerHTML).
"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

let state = null;           // last state from the bridge
let active = null;          // open conversation
let authMode = "login";
let passwordScreen = false;  // showing the change-password form
const unread = {};

// ---------------------------------------------------------------- bridge calls
async function api(path, body = {}) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Bridge": "1" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ error: "bad reply from bridge" }));
  if (!res.ok) throw new Error(data.error || `error ${res.status}`);
  return data;
}

function showMsg(id, text) {
  const e = $(id);
  e.textContent = text || "";
  e.classList.toggle("hidden", !text);
}

async function guarded(errId, fn, button) {
  showMsg(errId, "");
  if (button) button.disabled = true;
  try {
    return await fn();
  } catch (err) {
    showMsg(errId, err.message);
  } finally {
    if (button) button.disabled = false;
  }
}

// ---------------------------------------------------------------- rendering
function setScreen(name) {
  for (const s of ["connect", "auth", "chat", "password"]) {
    $(`screen-${s}`).classList.toggle("hidden", s !== name);
  }
}

function render() {
  if (!state) return;
  const connected = state.connected;
  const user = state.user;

  const conn = $("pill-conn");
  conn.textContent = connected ? `Encrypted · ${state.server.host}:${state.server.port}` : "Not connected";
  conn.classList.toggle("off", !connected);
  const pu = $("pill-user");
  pu.textContent = user ? user.username : "";
  pu.className = user ? "pill user" : "pill user hidden";
  $("btn-logout").classList.toggle("hidden", !user);
  $("btn-password").classList.toggle("hidden", !user);
  if (!user) passwordScreen = false;
  $("btn-disconnect").classList.toggle("hidden", !connected);

  if (!connected) {
    setScreen("connect");
    if (!$("in-host").value) $("in-host").value = state.defaults.host;
    if (!$("in-port").value) $("in-port").value = state.defaults.port;
    refreshPinnedHint();
  } else if (!user) {
    setScreen("auth");
    renderServerCard();
  } else if (passwordScreen) {
    setScreen("password");
  } else {
    setScreen("chat");
    renderContacts();
    renderConversation();
  }
  renderSecurity();
}

function renderServerCard() {
  const s = state.server;
  $("auth-fp").textContent = s.fingerprint;
  const badge = $("auth-pin-badge");
  if (s.pin_status === "pinned") {
    badge.textContent = "Pinned · matches";
    badge.className = "badge ok";
    $("auth-pin-text").textContent = "This server presented the key you pinned earlier.";
    $("btn-pin").classList.add("hidden");
  } else {
    badge.textContent = "Not pinned";
    badge.className = "badge warn";
    $("auth-pin-text").textContent =
      "First time seeing this key (trust on first use). Compare it with the fingerprint the server printed at startup, then pin it so a different key is refused next time.";
    $("btn-pin").classList.remove("hidden");
  }
}

function renderContacts() {
  const list = $("contact-list");
  list.replaceChildren();
  for (const name of state.contacts) {
    const li = el("li");
    const b = el("button");
    b.type = "button";
    b.append(el("span", "", name));
    if (unread[name]) b.append(el("span", "unread", String(unread[name])));
    if (name === active) b.classList.add("active");
    b.addEventListener("click", () => openConversation(name));
    li.append(b);
    list.append(li);
  }
  $("no-contacts").classList.toggle("hidden", state.contacts.length > 0);
}

const BADGES = {
  verified: ["Verified signature", "ok"],
  signed: ["Signed by you", "plain"],
  invalid: ["Invalid signature!", "danger"],
  replayed: ["Replayed message!", "danger"],
  stale: ["Signature too old!", "danger"],
  unsigned: ["Unsigned", "warn"],
  "no-key": ["Signed · sender key unknown", "warn"],
  "key-changed": ["Sender's key changed!", "danger"],
};

function messageNode(m) {
  const wrap = el("div", m.outgoing ? "msg mine" : "msg");
  wrap.append(el("div", "bubble", m.body));
  const meta = el("div", "meta");
  const t = new Date((m.sent_at || 0) * 1000);
  meta.append(el("span", "", t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })));
  const [label, cls] = BADGES[m.signature] || ["", "plain"];
  if (label) {
    const b = el("span", `badge ${cls}`, label);
    if (m.sender_fingerprint) b.title = `Sender key ${m.sender_fingerprint}`;
    meta.append(b);
  }
  wrap.append(meta);
  return wrap;
}

function renderConversation() {
  const box = $("messages");
  const has = active && state.contacts.includes(active);
  $("in-body").disabled = !has;
  $("btn-send").disabled = !has;
  $("conv-title").textContent = has ? active : "Pick a contact";
  $("conv-sub").textContent = has ? "end-to-end signed · AES-GCM in transit" : "";
  box.replaceChildren();
  if (!has) {
    box.append(el("p", "empty", "Choose a contact on the left, or add one by username."));
    return;
  }
  const msgs = state.conversations[active] || [];
  if (!msgs.length) box.append(el("p", "empty", `No messages with ${active} yet. Say hi.`));
  for (const m of msgs) box.append(messageNode(m));
  box.scrollTop = box.scrollHeight;
}

function openConversation(name) {
  active = name;
  delete unread[name];
  showMsg("err-chat", "");
  renderContacts();
  renderConversation();
  $("in-body").focus();
}

function frameNode(f) {
  const box = el("div", "frame");
  const time = new Date(f.at * 1000).toLocaleTimeString();
  box.append(el("div", "kind", `#${f.counter} · ${f.kind} · ${time}`));
  box.append(el("div", "sizes",
    `${f.plaintext_bytes} B JSON → ${f.ciphertext_bytes} B on the wire (+${f.overhead_bytes} B counter, nonce, tag)`));
  const bar = el("div", "bar");
  const parts = [8, 28, f.ciphertext_bytes - f.overhead_bytes];   // counter, nonce+tag, ciphertext
  for (const p of parts) {
    const s = el("span");
    s.style.flex = String(Math.max(p, 1));
    bar.append(s);
  }
  box.append(bar);
  box.append(el("div", "legend", "counter (8) · nonce + GCM tag (28) · ciphertext"));
  box.append(el("div", "hex", f.hex_preview + " …"));
  return box;
}

function setFact(id, text, cls) {
  const e = $(id);
  e.textContent = text;
  e.classList.remove("on", "warn-t", "bad-t");
  if (cls) e.classList.add(cls);
}

function renderSecurity() {
  const sec = state.security;
  const s = state.server;
  if (s) {
    setFact("sec-handshake", `done · ${sec.protocol}`, "on");
    setFact("sec-fp", s.fingerprint);
    setFact("sec-pin", s.pin_status === "pinned" ? "pinned, key matches" : "not pinned (trust on first use)",
      s.pin_status === "pinned" ? "on" : "warn-t");
    setFact("sec-session", `${sec.frame_cipher} · active`, "on");
    setFact("sec-frames", `${sec.frames_sent} sent · ${sec.frames_received} received (${sec.replay_protection})`);
  } else {
    setFact("sec-handshake", "not started");
    setFact("sec-fp", "-");
    setFact("sec-pin", "-");
    setFact("sec-session", "no session");
    setFact("sec-frames", "-");
  }
  const u = state.user;
  setFact("sec-token", u ? sec.token_location : "-", u ? "on" : "");
  if (u && u.signing && u.signing.enabled) setFact("sec-sign", `RSA-PSS · ${u.signing.fingerprint}`, "on");
  else if (u && u.signing) setFact("sec-sign", `off: ${u.signing.reason || "unavailable"}`, "warn-t");
  else setFact("sec-sign", "-");

  for (const [key, id] of [["last_sent", "sec-last-sent"], ["last_received", "sec-last-recv"]]) {
    const box = $(id);
    box.replaceChildren(sec[key] ? frameNode(sec[key]) : document.createTextNode("none yet"));
    box.className = sec[key] ? "" : "frame muted small";
  }

  const log = $("sec-log");
  log.replaceChildren();
  for (const entry of state.log) log.append(logNode(entry));
}

function logNode(entry) {
  const li = el("li", entry.kind);
  li.append(el("time", "", new Date(entry.t * 1000).toLocaleTimeString()));
  li.append(document.createTextNode(entry.text));
  return li;
}

// ---------------------------------------------------------------- live events
function listen() {
  const es = new EventSource("/api/events");
  es.addEventListener("state", (e) => {
    state = JSON.parse(e.data);
    if (active && !state.contacts.includes(active)) active = null;
    render();
  });
  es.addEventListener("security", (e) => {
    if (!state) return;
    state.security = JSON.parse(e.data);
    renderSecurity();
  });
  es.addEventListener("log", (e) => {
    if (!state) return;
    const entry = JSON.parse(e.data);
    state.log.push(entry);
    state.log = state.log.slice(-60);
    $("sec-log").append(logNode(entry));
  });
  es.addEventListener("message", (e) => {
    if (!state || !state.user) return;
    const m = JSON.parse(e.data);
    const other = m.outgoing ? m.to : m.from;
    if (!state.contacts.includes(other)) state.contacts.push(other);
    const conv = (state.conversations[other] = state.conversations[other] || []);
    if (m.id != null && conv.some((x) => x.id === m.id && x.outgoing === m.outgoing)) return;
    conv.push(m);
    if (!active && !m.outgoing) active = other;
    if (other !== active) unread[other] = (unread[other] || 0) + 1;
    renderContacts();
    if (other === active) renderConversation();
  });
  es.onerror = () => {
    $("pill-conn").textContent = "Bridge offline, retrying…";
    $("pill-conn").classList.add("off");
  };
}

// ---------------------------------------------------------------- forms
async function refreshPinnedHint() {
  const host = $("in-host").value, port = $("in-port").value;
  try {
    const { fingerprint } = await api("/api/pinned", { host, port });
    const hint = $("pinned-hint");
    hint.textContent = fingerprint ? `Pinned key for this server: ${fingerprint}` : "";
    hint.classList.toggle("hidden", !fingerprint);
    $("btn-forget").classList.toggle("hidden", !fingerprint);
  } catch { /* ignore */ }
}

function setAuthMode(mode) {
  authMode = mode;
  $("tab-login").classList.toggle("active", mode === "login");
  $("tab-register").classList.toggle("active", mode === "register");
  $("btn-auth").textContent = mode === "login" ? "Log in" : "Create account";
  $("in-pass").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("policy").classList.toggle("hidden", mode !== "register");
  showMsg("err-auth", "");
  showMsg("ok-auth", "");
  checkPolicy();
}

let policyTimer = null;
function checkPolicy() {
  if (authMode !== "register") return;
  clearTimeout(policyTimer);
  policyTimer = setTimeout(async () => {
    const password = $("in-pass").value;
    const list = $("policy");
    list.replaceChildren();
    if (!password) {
      list.append(el("li", "", "At least 15 characters. A few random words work well."));
      return;
    }
    try {
      const { problems } = await api("/api/password-check",
        { username: $("in-user").value, password });
      if (!problems.length) list.append(el("li", "good", "✓ Meets the password policy"));
      for (const p of problems) list.append(el("li", "bad", `✗ Password ${p}`));
    } catch { /* ignore */ }
  }, 200);
}

let newPolicyTimer = null;
function checkNewPolicy() {
  clearTimeout(newPolicyTimer);
  newPolicyTimer = setTimeout(async () => {
    const password = $("in-new-pass").value;
    const list = $("policy-new");
    list.replaceChildren();
    if (!password) {
      list.append(el("li", "", "At least 15 characters. A few random words work well."));
      return;
    }
    try {
      const username = state && state.user ? state.user.username : "";
      const { problems } = await api("/api/password-check", { username, password });
      if (!problems.length) list.append(el("li", "good", "✓ Meets the password policy"));
      for (const p of problems) list.append(el("li", "bad", `✗ Password ${p}`));
    } catch { /* ignore */ }
  }, 200);
}

function showPasswordScreen(show) {
  passwordScreen = show;
  showMsg("err-password", "");
  showMsg("ok-password", "");
  $("in-old-pass").value = "";
  $("in-new-pass").value = "";
  checkNewPolicy();
  render();
}

function wire() {
  $("form-connect").addEventListener("submit", (e) => {
    e.preventDefault();
    guarded("err-connect", async () => {
      state = await api("/api/connect", { host: $("in-host").value, port: $("in-port").value });
      render();
    }, e.submitter);
  });
  $("in-host").addEventListener("change", refreshPinnedHint);
  $("in-port").addEventListener("change", refreshPinnedHint);
  $("btn-forget").addEventListener("click", () => guarded("err-connect", async () => {
    state = await api("/api/forget-pin", { host: $("in-host").value, port: $("in-port").value });
    render();
  }));
  $("btn-pin").addEventListener("click", (e) => guarded("err-auth", async () => {
    state = await api("/api/pin");
    render();
  }, e.currentTarget));
  $("btn-disconnect").addEventListener("click", () => guarded("err-connect", async () => {
    state = await api("/api/disconnect");
    active = null;
    render();
  }));
  $("btn-logout").addEventListener("click", () => guarded("err-chat", async () => {
    state = await api("/api/logout");
    active = null;
    render();
  }));

  $("btn-password").addEventListener("click", () => showPasswordScreen(true));
  $("btn-password-back").addEventListener("click", () => showPasswordScreen(false));
  $("in-new-pass").addEventListener("input", checkNewPolicy);
  $("form-password").addEventListener("submit", (e) => {
    e.preventDefault();
    const body = { old_password: $("in-old-pass").value, new_password: $("in-new-pass").value };
    guarded("err-password", async () => {
      showMsg("ok-password", "");
      state = await api("/api/change-password", body);
      $("in-old-pass").value = "";
      $("in-new-pass").value = "";
      render();
      showMsg("ok-password", "Password changed. Use the new password from now on.");
    }, e.submitter);
  });

  $("tab-login").addEventListener("click", () => setAuthMode("login"));
  $("tab-register").addEventListener("click", () => setAuthMode("register"));
  $("in-pass").addEventListener("input", checkPolicy);
  $("in-user").addEventListener("input", checkPolicy);
  $("form-auth").addEventListener("submit", (e) => {
    e.preventDefault();
    const creds = { username: $("in-user").value, password: $("in-pass").value };
    guarded("err-auth", async () => {
      showMsg("ok-auth", "");
      if (authMode === "register") {
        await api("/api/register", creds);
        setAuthMode("login");
        showMsg("ok-auth", "Account created. Log in with the same details.");
        return;
      }
      state = await api("/api/login", creds);
      $("in-pass").value = "";
      render();
    }, e.submitter);
  });

  $("form-contact").addEventListener("submit", (e) => {
    e.preventDefault();
    const name = $("in-contact").value.trim();
    guarded("err-chat", async () => {
      state = await api("/api/contacts", { name });
      $("in-contact").value = "";
      openConversation(name);
    });
  });
  $("form-send").addEventListener("submit", (e) => {
    e.preventDefault();
    const body = $("in-body").value;
    if (!body.trim() || !active) return;
    guarded("err-chat", async () => {
      await api("/api/send", { to: active, body });
      $("in-body").value = "";
      $("in-body").focus();
    }, $("btn-send"));
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  wire();
  setAuthMode("login");
  const res = await fetch("/api/state");
  state = await res.json();
  render();
  listen();
});
