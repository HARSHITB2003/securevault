// popup.js
import {
  deriveKey, encryptJSON, decryptJSON, randomBytes, toB64, fromB64,
  checkOrigin, originOf, generatePassword, strengthOf, checkPwned
} from "./crypto.js";

const STORAGE_KEY = "securevault";

// Held in memory only, for the lifetime of this popup.
// Closing the popup discards the key, so the vault re-locks. This is deliberate.
let vaultKey = null;
let vaultData = null;   // { entries: [...] }
let vaultMeta = null;   // { kdf, cipher }
let currentOrigin = null;

const $ = (id) => document.getElementById(id);
const show = (id) => {
  for (const v of document.querySelectorAll(".view")) v.classList.add("hidden");
  $(id).classList.remove("hidden");
};
const setMsg = (id, text, kind = "") => {
  const el = $(id);
  el.textContent = text;
  el.className = "msg " + kind;
};

// ---------- boot ----------
init();

async function init() {
  const tab = await activeTab();
  currentOrigin = tab ? originOf(tab.url) : null;
  $("site-badge").textContent = currentOrigin || "no page";

  const stored = await chrome.storage.local.get(STORAGE_KEY);
  if (!stored[STORAGE_KEY]) {
    show("view-create");
  } else {
    vaultMeta = stored[STORAGE_KEY];
    show("view-unlock");
    $("unlock-pw").focus();
  }
  wireEvents();
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

// ---------- create / unlock ----------
async function createVault() {
  const pw = $("create-pw").value;
  const pw2 = $("create-pw2").value;
  if (pw.length < 8) return setMsg("create-msg", "Use at least 8 characters.", "err");
  if (pw !== pw2) return setMsg("create-msg", "Passwords do not match.", "err");

  setMsg("create-msg", "Deriving key, this takes a moment...");
  const salt = randomBytes(16);
  const key = await deriveKey(pw, salt);
  const data = { entries: [] };
  const cipher = await encryptJSON(key, data);

  vaultMeta = {
    version: 1,
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: 310000, salt: toB64(salt) },
    cipher
  };
  await chrome.storage.local.set({ [STORAGE_KEY]: vaultMeta });

  vaultKey = key;
  vaultData = data;
  openMain();
}

async function unlockVault() {
  const pw = $("unlock-pw").value;
  if (!pw) return;
  setMsg("unlock-msg", "Unlocking...");
  try {
    const key = await deriveKey(pw, fromB64(vaultMeta.kdf.salt), vaultMeta.kdf.iterations);
    // If the password is wrong, AES-GCM authentication fails and this throws.
    vaultData = await decryptJSON(key, vaultMeta.cipher);
    vaultKey = key;
    setMsg("unlock-msg", "");
    openMain();
  } catch {
    setMsg("unlock-msg", "Wrong master password.", "err");
  }
}

async function persist() {
  vaultMeta.cipher = await encryptJSON(vaultKey, vaultData);
  await chrome.storage.local.set({ [STORAGE_KEY]: vaultMeta });
}

function lock() {
  vaultKey = null;
  vaultData = null;
  $("unlock-pw").value = "";
  show("view-unlock");
}

function openMain() {
  show("view-main");
  renderEntries();
}

// ---------- vault list ----------
function renderEntries() {
  const list = $("entry-list");
  list.innerHTML = "";

  if (!vaultData.entries.length) {
    list.innerHTML = '<p class="empty">No entries yet. Add one below.</p>';
    return;
  }

  for (const entry of vaultData.entries) {
    const verdict = checkOrigin(entry.origin, currentOrigin);

    const card = document.createElement("div");
    card.className = "entry";

    const origin = document.createElement("div");
    origin.className = "origin";
    origin.textContent = entry.origin;

    const user = document.createElement("div");
    user.className = "user";
    user.textContent = entry.username;

    const row = document.createElement("div");
    row.className = "row";

    const fillBtn = document.createElement("button");
    fillBtn.className = "ghost";
    fillBtn.textContent = verdict.allowed ? "Fill" : "Blocked";
    fillBtn.disabled = !verdict.allowed;
    fillBtn.addEventListener("click", () => fillEntry(entry));

    const copyBtn = document.createElement("button");
    copyBtn.className = "ghost";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(entry.password);
      copyBtn.textContent = "Copied";
      setTimeout(() => (copyBtn.textContent = "Copy"), 1200);
    });

    const delBtn = document.createElement("button");
    delBtn.className = "ghost";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      vaultData.entries = vaultData.entries.filter(e => e.id !== entry.id);
      await persist();
      renderEntries();
    });

    const status = document.createElement("div");
    status.className = "status " + (verdict.allowed ? "ok" : "no");
    status.textContent = verdict.allowed
      ? "Origin binding: " + verdict.reason
      : "Autofill refused: " + verdict.reason;

    row.append(fillBtn, copyBtn, delBtn);
    card.append(origin, user, row, status);
    list.append(card);
  }
}

// The security gate is re-checked here, immediately before release.
// The disabled button is only a UI cue, never the control itself.
async function fillEntry(entry) {
  const tab = await activeTab();
  const liveOrigin = tab ? originOf(tab.url) : null;
  const verdict = checkOrigin(entry.origin, liveOrigin);
  if (!verdict.allowed) {
    alert("Autofill refused.\n" + verdict.reason);
    return;
  }
  try {
    const res = await chrome.tabs.sendMessage(tab.id, {
      type: "SECUREVAULT_FILL",
      username: entry.username,
      password: entry.password
    });
    if (!res || !res.ok) alert("No login form found on this page.");
  } catch {
    alert("Could not reach the page. Reload it and try again.");
  }
}

async function addEntry() {
  const raw = $("add-origin").value.trim();
  const origin = originOf(raw);
  if (!origin) return setMsg("add-msg", "Enter a full origin, e.g. https://github.com", "err");

  const username = $("add-user").value.trim();
  const password = $("add-pass").value;
  if (!username || !password) return setMsg("add-msg", "Username and password required.", "err");

  vaultData.entries.push({
    id: crypto.randomUUID(),
    origin,
    username,
    password,
    created: new Date().toISOString()
  });
  await persist();

  $("add-origin").value = "";
  $("add-user").value = "";
  $("add-pass").value = "";
  setMsg("add-msg", "Saved and encrypted.", "ok");
  renderEntries();
}

// ---------- generator ----------
function doGenerate() {
  const pw = generatePassword(Number($("gen-len").value), {
    upper: $("opt-upper").checked,
    lower: $("opt-lower").checked,
    digits: $("opt-digits").checked,
    symbols: $("opt-symbols").checked
  });
  $("gen-out").textContent = pw;
  const s = strengthOf(pw);
  $("gen-meter").style.width = Math.min(100, (s.bits / 128) * 100) + "%";
  $("gen-strength").textContent = `Approx. ${s.bits} bits of entropy (${s.label}).`;
  setMsg("gen-msg", "");
}

async function doBreachCheck() {
  const pw = $("gen-out").textContent;
  if (!pw) return setMsg("gen-msg", "Generate a password first.", "err");
  setMsg("gen-msg", "Checking (only a 5-character hash prefix is sent)...");
  try {
    const count = await checkPwned(pw);
    if (count === 0) setMsg("gen-msg", "Not found in any known breach.", "ok");
    else setMsg("gen-msg", `Seen ${count.toLocaleString()} times in breaches. Do not use.`, "err");
  } catch (e) {
    setMsg("gen-msg", "Breach check failed: " + e.message, "err");
  }
}

// ---------- origin test panel ----------
function runOriginTest() {
  const verdict = checkOrigin($("ob-stored").value.trim(), $("ob-page").value.trim());
  const box = document.createElement("div");
  box.className = "status " + (verdict.allowed ? "ok" : "no");
  box.textContent = (verdict.allowed ? "ALLOWED: " : "REFUSED: ") + verdict.reason;
  $("ob-result").innerHTML = "";
  $("ob-result").append(box);
}

// ---------- wiring ----------
function wireEvents() {
  $("btn-create").addEventListener("click", createVault);
  $("btn-unlock").addEventListener("click", unlockVault);
  $("unlock-pw").addEventListener("keydown", e => { if (e.key === "Enter") unlockVault(); });
  $("create-pw2").addEventListener("keydown", e => { if (e.key === "Enter") createVault(); });

  $("btn-reset").addEventListener("click", async () => {
    if (!confirm("Delete the vault and all entries?")) return;
    await chrome.storage.local.remove(STORAGE_KEY);
    location.reload();
  });

  $("btn-lock").addEventListener("click", lock);
  $("btn-add").addEventListener("click", addEntry);
  $("btn-fillgen").addEventListener("click", () => {
    $("add-pass").value = generatePassword(20);
  });

  $("btn-gen").addEventListener("click", doGenerate);
  $("btn-breach").addEventListener("click", doBreachCheck);
  $("btn-copy").addEventListener("click", async () => {
    const pw = $("gen-out").textContent;
    if (pw) {
      await navigator.clipboard.writeText(pw);
      setMsg("gen-msg", "Copied to clipboard.", "ok");
    }
  });
  $("gen-len").addEventListener("input", () => {
    $("gen-len-val").textContent = $("gen-len").value;
  });

  $("btn-ob").addEventListener("click", runOriginTest);

  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => {
      for (const t of document.querySelectorAll(".tab")) t.classList.remove("active");
      tab.classList.add("active");
      for (const p of document.querySelectorAll(".tabpane")) p.classList.add("hidden");
      $("tab-" + tab.dataset.tab).classList.remove("hidden");
    });
  }
}
