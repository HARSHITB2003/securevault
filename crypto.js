// crypto.js
// All cryptography uses the browser's native Web Crypto API.
// No custom or hand-rolled algorithms are implemented here.

const PBKDF2_ITERATIONS = 310000; // OWASP guidance for PBKDF2-HMAC-SHA256
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- base64 helpers ----------
export function toB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromB64(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

// ---------- key derivation ----------
// Master password -> AES-256-GCM key, via PBKDF2 with a per-vault salt.
export async function deriveKey(masterPassword, salt, iterations = PBKDF2_ITERATIONS) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,                       // not extractable: the key cannot be read out
    ["encrypt", "decrypt"]
  );
}

// ---------- vault encryption ----------
export async function encryptJSON(key, obj) {
  const iv = randomBytes(12); // 96-bit IV, fresh for every write
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(JSON.stringify(obj))
  );
  return { iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

export async function decryptJSON(key, cipher) {
  // Throws if the key is wrong or the ciphertext was tampered with (GCM auth tag).
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64(cipher.iv) },
    key,
    fromB64(cipher.ct)
  );
  return JSON.parse(dec.decode(plain));
}

// ---------- STRICT ORIGIN BINDING ----------
// This is the core security control of the project.
// A credential is only ever released when the page origin is an EXACT match:
// same scheme, same host (byte for byte), same port.
// No suffix matching, no "contains", no ignoring the scheme.
export function checkOrigin(storedOrigin, currentOrigin) {
  if (!currentOrigin) {
    return { allowed: false, reason: "No page origin available" };
  }

  let stored, current;
  try {
    stored = new URL(storedOrigin);
    current = new URL(currentOrigin);
  } catch {
    return { allowed: false, reason: "Malformed origin" };
  }

  if (stored.protocol !== current.protocol) {
    return {
      allowed: false,
      reason: `Scheme mismatch (stored ${stored.protocol} vs page ${current.protocol})`
    };
  }

  // Exact hostname comparison. Punycode lookalikes such as
  // xn--gthub-tdd.com never equal github.com, so they are refused here.
  if (stored.hostname !== current.hostname) {
    return {
      allowed: false,
      reason: `Host mismatch (stored ${stored.hostname} vs page ${current.hostname})`
    };
  }

  if (stored.port !== current.port) {
    return { allowed: false, reason: "Port mismatch" };
  }

  if (current.protocol !== "https:") {
    return { allowed: false, reason: "Refusing to fill over an insecure connection" };
  }

  return { allowed: true, reason: "Exact origin match" };
}

// Normalise any URL down to scheme://host[:port]
export function originOf(urlString) {
  try {
    return new URL(urlString).origin;
  } catch {
    return null;
  }
}

// ---------- password generation ----------
const SETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?"
};

export function generatePassword(length = 20, opts = {}) {
  const { lower = true, upper = true, digits = true, symbols = true } = opts;
  let pool = "";
  if (lower) pool += SETS.lower;
  if (upper) pool += SETS.upper;
  if (digits) pool += SETS.digits;
  if (symbols) pool += SETS.symbols;
  if (!pool) pool = SETS.lower;

  // Rejection sampling so every character is uniformly distributed.
  const out = [];
  const max = 256 - (256 % pool.length);
  while (out.length < length) {
    for (const byte of randomBytes(length)) {
      if (byte < max) {
        out.push(pool[byte % pool.length]);
        if (out.length === length) break;
      }
    }
  }
  return out.join("");
}

// Rough strength signal for the UI (not a security guarantee).
export function strengthOf(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 23;
  const bits = pw.length * (pool ? Math.log2(pool) : 0);
  let label = "weak";
  if (bits >= 100) label = "very strong";
  else if (bits >= 70) label = "strong";
  else if (bits >= 45) label = "fair";
  return { bits: Math.round(bits), label };
}

// ---------- HIBP breach check (k-anonymity) ----------
// The password never leaves the device. Only the first five characters
// of its SHA-1 hash are sent; suffixes are compared locally.
export async function sha1Hex(text) {
  const buf = await crypto.subtle.digest("SHA-1", enc.encode(text));
  return [...new Uint8Array(buf)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

export async function checkPwned(password) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!res.ok) throw new Error(`HIBP request failed (${res.status})`);
  const body = await res.text();

  for (const line of body.split("\n")) {
    const [suf, count] = line.trim().split(":");
    if (suf === suffix) return parseInt(count, 10);
  }
  return 0;
}
