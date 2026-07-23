# SecureVault — COMP702 Prototype

A phishing-resistant password manager as a Chrome Manifest V3 extension.
Harshit Baldota (201951556) — supervised by Dr Wanpeng Li.

This is an early functional prototype (a spike), not the final implementation.
Its purpose is to prove the security core and the origin-binding rule work
before building the full system.

---

## Load it in Chrome (2 minutes)

1. Open Chrome and go to `chrome://extensions`
2. Turn on **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select this `securevault-prototype` folder
5. Pin the SecureVault icon from the puzzle-piece menu in the toolbar

No build step, no npm install. It runs as-is.

---

## What works right now

| Feature | Status |
|---|---|
| Encrypted vault (AES-256-GCM) | Working |
| Master password unlock (PBKDF2-HMAC-SHA256, 310,000 iterations) | Working |
| Password generator with entropy meter | Working |
| Strict origin binding on autofill | Working |
| Autofill into real login forms | Working on standard forms |
| Breach check (HIBP k-anonymity) | Working |
| Cross-device sync | Not started |
| Auto-submit (auto-login) | Deliberately not implemented |

---

## Demo script (3 minutes)

**1. Vault and encryption**
Open the popup, create a vault with a master password. Then open
`chrome://extensions` → SecureVault → *Inspect views: service worker* →
Application tab → Storage → Extension storage. The stored vault is
ciphertext only: no plaintext password is visible anywhere.

**2. Autofill working**
Add an entry with origin `https://github.com`. Go to `https://github.com/login`
and click **Fill**. The username and password fields populate.

**3. The contribution: phishing resistance**
Go to the **Origin test** tab. Keep stored origin `https://github.com` and try:

- `https://github.com.secure-login.co` → REFUSED (suffix lookalike)
- `http://github.com` → REFUSED (protocol downgrade)
- `https://xn--gthub-tdd.com` → REFUSED (punycode homograph)
- `https://login.github.com` → REFUSED (subdomain)

This is the point of the project. A manager that matches loosely on
"contains github.com" fills on the first one. This refuses all of them.

**4. Breach check**
Generate tab → Generate → **Check if breached**. Only the first five
characters of the SHA-1 hash are sent to the API. The password never leaves
the device.

---

## Verify the logic without a browser

```
node test/run-tests.mjs
```

Checks encrypt/decrypt round-trip, wrong-password rejection, tamper detection
via the GCM authentication tag, all seven origin-binding cases, generator
uniqueness, and the SHA-1 test vector used by the breach check.

---

## Design decisions worth explaining

**The vault key lives in memory only.** It is derived on unlock and discarded
when the popup closes, so the vault re-locks. MV3 service workers can be
terminated by Chrome at any time, so nothing sensitive is kept there. This is
a deliberate security choice with a UX cost, not a bug.

**The origin check is re-run immediately before release.** The disabled Fill
button is only a UI cue. The actual gate is `checkOrigin()` in `crypto.js`,
called again against the live tab URL before any credential is sent.

**Autofill does not submit the form.** Filling is reversible; submitting is
not. Auto-login is left out of the prototype on purpose.

**Plain JavaScript, not TypeScript.** This spike was written without a build
step so it could be validated quickly. The full implementation will be
TypeScript with Vite, as agreed with my supervisor.

---

## Known limitations (honest list)

- Autofill only handles standard single-page login forms. Multi-step logins
  (username on one screen, password on the next), iframes, and shadow DOM are
  not handled yet.
- No sync. The vault is local to one browser profile.
- The content script is registered on all http/https pages, which is broader
  than needed. The final version will narrow this.
- The strength meter is an entropy estimate, not a security guarantee.
