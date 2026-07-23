// background.js
// Manifest V3 service worker.
//
// Note on design: Chrome can terminate this worker at any time, so it must not
// hold the vault key or any decrypted data. In this prototype the derived key
// lives only in the popup, in memory, and is discarded when the popup closes.
// That is why the vault re-locks rather than staying open indefinitely.

chrome.runtime.onInstalled.addListener(() => {
  console.log("SecureVault prototype installed.");
});

// Reserved for later work: capturing submitted credentials and offering to save
// them, which needs a durable message path rather than the popup alone.
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "SECUREVAULT_PING") {
    sendResponse({ ok: true, version: chrome.runtime.getManifest().version });
  }
  return true;
});
