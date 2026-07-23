// content.js
// Runs in the page. It never holds credentials and never decides policy:
// the origin-binding check happens in the extension before anything is sent here.

function findLoginFields() {
  const pw = document.querySelector('input[type="password"]:not([disabled]):not([readonly])');
  if (!pw) return null;

  const scope = pw.closest("form") || document;
  const user =
    scope.querySelector('input[autocomplete="username"]') ||
    scope.querySelector('input[type="email"]') ||
    scope.querySelector('input[name*="user" i], input[id*="user" i]') ||
    scope.querySelector('input[name*="email" i], input[id*="email" i]') ||
    scope.querySelector('input[type="text"]');

  return { user, pw };
}

// Setting .value directly does not notify React, Vue or Angular, so the page
// would still think the field is empty. Using the native setter and then
// dispatching input/change events makes the fill visible to the framework.
function setFieldValue(el, value) {
  if (!el) return;
  const proto =
    el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
  setter.call(el, value);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type !== "SECUREVAULT_FILL") return;

  const fields = findLoginFields();
  if (!fields) {
    sendResponse({ ok: false, reason: "no-login-form" });
    return true;
  }

  setFieldValue(fields.user, msg.username);
  setFieldValue(fields.pw, msg.password);

  // Deliberately does NOT submit the form. Auto-submit is out of scope
  // for the prototype: filling is reversible, submitting is not.
  fields.pw.focus();
  sendResponse({ ok: true });
  return true;
});
