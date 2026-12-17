import { canonicalIdentity, nativeCrossCheck, newKeyPair, recipientFor, selfTest } from "./agekey.js";

const $ = (id) => document.getElementById(id);

// technicalworkterms.github.io is shared by every GitHub Pages site of the account. So the key is
// never tied to this origin: the page has no password fields and never calls the Credential
// Management API, and the owner saves the key under the reserved, unreachable label
// twt-backup-recovery.invalid, which no website can ever autofill or request.
async function preventSilentAccess() {
  try {
    if (navigator.credentials && navigator.credentials.preventSilentAccess) await navigator.credentials.preventSilentAccess();
  } catch { /* not supported: nothing to reset */ }
}

function detectPlatform() {
  const ua = navigator.userAgent || "";
  if (/iPhone|iPad|iPod|Macintosh/.test(ua)) return "apple";
  if (/Android/.test(ua)) return "android";
  if (/Windows/.test(ua)) return "windows";
  return "";
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    $("save-result").textContent = `${label} copied. Paste it only into your password manager or the GitHub secret, then copy some harmless text.`;
  } catch {
    $("save-result").textContent = "Copy is blocked in this browser. Reveal the identity and copy it by hand.";
  }
}

function mask(id, hidden) {
  $(id).classList.toggle("masked", hidden);
}

function clearKey() {
  for (const id of ["new-identity", "new-recipient", "saved-identity", "sheet-identity", "sheet-recipient"]) {
    const node = $(id);
    if ("value" in node) node.value = ""; else node.textContent = "";
  }
  $("reveal").checked = false;
  mask("new-identity", true);
  $("new-key").hidden = true;
  $("save-result").textContent = "";
}

function show(pair) {
  $("new-identity").value = pair.identity;
  $("new-recipient").value = pair.recipient;
  $("sheet-identity").textContent = pair.identity.match(/.{1,16}/g).join(" ");
  $("sheet-recipient").textContent = pair.recipient;
  $("sheet-date").textContent = new Date().toISOString().slice(0, 10);
  $("new-key").hidden = false;
  $("expected-recipient").value = pair.recipient;
  $("save-result").textContent = "Save the private identity now, then check it in step 2.";
}

async function start() {
  // `window` and `top` cannot be overridden by a framing page (unlike `self`).
  if (window.top !== window) {
    $("status").textContent = "This page must be opened directly, not inside another page.";
    return;
  }
  await preventSilentAccess();
  try {
    selfTest();
  } catch {
    $("status").textContent = "This browser failed the RFC 7748 self-test. Do not use it to create keys.";
    return;
  }
  const native = await nativeCrossCheck();
  if (native === "mismatch") {
    $("status").textContent = "This browser's own X25519 disagrees with the page. Do not use it to create keys.";
    return;
  }
  const platform = detectPlatform();
  $("status").textContent = "Self-test passed (RFC 7748). " +
    (native === "match" ? "Cross-checked with this browser's built-in X25519." : "Built-in X25519 cross-check not available in this browser.");
  if (platform) {
    document.querySelector(`details[data-platform="${platform}"]`).open = true;
    $("platform-note").textContent = "Instructions for the platform this browser reports are opened below.";
  }
  $("generate").hidden = false;
  $("verify").hidden = false;

  $("create").addEventListener("click", () => {
    clearKey();
    try {
      show(newKeyPair());
    } catch {
      $("status").textContent = "No secure random source is available. No key was created.";
    }
  });
  $("reveal").addEventListener("change", (event) => mask("new-identity", !event.target.checked));
  $("copy-identity").addEventListener("click", () => copy($("new-identity").value, "Private identity"));
  $("copy-recipient").addEventListener("click", () => copy($("new-recipient").value, "Public recipient"));
  $("print").addEventListener("click", () => window.print());
  $("clear").addEventListener("click", clearKey);
  $("verify-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const expected = $("expected-recipient").value.trim();
    const entered = $("saved-identity").value;
    $("saved-identity").value = "";
    let recipient;
    try {
      recipient = recipientFor(entered);
    } catch {
      let fixable = false;
      try { fixable = !!recipientFor(canonicalIdentity(entered)); } catch { fixable = false; }
      $("verify-result").textContent = fixable
        ? "The key is correct but typed with lower-case letters or spaces. age only accepts one line in capital letters without spaces. Correct it before saving it anywhere."
        : "Not a valid age identity. Check for a missing or mistyped character.";
      return;
    }
    $("verify-result").textContent = `Valid identity. Its public recipient is ${recipient}` +
      (expected ? (expected === recipient ? ". It matches the expected recipient." : ". It does NOT match the expected recipient.") : ".");
  });
  window.addEventListener("pagehide", clearKey);
}

start();
