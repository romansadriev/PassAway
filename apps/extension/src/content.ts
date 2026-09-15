// Content script (isolated world, every frame). Two jobs:
//
// 1. Inline autofill. Credentials are requested only after a trusted click on
//    PassAway's own UI, which lives in a closed shadow root. Clickjacking
//    defenses (ТЗ.md section F):
//    - `event.isTrusted` (no programmatic clicks);
//    - the UI must have been on screen for a moment before a click counts
//      (defeats "swap the element under the cursor" tricks);
//    - `elementFromPoint` must hit our host, i.e. nothing of the page's is
//      stacked above it at the click position;
//    - IntersectionObserver v2 must report the dropdown as actually visible
//      (catches transparent/`pointer-events: none` overlays, opacity and
//      filter tricks, and occlusion by a parent frame).
//    The background re-checks the frame's browser-reported URL against the
//    login's saved URL before returning any secret.
//
// 2. WebAuthn bridge (top frame): relays requests from page-webauthn.ts to
//    the background. The origin used for passkey checks is taken by the
//    background from the message sender, not from anything the page sends.

import type { FillCommand, Reply, WebAuthnResult } from "./messages";

interface Match {
  id: string;
  title: string;
  username: string;
}

const IS_TOP = window === window.top;
const MIN_VISIBLE_MS = 400;

async function ask<T>(message: object): Promise<T> {
  const reply = (await chrome.runtime.sendMessage(message)) as Reply<T> | undefined;
  if (!reply) throw new Error("PassAway is unavailable");
  if (!reply.ok) throw new Error(reply.error);
  return reply.result;
}

// ---------------------------------------------------------------------------
// WebAuthn bridge

if (IS_TOP) {
  window.addEventListener("message", async (event: MessageEvent) => {
    if (event.source !== window || event.data?.source !== "passaway-page") return;
    const { id, kind, optionsJson } = event.data as { id: string; kind: string; optionsJson: string };
    if ((kind !== "create" && kind !== "get") || typeof optionsJson !== "string") return;
    let result: WebAuthnResult;
    // Only requests made during a real user gesture reach PassAway; a page
    // can't pop approval windows on its own (read from the isolated world,
    // so the page can't fake it).
    if (!navigator.userActivation?.isActive) {
      window.postMessage({ source: "passaway-content", id, result: { fallback: true } }, location.origin);
      return;
    }
    try {
      result = await ask<WebAuthnResult>({ type: "webauthn", kind, optionsJson });
    } catch {
      result = { fallback: true };
    }
    window.postMessage({ source: "passaway-content", id, result }, location.origin);
  });
}

// ---------------------------------------------------------------------------
// Field detection & filling

function isVisible(el: HTMLElement): boolean {
  const rect = el.getBoundingClientRect();
  if (rect.width < 4 || rect.height < 4) return false;
  const style = getComputedStyle(el);
  return style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.1;
}

const TEXTUAL = new Set(["text", "email", "tel", ""]);

function isUsernameLike(input: HTMLInputElement): boolean {
  if (!TEXTUAL.has(input.type)) return false;
  const hint = `${input.autocomplete} ${input.name} ${input.id} ${input.placeholder}`.toLowerCase();
  return /user|login|email|e-mail|account|phone|логин|почт/.test(hint) || input.type === "email";
}

function passwordFields(): HTMLInputElement[] {
  return [...document.querySelectorAll<HTMLInputElement>("input[type=password]")].filter((i) => isVisible(i) && !i.disabled && !i.readOnly);
}

function usernameFor(password: HTMLInputElement): HTMLInputElement | null {
  const scope: ParentNode = password.form ?? document;
  const candidates = [...scope.querySelectorAll<HTMLInputElement>("input")].filter(
    (i) => TEXTUAL.has(i.type) && isVisible(i) && !i.disabled && password.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING,
  );
  return candidates.at(-1) ?? null;
}

function isLoginField(el: EventTarget | null): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
  if (el.type === "password") return true;
  if (!isUsernameLike(el)) return false;
  return passwordFields().length > 0 || /username|email/.test(el.autocomplete);
}

const nativeValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;

function setValue(input: HTMLInputElement, value: string) {
  input.focus();
  nativeValueSetter.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function fillAround(anchor: HTMLInputElement | null, username: string, password: string) {
  const passwordField = anchor?.type === "password" ? anchor : (anchor?.form ? [...anchor.form.querySelectorAll<HTMLInputElement>("input[type=password]")].find(isVisible) : undefined) ?? passwordFields()[0] ?? null;
  const usernameField = anchor && anchor.type !== "password" ? anchor : passwordField ? usernameFor(passwordField) : null;
  if (usernameField && username) setValue(usernameField, username);
  if (passwordField) setValue(passwordField, password);
}

chrome.runtime.onMessage.addListener((message: FillCommand, sender) => {
  if (sender.id !== chrome.runtime.id || sender.tab || message?.type !== "fill") return;
  // The tab may have navigated since the background checked its URL.
  if (message.origin !== location.origin) return;
  fillAround(null, message.username, message.password);
});

// ---------------------------------------------------------------------------
// Inline UI

let host: HTMLElement | null = null;
let shadow: ShadowRoot | null = null;
let anchor: HTMLInputElement | null = null;
let shownAt = 0;
let dropdownVisible = false;
let visibilityObserver: IntersectionObserver | null = null;

const STYLE = `
  :host { all: initial; }
  .icon { position: fixed; width: 22px; height: 22px; border-radius: 6px; border: 0; padding: 0; cursor: pointer;
          background: #3b5bdb; color: white; font: 700 12px system-ui, sans-serif; box-shadow: 0 1px 3px rgba(0,0,0,.3); }
  .dropdown { position: fixed; min-width: 240px; max-width: 360px; background: #fff; color: #1c1e24; border-radius: 10px;
              box-shadow: 0 8px 30px rgba(0,0,0,.25); font: 14px system-ui, sans-serif; padding: 6px; }
  .row { display: block; width: 100%; text-align: left; background: none; border: 0; border-radius: 6px; padding: 8px 10px; cursor: pointer; color: inherit; font: inherit; }
  .row:hover { background: #e7ecff; }
  .title { font-weight: 600; }
  .sub { color: #6b7280; font-size: 12px; }
  .hint { padding: 8px 10px; color: #6b7280; }
`;

function ensureHost() {
  if (host && host.isConnected) return;
  host = document.createElement("passaway-autofill");
  host.style.cssText = "all: initial !important; position: fixed !important; inset: 0 auto auto 0 !important; width: 0 !important; height: 0 !important; z-index: 2147483647 !important;";
  shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = STYLE;
  shadow.append(style);
  document.documentElement.append(host);
}

function removeUi() {
  visibilityObserver?.disconnect();
  visibilityObserver = null;
  dropdownVisible = false;
  host?.remove();
  host = null;
  shadow = null;
}

function watchVisibility(element: Element) {
  visibilityObserver?.disconnect();
  dropdownVisible = false;
  // IntersectionObserver v2: `isVisible` is only true when nothing covers
  // the element and no opacity/filter/transform effects apply.
  const options = { threshold: [1], trackVisibility: true, delay: 100 } as IntersectionObserverInit;
  visibilityObserver = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      dropdownVisible = (entry as IntersectionObserverEntry & { isVisible?: boolean }).isVisible === true;
    }
  }, options);
  visibilityObserver.observe(element);
}

function pageIsTransparentOrFiltered(): boolean {
  for (const el of [document.documentElement, document.body]) {
    if (!el) continue;
    const style = getComputedStyle(el);
    if (Number(style.opacity) < 1 || style.filter !== "none" || style.visibility === "hidden") return true;
  }
  return false;
}

function trustedClick(event: MouseEvent): boolean {
  if (!event.isTrusted) return false;
  if (performance.now() - shownAt < MIN_VISIBLE_MS) return false;
  if (document.elementFromPoint(event.clientX, event.clientY) !== host) return false;
  if (!dropdownVisible) return false;
  return !pageIsTransparentOrFiltered();
}

function showIcon(field: HTMLInputElement) {
  ensureHost();
  const rect = field.getBoundingClientRect();
  const button = document.createElement("button");
  button.className = "icon";
  button.textContent = "P";
  button.title = "PassAway";
  button.style.left = `${Math.round(rect.right - 28)}px`;
  button.style.top = `${Math.round(rect.top + (rect.height - 22) / 2)}px`;
  button.addEventListener("mousedown", (e) => e.preventDefault());
  button.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    event.preventDefault();
    openDropdown(field);
  });
  shadow!.querySelectorAll(".icon, .dropdown").forEach((n) => n.remove());
  shadow!.append(button);
}

async function openDropdown(field: HTMLInputElement) {
  let data: { locked: boolean; matches: Match[] };
  try {
    data = await ask({ type: "autofillMatches" });
  } catch {
    return;
  }
  ensureHost();
  shadow!.querySelectorAll(".dropdown").forEach((n) => n.remove());
  const rect = field.getBoundingClientRect();
  const dropdown = document.createElement("div");
  dropdown.className = "dropdown";
  dropdown.style.left = `${Math.round(rect.left)}px`;
  dropdown.style.top = `${Math.round(rect.bottom + 4)}px`;

  if (data.matches.length === 0) {
    const hint = document.createElement("div");
    hint.className = "hint";
    hint.textContent = data.locked ? "PassAway is locked. Unlock it from the toolbar icon." : "No saved logins for this site.";
    dropdown.append(hint);
  }
  for (const match of data.matches) {
    const row = document.createElement("button");
    row.className = "row";
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = match.title;
    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = match.username;
    row.append(title, sub);
    row.addEventListener("mousedown", (e) => e.preventDefault());
    row.addEventListener("click", async (event) => {
      event.preventDefault();
      if (!trustedClick(event)) return;
      try {
        const creds = await ask<{ username: string; password: string }>({ type: "autofillCredentials", id: match.id });
        removeUi();
        fillAround(field, creds.username, creds.password);
      } catch {
        removeUi();
      }
    });
    dropdown.append(row);
  }
  shadow!.append(dropdown);
  shownAt = performance.now();
  watchVisibility(dropdown);
}

document.addEventListener(
  "focusin",
  (event) => {
    const target = event.target;
    if (!event.isTrusted || !isLoginField(target)) return;
    anchor = target;
    // Only offer the icon when this page actually has logins or the vault is locked.
    ask<{ locked: boolean; matches: Match[] }>({ type: "autofillMatches" })
      .then((data) => {
        if (anchor === target && (data.matches.length > 0 || data.locked)) showIcon(target);
      })
      .catch(() => undefined);
  },
  true,
);

document.addEventListener(
  "mousedown",
  (event) => {
    if (host && event.target !== host && event.target !== anchor) removeUi();
  },
  true,
);

window.addEventListener("scroll", () => removeUi(), { capture: true, passive: true });
window.addEventListener("resize", () => removeUi(), { passive: true });
document.addEventListener("keydown", (event) => event.key === "Escape" && removeUi(), true);
