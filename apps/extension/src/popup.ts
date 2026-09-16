// Toolbar popup and passkey approval window (popup.html#passkey=<id>).
// DOM is built with textContent only — no innerHTML anywhere — so nothing
// from the vault or from web pages can inject markup into this privileged page.

import type {
  ImportSummary,
  ItemDetail,
  ItemSummary,
  LoginMatch,
  PasskeyRequestInfo,
  PopupRequest,
  Reply,
  SignInNext,
  Status,
  TotpCode,
} from "./messages";

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2).toLowerCase(), value as EventListener);
    else if (key === "class") el.className = String(value);
    else if (key in el) (el as unknown as Record<string, unknown>)[key] = value;
    else el.setAttribute(key, String(value));
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

const app = document.getElementById("app")!;
const render = (...nodes: Child[]) => app.replaceChildren(...(nodes.filter(Boolean) as (Node | string)[]));

async function send<T>(request: PopupRequest): Promise<T> {
  const reply = (await chrome.runtime.sendMessage(request)) as Reply<T> | undefined;
  if (!reply) throw new Error("PassAway background is unavailable");
  if (!reply.ok) throw new Error(reply.error);
  return reply.result;
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

function errorBox() {
  const box = h("div", { class: "error", hidden: true });
  return {
    box,
    show(error: unknown) {
      box.textContent = message(error);
      box.hidden = false;
    },
    clear() {
      box.hidden = true;
    },
  };
}

/** Runs `action` with the button disabled and errors shown in `errors`. */
async function busy(button: HTMLButtonElement, errors: ReturnType<typeof errorBox>, action: () => Promise<void>) {
  errors.clear();
  const label = button.textContent;
  button.disabled = true;
  button.textContent = "Working…";
  try {
    await action();
  } catch (error) {
    errors.show(error);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

async function copy(value: string, button?: HTMLButtonElement) {
  await navigator.clipboard.writeText(value);
  await send({ type: "copied" });
  if (button) {
    const label = button.textContent;
    button.textContent = "Copied ✓";
    setTimeout(() => (button.textContent = label), 1200);
  }
}

function copyButton(value: string, label = "Copy") {
  const button: HTMLButtonElement = h("button", { class: "secondary", type: "button", onClick: () => copy(value, button) }, label);
  return button;
}

function formatAgo(seconds: number) {
  const diff = Math.floor(Date.now() / 1000) - seconds;
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  return new Date(seconds * 1000).toLocaleDateString();
}

// ---------------------------------------------------------------------------
// Screens

async function start() {
  const passkeyRequest = new URLSearchParams(location.hash.slice(1)).get("passkey");
  if (passkeyRequest) {
    document.body.classList.add("window");
    return passkeyScreen(passkeyRequest);
  }
  try {
    const status = await send<Status>({ type: "status" });
    if (status.differentVault) return differentVaultScreen(status);
    if (status.pendingJoin) return joinScreen(status);
    if (status.state === "no-vault") return welcomeScreen(status);
    if (status.state === "locked") return unlockScreen(status);
    return vaultScreen(status);
  } catch (error) {
    render(h("div", { class: "error" }, message(error)));
  }
}

function header(title: string, ...extra: Child[]) {
  return h("div", { class: "spread" }, h("h1", {}, title), ...extra);
}

function passwordInput(placeholder: string, autofocus = false) {
  return h("input", { type: "password", placeholder, autofocus, autocomplete: "off" });
}

function welcomeScreen(status: Status) {
  const errors = errorBox();
  const password = passwordInput("Master password (12+ characters)", true);
  const confirm = passwordInput("Confirm master password");
  const createButton = h("button", { type: "submit" }, "Create vault");
  const form = h(
    "form",
    {
      onSubmit: (e: Event) => {
        e.preventDefault();
        busy(createButton, errors, async () => {
          if (password.value !== confirm.value) throw new Error("Passwords do not match");
          if ([...password.value].length < 12) throw new Error("Use at least 12 characters (four or more unrelated words work well)");
          const words = await send<string>({ type: "create", password: password.value });
          recoveryWordsScreen(words);
        });
      },
    },
    h("h2", {}, "Create a new vault"),
    password,
    confirm,
    createButton,
  );
  render(
    header("PassAway"),
    status.sync.configured
      ? h("div", { class: "stack" }, h("p", {}, "Use PassAway on another device already? Sign in to use the same vault here."), signInBlock(status))
      : h("p", { class: "muted" }, "To use the same vault as on your other devices, set up sync first."),
    !status.sync.configured && syncConfigBlock(),
    form,
    errors.box,
  );
}

function signInBlock(status: Status) {
  const errors = errorBox();
  const email = h("input", { type: "email", placeholder: "Test email (emulator)", hidden: !status.sync.emulator });
  const button = h("button", { type: "button" }, status.sync.emulator ? "Sign in (emulator)" : "Sign in with Google");
  button.addEventListener("click", () =>
    busy(button, errors, async () => {
      const next = await send<SignInNext>({ type: "signIn", emulatorEmail: status.sync.emulator ? email.value : null });
      if (next === "synced") await send({ type: "syncNow" });
      await start();
    }),
  );
  return h("div", { class: "stack" }, email, button, errors.box);
}

function syncConfigBlock(onSaved: () => void = () => start()) {
  const errors = errorBox();
  const text = h("textarea", {
    rows: 5,
    class: "mono small",
    placeholder: '{"apiKey": "…", "projectId": "…", "googleWebClientId": "….apps.googleusercontent.com"}',
  });
  const save = h("button", { type: "button", class: "secondary" }, "Save sync settings");
  save.addEventListener("click", () =>
    busy(save, errors, async () => {
      await send({ type: "setSyncConfig", json: text.value });
      onSaved();
    }),
  );
  const emulator = h(
    "button",
    {
      type: "button",
      class: "link small",
      onClick: () => (text.value = '{"project_id": "demo-passaway", "api_key": "emulator", "emulator_host": "127.0.0.1"}'),
    },
    "Use local emulator (testing)",
  );
  return h(
    "details",
    {},
    h("summary", {}, "Set up sync"),
    h("div", { class: "stack" }, h("p", { class: "muted small" }, "Paste your Firebase project's config (see docs/SYNC-SETUP.md)."), text, h("div", { class: "spread" }, emulator, save), errors.box),
  );
}

function recoveryWordsScreen(words: string) {
  const confirmed = h("input", { type: "checkbox" });
  const done = h("button", { type: "button", disabled: true, onClick: () => start() }, "Continue");
  confirmed.addEventListener("change", () => (done.disabled = !confirmed.checked));
  render(
    header("Recovery kit"),
    h("p", {}, "Write these 12 words down and keep them offline. They're the only way back in if you forget the master password, and they give full access to your vault."),
    h("ol", { class: "words" }, ...words.split(" ").map((w) => h("li", {}, w))),
    h("label", { class: "row" }, confirmed, "I've written the words down"),
    done,
  );
}

function unlockScreen(status: Status) {
  const errors = errorBox();
  const password = passwordInput("Master password", true);
  const button = h("button", { type: "submit" }, "Unlock");
  render(
    header("PassAway", status.sync.email ? h("span", { class: "muted small" }, status.sync.email) : null),
    h(
      "form",
      {
        onSubmit: (e: Event) => {
          e.preventDefault();
          busy(button, errors, async () => {
            await send({ type: "unlock", password: password.value });
            await start();
          });
        },
      },
      password,
      button,
    ),
    errors.box,
    h("button", { type: "button", class: "link", onClick: () => recoverScreen() }, "Forgot the master password?"),
  );
}

function recoverScreen() {
  const errors = errorBox();
  const words = h("textarea", { rows: 3, placeholder: "12 recovery words" });
  const password = passwordInput("New master password");
  const button = h("button", { type: "submit" }, "Reset master password");
  render(
    header("Recover vault"),
    h(
      "form",
      {
        onSubmit: (e: Event) => {
          e.preventDefault();
          busy(button, errors, async () => {
            await send({ type: "recover", words: words.value.trim().toLowerCase().split(/\s+/).join(" "), newPassword: password.value });
            await start();
          });
        },
      },
      words,
      password,
      button,
    ),
    errors.box,
    h("button", { type: "button", class: "link", onClick: () => start() }, "Back"),
  );
}

function joinScreen(status: Status) {
  const errors = errorBox();
  const password = passwordInput("Account vault's master password", true);
  const button = h("button", { type: "submit" }, "Unlock account vault");
  render(
    header("PassAway"),
    h("p", {}, `Signed in as ${status.sync.email ?? "your account"}. Enter the master password of the vault you use on your other devices.`),
    h(
      "form",
      {
        onSubmit: (e: Event) => {
          e.preventDefault();
          busy(button, errors, async () => {
            await send({ type: "join", password: password.value });
            await start();
          });
        },
      },
      password,
      button,
    ),
    errors.box,
  );
}

function differentVaultScreen(status: Status) {
  const errors = errorBox();
  const replace = h("button", { type: "button", class: "danger" }, "Use the account's vault");
  replace.addEventListener("click", () =>
    busy(replace, errors, async () => {
      if (!confirm("This removes the vault stored only in this browser. Export a backup first if it has anything you need. Continue?")) return;
      await send({ type: "useAccountVault" });
      await start();
    }),
  );
  const cancel = h("button", { type: "button", class: "secondary" }, "Keep this browser's vault");
  cancel.addEventListener("click", () => busy(cancel, errors, async () => { await send({ type: "signOut" }); await start(); }));
  render(
    header("Different vault"),
    h("p", {}, `${status.sync.email ?? "This account"} already has a vault, and it isn't the one stored in this browser.`),
    replace,
    cancel,
    errors.box,
  );
}

// ---------------------------------------------------------------------------
// Unlocked

async function vaultScreen(status: Status) {
  const errors = errorBox();
  const [items, active] = await Promise.all([
    send<ItemSummary[]>({ type: "list" }),
    send<{ url: string | null; matches: LoginMatch[] }>({ type: "activeTabMatches" }),
  ]);
  const search = h("input", { type: "search", placeholder: "Search vault…" });
  const list = h("div", { class: "list" });

  const drawList = () => {
    const q = search.value.trim().toLowerCase();
    const visible = items.filter((i) => !q || `${i.title} ${i.subtitle} ${i.url ?? ""}`.toLowerCase().includes(q));
    list.replaceChildren(
      ...(visible.length
        ? visible.map((item) => entry(item.title, item.subtitle, () => detailScreen(item.id, status)))
        : [h("p", { class: "muted small" }, items.length ? "Nothing matches." : "Your vault is empty.")]),
    );
  };
  search.addEventListener("input", drawList);
  drawList();

  const site = active.url ? new URL(active.url).hostname : null;
  const siteBlock =
    site &&
    h(
      "div",
      { class: "stack" },
      h("h2", {}, `On ${site}`),
      active.matches.length === 0
        ? h("p", { class: "muted small" }, "No saved logins for this site.")
        : h(
            "div",
            { class: "list" },
            ...active.matches.map((m) => {
              const fill = h("button", { type: "button" }, "Fill");
              fill.addEventListener("click", () =>
                busy(fill, errors, async () => {
                  await send({ type: "fillActiveTab", id: m.id });
                  window.close();
                }),
              );
              return h("div", { class: "entry" }, h("div", { class: "text", onClick: () => detailScreen(m.id, status) }, h("div", { class: "title" }, m.title), h("div", { class: "sub" }, m.username)), fill);
            }),
          ),
    );

  render(
    header(
      "PassAway",
      syncBadge(status),
      h("button", { type: "button", class: "secondary", onClick: () => settingsScreen(status) }, "⚙"),
      h("button", { type: "button", class: "secondary", onClick: async () => { await send({ type: "lock" }); await start(); } }, "Lock"),
    ),
    status.sync.passwordChangedElsewhere && h("div", { class: "notice small" }, "Your master password was changed on another device."),
    status.sync.conflicts > 0 && h("div", { class: "notice small" }, `${status.sync.conflicts} item(s) were edited on two devices at once; your version was kept as a “(conflict copy)”.`),
    siteBlock,
    h("div", { class: "spread" }, h("h2", {}, "Vault"), h("button", { type: "button", class: "link", onClick: () => addLoginScreen(status, active.url) }, "+ Add login")),
    search,
    list,
    errors.box,
  );
}

function syncBadge(status: Status) {
  if (!status.sync.configured || !status.sync.signedIn) return h("span", { class: "badge" }, "Not synced");
  if (status.sync.lastError) return h("span", { class: "badge warn", title: status.sync.lastError }, "Sync problem");
  if (status.sync.lastSuccessAt) return h("span", { class: "badge ok" }, `Synced ${formatAgo(status.sync.lastSuccessAt)}`);
  return h("span", { class: "badge" }, "Syncing soon");
}

function entry(title: string, subtitle: string, onClick: () => void) {
  return h("button", { type: "button", class: "entry", onClick }, h("div", { class: "text" }, h("div", { class: "title" }, title), h("div", { class: "sub" }, subtitle || " ")));
}

function field(label: string, value: Node | string, ...actions: Child[]) {
  return h("div", { class: "field" }, h("span", { class: "label" }, label), h("span", { class: "value" }, value), ...actions);
}

async function detailScreen(id: string, status: Status) {
  const errors = errorBox();
  const item = await send<ItemDetail>({ type: "get", id });
  const back = h("button", { type: "button", class: "link", onClick: () => start() }, "← Back");
  const remove = h("button", { type: "button", class: "danger" }, "Delete");
  remove.addEventListener("click", () =>
    busy(remove, errors, async () => {
      if (!confirm("Delete this item?")) return;
      await send({ type: "delete", id });
      await start();
    }),
  );

  let body: Child[] = [];
  let timer: ReturnType<typeof setInterval> | null = null;
  if (item.kind === "login") {
    const secret = h("span", { class: "mono" }, "••••••••");
    const toggle = h("button", { type: "button", class: "secondary" }, "Show");
    toggle.addEventListener("click", () => {
      const hidden = secret.textContent?.startsWith("•");
      secret.textContent = hidden ? item.password : "••••••••";
      toggle.textContent = hidden ? "Hide" : "Show";
    });
    const totp = h("span", { class: "mono" }, "…");
    if (item.totp_secret) {
      const tick = async () => {
        try {
          const code = await send<TotpCode>({ type: "totp", id });
          totp.textContent = `${code.code}  (${code.remaining_seconds}s)`;
          totp.dataset.code = code.code;
        } catch (error) {
          totp.textContent = message(error);
        }
      };
      tick();
      timer = setInterval(tick, 1000);
    }
    const totpCopy = h("button", { type: "button", class: "secondary" }, "Copy");
    totpCopy.addEventListener("click", () => totp.dataset.code && copy(totp.dataset.code, totpCopy));
    body = [
      field("Username", item.username, item.username && copyButton(item.username)),
      field("Password", secret, toggle, copyButton(item.password)),
      item.totp_secret && field("2FA code", totp, totpCopy),
      item.url && field("Website", item.url),
      item.notes && field("Notes", item.notes),
    ];
  } else if (item.kind === "note") {
    body = [h("pre", { class: "mono small" }, item.content), copyButton(item.content, "Copy text")];
  } else if (item.kind === "card") {
    body = [field("Name", item.cardholder_name), field("Number", `•••• ${item.number.slice(-4)}`, copyButton(item.number)), field("Expiry", item.expiry), field("CVV", "•••", copyButton(item.cvv))];
  } else {
    body = [field("Site", item.rp_id), field("Account", item.username ?? "—"), h("p", { class: "muted small" }, "Used automatically when the site asks for a passkey.")];
  }

  render(back, h("h1", {}, item.kind === "passkey" ? item.rp_id : item.title), ...body, h("div", { class: "spread" }, h("span"), remove), errors.box);
  window.addEventListener("hashchange", () => timer && clearInterval(timer), { once: true });
  void status;
}

function addLoginScreen(status: Status, url: string | null) {
  const errors = errorBox();
  const title = h("input", { placeholder: "Title", value: url ? new URL(url).hostname : "", autofocus: true });
  const username = h("input", { placeholder: "Username or email", autocomplete: "off" });
  const password = h("input", { placeholder: "Password", autocomplete: "off", class: "mono" });
  const site = h("input", { placeholder: "https://example.com", value: url ? new URL(url).origin : "" });
  const totp = h("input", { placeholder: "2FA secret (optional)" });
  const generate = h("button", { type: "button", class: "secondary" }, "Generate");
  generate.addEventListener("click", () => busy(generate, errors, async () => { password.value = await send<string>({ type: "generatePassword", length: 20, symbols: true }); }));
  const save = h("button", { type: "submit" }, "Save");
  render(
    h("button", { type: "button", class: "link", onClick: () => start() }, "← Back"),
    h("h1", {}, "New login"),
    h(
      "form",
      {
        onSubmit: (e: Event) => {
          e.preventDefault();
          busy(save, errors, async () => {
            const id = await send<string>({
              type: "add",
              input: { kind: "login", title: title.value, username: username.value, password: password.value, url: site.value || null, totp_secret: totp.value || null, notes: null },
            });
            await detailScreen(id, status);
          });
        },
      },
      title,
      username,
      h("div", { class: "row" }, password, generate),
      site,
      totp,
      save,
    ),
    errors.box,
  );
}

function settingsScreen(status: Status) {
  const errors = errorBox();
  const success = h("div", { class: "success", hidden: true });
  const done = (text: string) => {
    success.textContent = text;
    success.hidden = false;
  };

  const autoLock = h("select", {}, ...[5, 15, 30, 60].map((m) => h("option", { value: String(m), selected: m === status.autoLockMinutes }, `${m} minutes`)));
  autoLock.addEventListener("change", () => send({ type: "setAutoLock", minutes: Number(autoLock.value) }).then(() => done("Saved.")));

  const fileInput = h("input", { type: "file", accept: ".json,.csv,.xml" });
  fileInput.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    try {
      const summary = await send<ImportSummary>({ type: "importFile", content: await file.text() });
      done(`Imported ${summary.imported} item(s), ${summary.duplicates} duplicates skipped. Delete the export file now — it contains plain-text passwords.`);
    } catch (error) {
      errors.show(error);
    }
  });

  const exportButton = h("button", { type: "button", class: "secondary" }, "Export encrypted backup");
  exportButton.addEventListener("click", () =>
    busy(exportButton, errors, async () => {
      const json = await send<string>({ type: "exportEncrypted" });
      const link = h("a", { href: URL.createObjectURL(new Blob([json], { type: "application/json" })), download: `passaway-backup-${new Date().toISOString().slice(0, 10)}.json` });
      link.click();
      done("Backup downloaded (still encrypted with your master password).");
    }),
  );

  const csvPassword = passwordInput("Master password");
  const csvButton = h("button", { type: "button", class: "secondary" }, "Export passwords as CSV");
  csvButton.addEventListener("click", () =>
    busy(csvButton, errors, async () => {
      const csv = await send<string>({ type: "exportCsv", password: csvPassword.value });
      const link = h("a", {
        href: URL.createObjectURL(new Blob([csv], { type: "text/csv" })),
        download: `passaway-passwords-${new Date().toISOString().slice(0, 10)}.csv`,
      });
      link.click();
      csvPassword.value = "";
      done("CSV downloaded. It holds your passwords in plain text — delete it once the other manager has imported it.");
    }),
  );

  const syncNow = h("button", { type: "button" }, "Sync now");
  syncNow.addEventListener("click", () => busy(syncNow, errors, async () => { await send({ type: "syncNow" }); await start(); }));
  const signOut = h("button", { type: "button", class: "secondary" }, "Sign out");
  signOut.addEventListener("click", () => busy(signOut, errors, async () => { await send({ type: "signOut" }); await start(); }));

  const reportArea = h("div", { class: "stack" });
  const reportButton = h("button", { type: "button", class: "secondary" }, "Show diagnostic report");
  reportButton.addEventListener("click", () =>
    busy(reportButton, errors, async () => {
      const report = await send<string>({ type: "diagnostics" });
      reportArea.replaceChildren(h("pre", { class: "small", style: "white-space: pre-wrap; word-break: break-word" }, report), copyButton(report, "Copy report"));
    }),
  );

  const syncSection = !status.sync.configured
    ? syncConfigBlock()
    : status.sync.signedIn
      ? h(
          "div",
          { class: "stack" },
          h("p", {}, `Signed in as ${status.sync.email ?? "your account"}.`),
          status.sync.lastError && h("div", { class: "error small" }, status.sync.lastError),
          h("div", { class: "row" }, syncNow, signOut),
        )
      : signInBlock(status);

  render(
    h("button", { type: "button", class: "link", onClick: () => start() }, "← Back"),
    h("h1", {}, "Settings"),
    h("h2", {}, "Sync"),
    syncSection,
    h("h2", {}, "Auto-lock"),
    autoLock,
    h("h2", {}, "Import"),
    h("p", { class: "muted small" }, "Bitwarden JSON, Chrome/Edge CSV, KeePass XML/CSV."),
    fileInput,
    h("h2", {}, "Backup"),
    exportButton,
    h("h2", {}, "Move to another password manager"),
    h(
      "p",
      { class: "muted small" },
      "A readable CSV file (Bitwarden's columns). Anyone who opens it sees every password — delete it once the other manager has imported it. Passkeys can't be exported.",
    ),
    csvPassword,
    csvButton,
    h("h2", {}, "Diagnostics"),
    h(
      "p",
      { class: "muted small" },
      "Found a bug? Share this report instead of screenshots: versions, settings, item counts and sync errors — never your passwords, item names, usernames, URLs or notes. Nobody helping you ever needs your master password or recovery words.",
    ),
    reportButton,
    reportArea,
    success,
    errors.box,
  );
}

// ---------------------------------------------------------------------------
// Passkey approval window

async function passkeyScreen(requestId: string) {
  const errors = errorBox();
  let info: PasskeyRequestInfo;
  try {
    info = await send<PasskeyRequestInfo>({ type: "passkeyRequestInfo", requestId });
  } catch (error) {
    return render(h("div", { class: "error" }, message(error)));
  }

  const decide = async (decision: Parameters<typeof send>[0] & { type: "passkeyDecision" }) => {
    await send(decision);
    window.close();
  };
  const native = h("button", { type: "button", class: "secondary", onClick: () => decide({ type: "passkeyDecision", requestId, decision: { action: "native" } }).catch((e) => errors.show(e)) }, "Use another device or security key");
  const cancel = h("button", { type: "button", class: "link", onClick: () => decide({ type: "passkeyDecision", requestId, decision: { action: "cancel" } }).catch((e) => errors.show(e)) }, "Cancel");
  const siteLine = h("p", {}, info.kind === "create" ? "Create a passkey for " : "Sign in to ", h("span", { class: "site" }, info.rpId), ` (requested by ${info.origin})`);

  if (info.locked) {
    const password = passwordInput("Master password", true);
    const unlock = h("button", { type: "submit" }, "Unlock PassAway");
    return render(
      header("PassAway passkey"),
      siteLine,
      h("form", { onSubmit: (e: Event) => { e.preventDefault(); busy(unlock, errors, async () => { await send({ type: "unlock", password: password.value }); await passkeyScreen(requestId); }); } }, password, unlock),
      native,
      cancel,
      errors.box,
    );
  }

  // Sites that require user verification get it: the master password again.
  const verification = info.requiresVerification ? passwordInput("Master password (required by this site)", true) : null;
  const password = () => verification?.value || undefined;

  if (info.kind === "create") {
    const save = h("button", { type: "button" }, "Save passkey in PassAway");
    save.addEventListener("click", () => busy(save, errors, () => decide({ type: "passkeyDecision", requestId, decision: { action: "create", password: password() } })));
    return render(header("PassAway passkey"), siteLine, info.userName && h("p", { class: "muted" }, `Account: ${info.userName}`), verification, save, native, cancel, errors.box);
  }

  render(
    header("PassAway passkey"),
    siteLine,
    verification,
    info.candidates.length === 0
      ? h("p", { class: "muted" }, "No PassAway passkey for this site.")
      : h(
          "div",
          { class: "list" },
          ...info.candidates.map((c) => entry(c.username ?? "Passkey", info.rpId, () => decide({ type: "passkeyDecision", requestId, decision: { action: "use", itemId: c.id, password: password() } }).catch((e) => errors.show(e)))),
        ),
    native,
    cancel,
    errors.box,
  );
}

start();
