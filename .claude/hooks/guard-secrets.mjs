#!/usr/bin/env node
// PreToolUse guard for AI coding assistants (Claude Code) working on PassAway.
//
// Vault data is encrypted at rest and never leaves the device unencrypted.
// What remains within an assistant's reach on this machine is refused here:
// the real vault folder, the Android signing key, the clipboard, DPAPI
// decryption, process memory dumps, debugging ports on the real app, the
// Android app's private data and the extension's own pages.
//
// This is a guardrail against mistakes, not a sandbox (see SECURITY.md): the
// app itself also refuses debugging and screen capture on a real vault.

import { readFileSync } from "node:fs";

const SECRET_PATHS = [
  [/appdata[\\/]+roaming[\\/]+com\.passaway\.desktop/i, "the real PassAway desktop vault"],
  [/(^|[\\/"'\s=~])\.passaway([\\/"'\s]|$)/i, "the PassAway signing-key folder (~/.passaway)"],
  [/keystore\.properties/i, "Android signing passwords (keystore.properties)"],
  [/\.(jks|keystore|p12|pfx)\b/i, "a signing key file"],
  [/(local|sync) extension settings/i, "browser extension storage"],
  [/\/data\/(data|user\/\d+)\/com\.passaway/i, "the Android app's private data"],
];

const SECRET_COMMANDS = [
  [/com\.passaway\.desktop/i, "the real PassAway desktop vault"],
  [
    /get-clipboard|clipboard\]::get|getclipboarddata|pbpaste|xclip\s+-o|xsel\s+(-o|--output)|wl-paste|\bcmd\s+clipboard\b|clipboard\.read/i,
    "the clipboard (it may hold a copied password)",
  ],
  [/protecteddata\]::unprotect|cryptunprotectdata|mimikatz|dpapi::/i, "DPAPI decryption"],
  [/procdump|minidump|comsvcs|createdump|dotnet-dump|\bgcore\b/i, "a process memory dump"],
  [/run-as\s+com\.passaway|adb(\s+-s\s+\S+)?\s+(backup|pull\s+\/data)|\bbmgr\b/i, "the Android app's private data"],
];

const GUARD_FILES = /\.claude[\\/]+(settings(\.local)?\.json|hooks([\\/]|$))/i;
const READ_ONLY_TOOLS = new Set(["Read", "Grep", "Glob"]);

function respond(decision, reason) {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: decision, permissionDecisionReason: reason } }));
  process.exit(0);
}

const deny = (what) =>
  respond(
    "deny",
    `Blocked by PassAway's secret guard: this would touch ${what}. ` +
      "Reproduce with a throwaway test vault (PASSAWAY_DATA_DIR) and made-up data, or ask the user for the diagnostic report. See CLAUDE.md.",
  );

let call;
try {
  call = JSON.parse(readFileSync(0, "utf8"));
} catch {
  respond("ask", "PassAway's secret guard could not read this tool call.");
}

const tool = String(call.tool_name ?? "");
const args = call.tool_input ?? {};

// Quotes, backticks and carets are common ways commands get split up.
const spellings = (values) => values.filter((v) => typeof v === "string").flatMap((v) => [v, v.replace(/["'`^]/g, "")]);
const paths = spellings([args.file_path, args.path, args.notebook_path, tool === "Glob" ? args.pattern : undefined]);
const commands = spellings([args.command]);
const everything = [...paths, ...commands];

for (const [pattern, what] of SECRET_PATHS) if (everything.some((t) => pattern.test(t))) deny(what);
for (const [pattern, what] of SECRET_COMMANDS) if (commands.some((t) => pattern.test(t))) deny(what);
if (commands.some((t) => /remote-debugging/i.test(t)) && !commands.some((t) => /PASSAWAY_DATA_DIR/.test(t))) {
  deny("a debugging port that can read an unlocked vault");
}
if (tool.startsWith("mcp__") && /chrome-extension:\/\//i.test(JSON.stringify(args))) deny("the PassAway extension's own pages");
if (!READ_ONLY_TOOLS.has(tool) && everything.some((t) => GUARD_FILES.test(t))) {
  respond("ask", "This changes PassAway's secret guard for AI assistants. Allow only if you asked for this change yourself.");
}
process.exit(0);
