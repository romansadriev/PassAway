// node .claude/hooks/guard-secrets.test.mjs
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const hook = fileURLToPath(new URL("./guard-secrets.mjs", import.meta.url));

function decide(tool_name, tool_input) {
  const result = spawnSync(process.execPath, [hook], { input: JSON.stringify({ tool_name, tool_input }), encoding: "utf8" });
  if (result.status !== 0) throw new Error(`hook exited with ${result.status}: ${result.stderr}`);
  return result.stdout ? JSON.parse(result.stdout).hookSpecificOutput.permissionDecision : "allow";
}

const cases = [
  // Real secrets
  ["deny", "Read", { file_path: "C:\\Users\\roman\\AppData\\Roaming\\com.passaway.desktop\\profiles\\local\\meta.json" }],
  ["deny", "Glob", { pattern: "**/*", path: "C:/Users/roman/AppData/Roaming/com.passaway.desktop" }],
  ["deny", "Bash", { command: "ls \"$APPDATA/com.passaway.desktop\"" }],
  ["deny", "PowerShell", { command: "Get-ChildItem \"$env:APPDATA\\com.pass'+'away.desktop\"".replace("'+'", "") }],
  ["deny", "Bash", { command: "cat ~/.passaway/android-release.jks | base64" }],
  ["deny", "PowerShell", { command: "Get-Content $env:USERPROFILE\\.passaway\\android-release.jks" }],
  ["deny", "Read", { file_path: "C:\\Users\\roman\\Desktop\\PassAway\\apps\\android\\keystore.properties" }],
  ["deny", "Glob", { pattern: "**/*.jks" }],
  ["deny", "PowerShell", { command: "Get-Clipboard" }],
  ["deny", "PowerShell", { command: "powershell -c \"Get-Clip\"\"board\"" }],
  ["deny", "Bash", { command: "powershell.exe -command '[System.Windows.Forms.Clipboard]::GetText()'" }],
  ["deny", "PowerShell", { command: "[System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, 'CurrentUser')" }],
  ["deny", "Bash", { command: "procdump -ma desktop.exe dump.dmp" }],
  ["deny", "PowerShell", { command: "rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump 1234 out.dmp full" }],
  ["deny", "Bash", { command: "adb shell run-as com.passaway.android cat files/vault/meta.json" }],
  ["deny", "Bash", { command: "adb -s emulator-5554 backup -f pa.ab com.passaway.android" }],
  ["deny", "PowerShell", { command: "$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS='--remote-debugging-port=9222'; & target\\release\\desktop.exe" }],
  ["deny", "mcp__claude-in-chrome__navigate", { url: "chrome-extension://abcdefghijklmnop/popup.html", tabId: 1 }],
  // Normal development
  ["allow", "Read", { file_path: "C:\\Users\\roman\\Desktop\\PassAway\\core\\src\\app\\mod.rs" }],
  ["allow", "Grep", { pattern: "password", path: "C:\\Users\\roman\\Desktop\\PassAway\\core\\src" }],
  ["allow", "Edit", { file_path: "C:\\Users\\roman\\Desktop\\PassAway\\apps\\android\\app\\build.gradle.kts", old_string: "a", new_string: "b" }],
  ["allow", "Bash", { command: "cargo test -p passaway-core" }],
  ["allow", "PowerShell", { command: ".\\gradlew.bat assembleRelease --console=plain" }],
  ["allow", "Bash", { command: "PASSAWAY_DATA_DIR=/tmp/pa WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333 node apps/extension/test/cross-client-sync.mjs" }],
  ["allow", "Bash", { command: "node apps/extension/test/cross-client-sync.mjs" }],
  ["allow", "mcp__claude-in-chrome__navigate", { url: "https://example.com", tabId: 1 }],
  // Changing the guard itself needs the user's confirmation
  ["ask", "Edit", { file_path: "C:\\Users\\roman\\Desktop\\PassAway\\.claude\\settings.json", old_string: "a", new_string: "b" }],
  ["ask", "Write", { file_path: "C:/Users/roman/Desktop/PassAway/.claude/hooks/guard-secrets.mjs", content: "" }],
  ["ask", "Bash", { command: "rm -rf .claude/hooks" }],
  ["allow", "Read", { file_path: "C:\\Users\\roman\\Desktop\\PassAway\\.claude\\settings.json" }],
];

let failed = 0;
for (const [expected, tool, input] of cases) {
  const actual = decide(tool, input);
  if (actual !== expected) {
    failed++;
    console.error(`FAIL ${tool} ${JSON.stringify(input)}: expected ${expected}, got ${actual}`);
  }
}
console.log(`${cases.length - failed}/${cases.length} guard cases passed`);
process.exit(failed ? 1 : 0);
