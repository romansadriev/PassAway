param([int]$ProcessId, [string]$Text, [int]$TimeoutSeconds = 30)
# Answers the native Save/Open dialog owned by $ProcessId: puts $Text into the
# file-name box and confirms, using window messages (no keystrokes, so it does
# not depend on which window has focus).
#
# Playwright drives PassAway's WebView; these dialogs are Windows windows,
# because PassAway opens them from Rust on purpose — the UI never handles
# file paths.
$ErrorActionPreference = "Stop"

Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class D {
  public delegate bool EnumProc(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr p);
  [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int max);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, string l);
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);

  /// The dialog window of this process ("#32770"), if one is open.
  public static IntPtr Dialog(uint pid) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, p) => {
      uint owner; GetWindowThreadProcessId(h, out owner);
      if (owner != pid || !IsWindowVisible(h)) return true;
      var sb = new StringBuilder(64); GetClassName(h, sb, 64);
      if (sb.ToString() == "#32770") { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }

  /// A visible descendant with this control id (GetDlgItem sees direct children only).
  public static IntPtr Control(IntPtr dialog, int id) {
    IntPtr found = IntPtr.Zero;
    EnumChildWindows(dialog, (c, p) => {
      if (GetDlgCtrlID(c) == id && IsWindowVisible(c)) { found = c; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }

  /// The visible edit control of the dialog, whatever its id (the Save and
  /// Open dialogs number the file-name box differently).
  public static IntPtr Edit(IntPtr dialog) {
    IntPtr found = IntPtr.Zero;
    EnumChildWindows(dialog, (c, p) => {
      var sb = new StringBuilder(64); GetClassName(c, sb, 64);
      if (sb.ToString() == "Edit" && IsWindowVisible(c)) { found = c; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
"@

$WM_SETTEXT = 0x000C
$WM_COMMAND = 0x0111
$WM_KEYDOWN = 0x0100
$WM_KEYUP = 0x0101
$BM_CLICK = 0x00F5
$VK_RETURN = 0x0D
$DEFAULT_BUTTON = 1   # Save / Open

function Wait-Closed([IntPtr]$dialog, [int]$seconds) {
  $until = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $until) {
    if (-not [D]::IsWindow($dialog) -or -not [D]::IsWindowVisible($dialog)) { return $true }
    Start-Sleep -Milliseconds 200
  }
  return $false
}

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
do {
  $dialog = [D]::Dialog([uint32]$ProcessId)
  if ($dialog -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 250
} while ((Get-Date) -lt $deadline)
if ($dialog -eq [IntPtr]::Zero) { Write-Error "no file dialog appeared for process $ProcessId"; exit 1 }

$edit = [D]::Edit($dialog)
if ($edit -eq [IntPtr]::Zero) { Write-Error "file dialog has no visible file-name box"; exit 1 }
[D]::SendMessage($edit, $WM_SETTEXT, [IntPtr]::Zero, $Text) | Out-Null
Start-Sleep -Milliseconds 300

# Enter in the file-name box is what a person would press; the other two are
# fallbacks for dialogs that ignore posted keys.
[D]::PostMessage($edit, $WM_KEYDOWN, [IntPtr]$VK_RETURN, [IntPtr]::Zero) | Out-Null
[D]::PostMessage($edit, $WM_KEYUP, [IntPtr]$VK_RETURN, [IntPtr]::Zero) | Out-Null
if (Wait-Closed $dialog 6) { "dialog answered (Enter)"; exit 0 }

[D]::SendMessage($dialog, $WM_COMMAND, [IntPtr]$DEFAULT_BUTTON, [IntPtr]::Zero) | Out-Null
if (Wait-Closed $dialog 6) { "dialog answered (IDOK)"; exit 0 }

$button = [D]::Control($dialog, $DEFAULT_BUTTON)
if ($button -ne [IntPtr]::Zero) {
  [D]::SendMessage($button, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
  if (Wait-Closed $dialog 6) { "dialog answered (button)"; exit 0 }
}

Write-Error "the file dialog stayed open"
exit 1
