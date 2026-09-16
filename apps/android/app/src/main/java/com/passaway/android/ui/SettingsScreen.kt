package com.passaway.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.passaway.android.PassAwayApp
import com.passaway.android.security.BiometricUnlock
import com.passaway.android.vault.VaultRepository
import com.passaway.android.vault.VaultStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
fun SettingsScreen(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus, onClose: () -> Unit) {
    Screen("Settings", actions = { TextButton(onClick = onClose) { Text("Done") } }) {
        IntegrationSection(activity)
        SecuritySection(repo, activity, status)
        SyncSection(repo, activity, status)
        DataSection(repo, activity)
        DiagnosticsSection(repo, activity, status)
    }
}

@Composable
private fun DiagnosticsSection(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus) {
    val action = rememberActionState()
    var report by remember { mutableStateOf<String?>(null) }
    Section("Diagnostics") {
        Muted(
            "Found a bug? Share this report instead of screenshots: versions, settings, item counts and sync errors — never your " +
                "passwords, item names, usernames, URLs or notes. Nobody helping you ever needs your master password or recovery words.",
        )
        OutlinedButton(onClick = { action.run { report = diagnosticReport(repo, activity, status) } }, enabled = !action.busy, modifier = Modifier.fillMaxWidth()) {
            Text("Show diagnostic report")
        }
        report?.let { text ->
            SelectionContainer { Text(text, fontFamily = FontFamily.Monospace) }
            TextButton(onClick = {
                activity.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("PassAway diagnostic report", text))
            }) { Text("Copy report") }
        }
        ErrorText(action.error)
    }
}

/** Plain-text bug report from non-secret fields only: no e-mail, no item contents. */
private suspend fun diagnosticReport(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus): String {
    val appVersion = runCatching { activity.packageManager.getPackageInfo(activity.packageName, 0).versionName }.getOrNull() ?: "unknown"
    val sync = status.sync
    val lines = mutableListOf(
        "PassAway diagnostic report (no passwords, item names, usernames, URLs or notes)",
        "app: PassAway Android $appVersion (Android ${Build.VERSION.RELEASE}, API ${Build.VERSION.SDK_INT})",
        "vault: ${if (repo.isUnlocked()) "unlocked" else "locked"}",
        "biometric unlock: ${status.deviceUnlockEnabled}",
        "lock after leaving: ${PassAwayApp.backgroundLockSeconds(activity)} s",
        "sync: ${if (!sync.configured) "not configured" else if (sync.emulator) "local emulator" else "Firebase"}, signed in: ${sync.signedIn}",
        "last sync: ${sync.lastSuccessAt?.let { formatAgo(it) } ?: "never"}",
        "sync error: ${sync.lastError ?: "none"}",
        "needs sign-in: ${sync.needsSignIn}",
        "unresolved conflicts: ${sync.conflicts}",
    )
    if (repo.isUnlocked()) {
        val d = JSONObject(repo.diagnostics())
        val methods = d.getJSONArray("unlock_methods").let { array -> (0 until array.length()).joinToString(", ") { array.getString(it) } }
        lines += "items: ${d.getInt("logins")} logins, ${d.getInt("notes")} notes, ${d.getInt("cards")} cards, " +
            "${d.getInt("passkeys")} passkeys, ${d.getInt("unreadable_items")} unreadable"
        lines += "core ${d.getString("core_version")}: KDF ${d.getString("kdf_profile")}, unlock methods $methods, " +
            "metadata authenticated: ${d.getBoolean("metadata_authenticated")}"
    }
    return lines.joinToString("\n")
}

@Composable
private fun IntegrationSection(activity: FragmentActivity) {
    Section("Autofill & passkeys") {
        Muted("Let PassAway fill logins in apps and browsers, and act as your passkey provider.")
        Button(
            onClick = {
                activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:${activity.packageName}")))
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Use PassAway for autofill") }
        if (Build.VERSION.SDK_INT >= 34) {
            OutlinedButton(
                onClick = {
                    val intent = Intent("android.settings.CREDENTIAL_PROVIDER").setData(Uri.parse("package:${activity.packageName}"))
                    runCatching { activity.startActivity(intent) }.onFailure { activity.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Use PassAway for passkeys") }
        }
    }
}

@Composable
private fun SecuritySection(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus) {
    val action = rememberActionState()
    val biometric = remember { BiometricUnlock(activity) }
    var lockSeconds by remember { mutableIntStateOf(PassAwayApp.backgroundLockSeconds(activity)) }
    var current by remember { mutableStateOf("") }
    var next by remember { mutableStateOf("") }

    Section("Security") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Biometric unlock", modifier = Modifier.weight(1f))
            Switch(
                checked = status.deviceUnlockEnabled && biometric.hasStoredKey(),
                enabled = !action.busy && (biometric.isAvailable() || status.deviceUnlockEnabled),
                onCheckedChange = { enable ->
                    action.run {
                        if (enable) {
                            val deviceKey = repo.enableDeviceUnlock()
                            try {
                                biometric.enroll(activity, deviceKey)
                            } catch (e: Throwable) {
                                repo.disableDeviceUnlock()
                                throw e
                            }
                        } else {
                            biometric.clear()
                            repo.disableDeviceUnlock()
                        }
                    }
                },
            )
        }
        Muted(
            if (biometric.isAvailable()) {
                "Adding a new fingerprint or face on this phone turns biometric unlock off until you unlock with the master password again."
            } else {
                "Set up a strong biometric (fingerprint or face) on this phone to use biometric unlock."
            },
        )

        Muted("Lock after leaving PassAway")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(30 to "30 s", 60 to "1 min", 300 to "5 min").forEach { (seconds, label) ->
                val selected = seconds == lockSeconds
                val onClick = {
                    lockSeconds = seconds
                    PassAwayApp.setBackgroundLockSeconds(activity, seconds)
                }
                if (selected) Button(onClick = onClick) { Text(label) } else OutlinedButton(onClick = onClick) { Text(label) }
            }
        }
        Muted("The vault also locks immediately when the screen turns off.")

        Text("Change master password")
        PasswordField(current, { current = it }, "Current password")
        PasswordField(next, { next = it }, "New password (12+ characters)")
        Button(
            onClick = {
                action.run {
                    repo.changeMasterPassword(current, next)
                    current = ""
                    next = ""
                    action.info = "Master password changed."
                }
            },
            enabled = !action.busy && current.isNotEmpty() && next.isNotEmpty(),
        ) { Text("Change password") }
        InfoText(action.info)
        ErrorText(action.error)
    }
}

@Composable
private fun SyncSection(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus) {
    val action = rememberActionState()
    Section("Sync") {
        when {
            !status.sync.configured -> SyncConfigBlock(repo)
            !status.sync.signedIn || status.sync.needsSignIn -> {
                status.sync.email?.let { Muted("Account: $it") }
                SignInBlock(repo, activity, status, label = if (status.sync.needsSignIn) "Sign in again" else "Sign in with Google")
            }
            else -> {
                Text("Signed in as ${status.sync.email ?: "your account"}")
                status.sync.lastSuccessAt?.let { Muted("Last synced ${formatAgo(it)}") }
                ErrorText(status.sync.lastError)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { action.run { repo.syncNow() } }, enabled = !action.busy) { Text(if (action.busy) "Syncing…" else "Sync now") }
                    OutlinedButton(onClick = { action.run { repo.signOut() } }, enabled = !action.busy) { Text("Sign out") }
                }
            }
        }
        if (status.sync.configured) {
            TextButton(onClick = { action.run { repo.clearSyncConfig() } }) { Text("Remove sync settings") }
        }
        ErrorText(action.error)
    }
}

@Composable
private fun DataSection(repo: VaultRepository, activity: FragmentActivity) {
    val action = rememberActionState()
    var csvPassword by remember { mutableStateOf("") }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            action.run {
                val content = withContext(Dispatchers.IO) {
                    activity.contentResolver.openInputStream(uri)!!.use { it.readBytes().toString(Charsets.UTF_8) }
                }
                val summary = repo.importFile(content)
                action.info = "Imported ${summary.imported} item(s), ${summary.duplicates} duplicates skipped. Delete the export file now — it contains plain-text passwords."
            }
        }
    }
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) {
            action.run {
                val json = repo.exportEncrypted()
                withContext(Dispatchers.IO) { activity.contentResolver.openOutputStream(uri)!!.use { it.write(json.toByteArray()) } }
                action.info = "Encrypted backup saved. It still needs your master password to open."
            }
        }
    }
    val csvLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
        if (uri != null) {
            action.run {
                val csv = repo.exportCsv(csvPassword)
                withContext(Dispatchers.IO) { activity.contentResolver.openOutputStream(uri)!!.use { it.write(csv.toByteArray()) } }
                csvPassword = ""
                action.info = "CSV saved. It holds your passwords in plain text — delete it once the other manager has imported it."
            }
        }
    }
    Section("Import & backup") {
        Muted("Import Bitwarden JSON, Chrome/Edge CSV or KeePass XML/CSV exports.")
        Button(onClick = { importLauncher.launch(arrayOf("application/json", "text/csv", "text/comma-separated-values", "text/xml", "application/xml", "*/*")) }, modifier = Modifier.fillMaxWidth()) {
            Text("Import from file")
        }
        OutlinedButton(onClick = { exportLauncher.launch("passaway-backup.json") }, modifier = Modifier.fillMaxWidth()) {
            Text("Export encrypted backup")
        }
        Muted(
            "Moving to another password manager? A readable CSV (Bitwarden's columns) exports your logins and notes. " +
                "Anyone who opens that file sees every password — delete it once the other manager has imported it. Passkeys can't be exported.",
        )
        PasswordField(csvPassword, { csvPassword = it }, "Master password")
        OutlinedButton(
            onClick = { csvLauncher.launch("passaway-passwords.csv") },
            enabled = !action.busy && csvPassword.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Export passwords as CSV") }
        InfoText(action.info)
        ErrorText(action.error)
    }
}
