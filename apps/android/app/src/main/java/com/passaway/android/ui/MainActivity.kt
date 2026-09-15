package com.passaway.android.ui

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.Row
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.passaway.android.BuildConfig
import com.passaway.android.security.GoogleSignIn
import com.passaway.android.vault.VaultRepository
import com.passaway.android.vault.VaultStatus

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow(this)
        setContent { PassAwayTheme { PassAwayRoot(this) } }
    }
}

/**
 * Vault screens: no screenshots / recents thumbnails (release builds), no
 * touches while another app's window covers ours, and other apps' overlays
 * hidden while PassAway is in front (tapjacking, ТЗ.md section F).
 */
fun secureWindow(activity: FragmentActivity) {
    if (!BuildConfig.DEBUG) activity.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    if (Build.VERSION.SDK_INT >= 31) activity.window.setHideOverlayWindows(true)
    activity.window.decorView.filterTouchesWhenObscured = true
}

@Composable
fun PassAwayRoot(activity: FragmentActivity) {
    val repo = remember { VaultRepository.get(activity) }
    val status by repo.status.collectAsStateWithLifecycle()
    var recoveryWords by remember { mutableStateOf<String?>(null) }
    var recovering by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { repo.refreshStatus() }

    val words = recoveryWords
    when {
        words != null -> RecoveryWordsScreen(words) { recoveryWords = null }
        status.differentVault -> DifferentVaultScreen(repo, status)
        status.pendingJoin -> JoinScreen(repo, status)
        !status.vaultExists -> WelcomeScreen(repo, activity, status) { recoveryWords = it }
        !status.unlocked && recovering -> RecoverScreen(repo) { recovering = false }
        !status.unlocked -> Screen("PassAway") {
            status.sync.email?.let { Muted(it) }
            UnlockPanel(repo, activity, status, onUnlocked = {}, onRecover = { recovering = true })
        }
        else -> VaultScreen(repo, activity, status)
    }
}

@Composable
private fun WelcomeScreen(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus, onCreated: (String) -> Unit) {
    val action = rememberActionState()
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }

    Screen("PassAway") {
        Section("Use your existing vault") {
            if (status.sync.configured) {
                Muted("Sign in with the account your vault syncs with on your other devices.")
                SignInBlock(repo, activity, status)
            } else {
                Muted("To use the same vault as on your computer, set up sync first (docs/SYNC-SETUP.md).")
                SyncConfigBlock(repo)
            }
        }
        Section("Or create a new vault") {
            PasswordField(password, { password = it }, "Master password (12+ characters)")
            Muted("Four or more unrelated words work well. Easy-to-guess passwords are rejected.")
            PasswordField(confirm, { confirm = it }, "Confirm master password")
            Button(
                onClick = {
                    action.run {
                        require(password == confirm) { "Passwords do not match" }
                        onCreated(repo.createVault(password))
                    }
                },
                enabled = !action.busy && password.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(if (action.busy) "Creating…" else "Create vault") }
            ErrorText(action.error)
        }
    }
}

@Composable
fun SignInBlock(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus, label: String = "Sign in with Google") {
    val action = rememberActionState()
    var email by remember { mutableStateOf("") }
    if (status.sync.emulator) {
        TextInput(email, { email = it }, "Test account email (emulator)")
        Button(onClick = { action.run { action.info = describeNext(repo.emulatorSignIn(email)) } }, enabled = !action.busy && "@" in email, modifier = Modifier.fillMaxWidth()) {
            Text(if (action.busy) "Signing in…" else "Sign in (emulator)")
        }
    } else {
        Button(
            onClick = {
                action.run {
                    val clientId = repo.googleWebClientId() ?: error("Google sign-in isn't configured: add googleWebClientId to the sync settings")
                    action.info = describeNext(repo.signInWithGoogle(GoogleSignIn.idToken(activity, clientId)))
                }
            },
            enabled = !action.busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (action.busy) "Signing in…" else label) }
    }
    InfoText(action.info)
    ErrorText(action.error)
}

private fun describeNext(next: String) = when (next) {
    "unlock" -> "Signed in. Unlock your vault to start syncing."
    "create" -> "Signed in. This account has no vault yet — create one below and it will be uploaded."
    "synced" -> "Signed in and synced."
    else -> "Signed in."
}

@Composable
fun SyncConfigBlock(repo: VaultRepository) {
    val action = rememberActionState()
    var json by remember { mutableStateOf("") }
    TextInput(json, { json = it }, "Firebase config JSON", singleLine = false, minLines = 3)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        TextButton(onClick = { json = """{"project_id": "demo-passaway", "api_key": "emulator", "emulator_host": "10.0.2.2"}""" }) {
            Text("Use emulator")
        }
        Button(onClick = { action.run { repo.setSyncConfig(json) } }, enabled = !action.busy && json.isNotBlank()) { Text("Save sync settings") }
    }
    ErrorText(action.error)
}

@Composable
private fun RecoveryWordsScreen(words: String, onDone: () -> Unit) {
    var confirmed by remember { mutableStateOf(false) }
    Screen("Recovery kit") {
        Text("Write these 12 words down on paper and keep them offline. They are the only way back in if you forget the master password, and they give full access to your vault.")
        Section {
            words.split(" ").chunked(3).forEachIndexed { row, chunk ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    chunk.forEachIndexed { i, word -> MonoText("${row * 3 + i + 1}. $word") }
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
            Text("I've written the words down")
        }
        Button(onClick = onDone, enabled = confirmed, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
    }
}

@Composable
private fun RecoverScreen(repo: VaultRepository, onDone: () -> Unit) {
    val action = rememberActionState()
    var words by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    Screen("Recover vault") {
        TextInput(words, { words = it }, "12 recovery words", singleLine = false, minLines = 3)
        PasswordField(password, { password = it }, "New master password")
        Button(
            onClick = { action.run { repo.recover(words.trim().lowercase().split(Regex("\\s+")).joinToString(" "), password); onDone() } },
            enabled = !action.busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Reset master password") }
        ErrorText(action.error)
        TextButton(onClick = onDone) { Text("Back") }
    }
}

@Composable
private fun JoinScreen(repo: VaultRepository, status: VaultStatus) {
    val action = rememberActionState()
    var password by remember { mutableStateOf("") }
    Screen("PassAway") {
        Text("Signed in as ${status.sync.email ?: "your account"}. Enter the master password of the vault you use on your other devices.")
        PasswordField(password, { password = it }, "Account vault's master password")
        Button(onClick = { action.run { repo.joinAccountVault(password) } }, enabled = !action.busy && password.isNotEmpty(), modifier = Modifier.fillMaxWidth()) {
            Text(if (action.busy) "Unlocking…" else "Unlock account vault")
        }
        ErrorText(action.error)
    }
}

@Composable
private fun DifferentVaultScreen(repo: VaultRepository, status: VaultStatus) {
    val action = rememberActionState()
    var confirming by remember { mutableStateOf(false) }
    Screen("Different vault") {
        Text("${status.sync.email ?: "This account"} already has a vault, and it isn't the one on this device.")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { confirming = true }, modifier = Modifier.fillMaxWidth()) { Text("Use the account's vault") }
            OutlinedButton(onClick = { action.run { repo.signOut() } }, modifier = Modifier.fillMaxWidth()) { Text("Keep this device's vault") }
        }
        ErrorText(action.error)
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Replace this device's vault?") },
            text = { Text("The vault stored only on this device will be removed. Export a backup first if it holds anything you need.") },
            confirmButton = { TextButton(onClick = { confirming = false; action.run { repo.useAccountVault() } }) { Text("Replace") } },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
}
