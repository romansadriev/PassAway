package com.passaway.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.passaway.android.security.SecureClipboard
import com.passaway.android.vault.ItemDetail
import com.passaway.android.vault.ItemKind
import com.passaway.android.vault.ItemSummary
import com.passaway.android.vault.Json
import com.passaway.android.vault.TotpCode
import com.passaway.android.vault.VaultRepository
import com.passaway.android.vault.VaultStatus
import kotlinx.coroutines.delay

private sealed interface Page {
    data object List : Page
    data class Detail(val id: String) : Page
    data class Edit(val kind: ItemKind, val id: String?) : Page
    data object Settings : Page
}

@Composable
fun VaultScreen(repo: VaultRepository, activity: FragmentActivity, status: VaultStatus) {
    var page by remember { mutableStateOf<Page>(Page.List) }
    BackHandler(enabled = page != Page.List) { page = Page.List }

    // Background sync while the app is open and signed in.
    LaunchedEffect(status.sync.signedIn) {
        while (status.sync.signedIn) {
            runCatching { repo.syncNow() }
            delay(5 * 60 * 1000L)
        }
    }

    when (val current = page) {
        Page.List -> VaultList(repo, status, open = { page = it })
        is Page.Detail -> ItemDetailScreen(repo, current.id, onEdit = { kind -> page = Page.Edit(kind, current.id) }, onClose = { page = Page.List })
        is Page.Edit -> ItemEditScreen(repo, current.kind, current.id, onSaved = { page = Page.Detail(it) }, onCancel = { page = if (current.id != null) Page.Detail(current.id) else Page.List })
        Page.Settings -> SettingsScreen(repo, activity, status, onClose = { page = Page.List })
    }
}

@Composable
private fun VaultList(repo: VaultRepository, status: VaultStatus, open: (Page) -> Unit) {
    val revision by repo.revision.collectAsStateWithLifecycle()
    var items by remember { mutableStateOf<List<ItemSummary>>(emptyList()) }
    var query by remember { mutableStateOf("") }
    val action = rememberActionState()

    LaunchedEffect(revision) { runCatching { items = repo.items() } }

    Screen("PassAway", scrollable = false, actions = {
        TextButton(onClick = { open(Page.Settings) }) { Text("Settings") }
        TextButton(onClick = { repo.lock() }) { Text("Lock") }
    }) {
        if (status.sync.signedIn) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Muted(
                    when {
                        status.sync.lastError != null -> "Sync problem: ${status.sync.lastError}"
                        status.sync.lastSuccessAt != null -> "Synced ${formatAgo(status.sync.lastSuccessAt)}"
                        else -> "Not synced yet"
                    },
                )
                TextButton(onClick = { action.run { repo.syncNow() } }, enabled = !action.busy) { Text(if (action.busy) "Syncing…" else "Sync now") }
            }
        }
        if (status.sync.conflicts > 0 || status.sync.passwordChangedElsewhere) {
            Section {
                if (status.sync.passwordChangedElsewhere) Text("Your master password was changed on another device.")
                if (status.sync.conflicts > 0) Text("${status.sync.conflicts} item(s) were edited on two devices at once. Nothing was lost: your version was kept as a \"(conflict copy)\" item.")
                TextButton(onClick = { action.run { repo.acknowledgeSyncNotices() } }) { Text("Dismiss") }
            }
        }
        TextInput(query, { query = it }, "Search")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { open(Page.Edit(ItemKind.LOGIN, null)) }) { Text("+ Login") }
            OutlinedButton(onClick = { open(Page.Edit(ItemKind.NOTE, null)) }) { Text("+ Note") }
            OutlinedButton(onClick = { open(Page.Edit(ItemKind.CARD, null)) }) { Text("+ Card") }
        }
        ErrorText(action.error)
        val visible = items.filter { query.isBlank() || "${it.title} ${it.subtitle} ${it.url.orEmpty()}".contains(query.trim(), ignoreCase = true) }
        if (visible.isEmpty()) Muted(if (items.isEmpty()) "Your vault is empty." else "Nothing matches.")
        LazyColumn(Modifier.fillMaxWidth()) {
            items(visible, key = { it.id }) { item ->
                Column(
                    Modifier
                        .fillMaxWidth()
                        .clickable { open(Page.Detail(item.id)) }
                        .padding(vertical = 10.dp),
                ) {
                    Text(item.title, style = MaterialTheme.typography.titleMedium)
                    Muted(listOf(kindLabel(item.kind), item.subtitle).filter { it.isNotBlank() }.joinToString(" · "))
                }
                HorizontalDivider()
            }
        }
    }
}

private fun kindLabel(kind: ItemKind) = when (kind) {
    ItemKind.LOGIN -> "Login"
    ItemKind.NOTE -> "Note"
    ItemKind.CARD -> "Card"
    ItemKind.PASSKEY -> "Passkey"
}

fun formatAgo(seconds: Long): String {
    val diff = System.currentTimeMillis() / 1000 - seconds
    return when {
        diff < 60 -> "just now"
        diff < 3600 -> "${diff / 60} min ago"
        diff < 86400 -> "${diff / 3600} h ago"
        else -> "${diff / 86400} d ago"
    }
}

@Composable
private fun FieldRow(label: String, value: String, secret: Boolean = false) {
    val context = LocalContext.current
    var shown by remember(value) { mutableStateOf(!secret) }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Muted(label)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (shown) value else "••••••••", modifier = Modifier.weight(1f))
            if (secret) TextButton(onClick = { shown = !shown }) { Text(if (shown) "Hide" else "Show") }
            TextButton(onClick = { SecureClipboard.copy(context, value) }) { Text("Copy") }
        }
    }
}

@Composable
private fun TotpRow(repo: VaultRepository, id: String) {
    val context = LocalContext.current
    var code by remember { mutableStateOf<TotpCode?>(null) }
    LaunchedEffect(id) {
        while (true) {
            code = runCatching { repo.totp(id) }.getOrNull()
            delay(1000)
        }
    }
    val current = code ?: return
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Muted("2FA code")
        Row(verticalAlignment = Alignment.CenterVertically) {
            MonoText(current.code.chunked(3).joinToString(" "))
            Text("  ${current.remainingSeconds}s", modifier = Modifier.weight(1f))
            TextButton(onClick = { SecureClipboard.copy(context, current.code) }) { Text("Copy") }
        }
        LinearProgressIndicator(progress = { current.remainingSeconds / current.period.toFloat() }, modifier = Modifier.fillMaxWidth())
    }
}

@Composable
private fun ItemDetailScreen(repo: VaultRepository, id: String, onEdit: (ItemKind) -> Unit, onClose: () -> Unit) {
    val revision by repo.revision.collectAsStateWithLifecycle()
    var item by remember { mutableStateOf<ItemDetail?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    val action = rememberActionState()

    LaunchedEffect(id, revision) {
        item = runCatching { repo.item(id) }.getOrNull()
        if (item == null) onClose()
    }
    val current = item ?: return

    Screen(current.title, actions = { TextButton(onClick = onClose) { Text("Back") } }) {
        Section {
            when (current) {
                is ItemDetail.Login -> {
                    if (current.username.isNotEmpty()) FieldRow("Username", current.username)
                    FieldRow("Password", current.password, secret = true)
                    if (current.totpSecret != null) TotpRow(repo, current.id)
                    current.url?.let { FieldRow("Website", it) }
                    current.notes?.let { FieldRow("Notes", it) }
                }
                is ItemDetail.Note -> FieldRow("Note", current.content)
                is ItemDetail.Card -> {
                    FieldRow("Cardholder", current.cardholderName)
                    FieldRow("Number", current.number, secret = true)
                    FieldRow("Expiry", current.expiry)
                    FieldRow("CVV", current.cvv, secret = true)
                    current.notes?.let { FieldRow("Notes", it) }
                }
                is ItemDetail.Passkey -> {
                    FieldRow("Site", current.title)
                    current.username?.let { FieldRow("Account", it) }
                    Muted("Used automatically when an app or website asks for a passkey (PassAway must be enabled as a passkey provider in Settings).")
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val kind = when (current) {
                is ItemDetail.Login -> ItemKind.LOGIN
                is ItemDetail.Note -> ItemKind.NOTE
                is ItemDetail.Card -> ItemKind.CARD
                is ItemDetail.Passkey -> null
            }
            if (kind != null) Button(onClick = { onEdit(kind) }) { Text("Edit") }
            OutlinedButton(onClick = { confirmDelete = true }) { Text("Delete") }
        }
        ErrorText(action.error)
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete “${current.title}”?") },
            text = { Text("It also disappears from your other devices after they sync.") },
            confirmButton = { TextButton(onClick = { confirmDelete = false; action.run { repo.delete(id); onClose() } }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun ItemEditScreen(repo: VaultRepository, kind: ItemKind, id: String?, onSaved: (String) -> Unit, onCancel: () -> Unit) {
    val action = rememberActionState()
    var loaded by remember { mutableStateOf(id == null) }
    var title by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var content by remember { mutableStateOf("") }
    var holder by remember { mutableStateOf("") }
    var number by remember { mutableStateOf("") }
    var expiry by remember { mutableStateOf("") }
    var cvv by remember { mutableStateOf("") }

    LaunchedEffect(id) {
        if (id == null) return@LaunchedEffect
        when (val item = repo.item(id)) {
            is ItemDetail.Login -> { title = item.title; username = item.username; password = item.password; url = item.url.orEmpty(); totp = item.totpSecret.orEmpty(); notes = item.notes.orEmpty() }
            is ItemDetail.Note -> { title = item.title; content = item.content }
            is ItemDetail.Card -> { title = item.title; holder = item.cardholderName; number = item.number; expiry = item.expiry; cvv = item.cvv; notes = item.notes.orEmpty() }
            is ItemDetail.Passkey -> onCancel()
        }
        loaded = true
    }
    if (!loaded) return

    val heading = (if (id == null) "New " else "Edit ") + kindLabel(kind).lowercase()
    Screen(heading, actions = { TextButton(onClick = onCancel) { Text("Cancel") } }) {
        TextInput(title, { title = it }, "Title")
        when (kind) {
            ItemKind.LOGIN -> {
                TextInput(username, { username = it }, "Username or email")
                PasswordField(password, { password = it }, "Password")
                TextButton(onClick = { action.run { password = repo.generatePassword() } }) { Text("Generate a strong password") }
                TextInput(url, { url = it }, "Website or androidapp://package")
                TextInput(totp, { totp = it }, "2FA secret (optional)")
                Muted("Keeping the 2FA secret next to the password is convenient, but anyone who unlocks the vault then has both factors.")
                TextInput(notes, { notes = it }, "Notes", singleLine = false, minLines = 2)
            }
            ItemKind.NOTE -> TextInput(content, { content = it }, "Note", singleLine = false, minLines = 8)
            ItemKind.CARD -> {
                TextInput(holder, { holder = it }, "Cardholder name")
                TextInput(number, { number = it }, "Card number")
                TextInput(expiry, { expiry = it }, "Expiry (MM/YY)")
                PasswordField(cvv, { cvv = it }, "CVV")
                TextInput(notes, { notes = it }, "Notes", singleLine = false, minLines = 2)
            }
            ItemKind.PASSKEY -> Unit
        }
        Button(
            onClick = {
                action.run {
                    val input = when (kind) {
                        ItemKind.LOGIN -> Json.loginInput(title, username, password, url, totp, notes)
                        ItemKind.NOTE -> Json.noteInput(title, content)
                        else -> Json.cardInput(title, holder, number, expiry, cvv, notes)
                    }
                    if (id == null) onSaved(repo.add(input)) else { repo.update(id, input); onSaved(id) }
                }
            },
            enabled = !action.busy && title.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (action.busy) "Saving…" else "Save") }
        ErrorText(action.error)
    }
}
