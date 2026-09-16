package com.passaway.android.vault

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import uniffi.passaway_ffi.FfiException
import uniffi.passaway_ffi.PassAwayVault

/**
 * App-wide access to the Rust vault (passaway-ffi). Every call runs on the IO
 * dispatcher: Argon2id and network sync are far too slow for the main thread.
 * The Rust object is thread-safe; this class adds observable status only.
 */
class VaultRepository private constructor(context: Context) {
    private val vault = PassAwayVault(context.filesDir.resolve("vault").absolutePath)
    private val _status = MutableStateFlow(Json.status(vault.status()))
    val status: StateFlow<VaultStatus> = _status.asStateFlow()

    /** Bumped whenever item data may have changed (edits, sync). */
    private val _revision = MutableStateFlow(0L)
    val revision: StateFlow<Long> = _revision.asStateFlow()

    private suspend fun <T> io(block: PassAwayVault.() -> T): T = withContext(Dispatchers.IO) { vault.block() }

    suspend fun refreshStatus(): VaultStatus = io { Json.status(status()) }.also { _status.value = it }

    private suspend fun <T> changing(block: PassAwayVault.() -> T): T {
        val result = io(block)
        _revision.value++
        refreshStatus()
        return result
    }

    fun isUnlocked(): Boolean = vault.isUnlocked()

    suspend fun createVault(password: String): String = changing { createVault(password) }
    suspend fun unlock(password: String) = changing { unlock(password) }
    suspend fun unlockWithDeviceKey(key: ByteArray) = changing { unlockWithDeviceKey(key) }
    suspend fun recover(words: String, newPassword: String) = changing { recover(words, newPassword) }
    suspend fun changeMasterPassword(current: String, newPassword: String) = changing { changeMasterPassword(current, newPassword) }
    suspend fun enableDeviceUnlock(): ByteArray = changing { enableDeviceUnlock() }
    suspend fun disableDeviceUnlock() = changing { disableDeviceUnlock() }

    fun lock() {
        vault.lock()
        _status.value = Json.status(vault.status())
        _revision.value++
    }

    suspend fun items(): List<ItemSummary> = io { Json.summaries(listItems()) }
    suspend fun item(id: String): ItemDetail = io { Json.detail(getItem(id)) }
    suspend fun add(inputJson: String): String = changing { addItem(inputJson) }
    suspend fun update(id: String, inputJson: String) = changing { updateItem(id, inputJson) }
    suspend fun delete(id: String) = changing { deleteItem(id) }
    suspend fun totp(id: String): TotpCode = io { Json.totp(totp(id)) }
    suspend fun generatePassword(length: Int = 20, symbols: Boolean = true): String = io { generatePassword(length.toUInt(), symbols) }
    suspend fun importFile(content: String): ImportSummary = changing { Json.importSummary(importFile(content)) }
    suspend fun exportEncrypted(): String = io { exportEncrypted() }
    /** Readable CSV for another password manager; needs the master password again. */
    suspend fun exportCsv(password: String): String = io { exportCsv(password) }
    /** Counts and settings for a bug report (JSON); no item contents. */
    suspend fun diagnostics(): String = io { diagnostics() }

    // Autofill (called from the autofill service's binder thread; blocking is fine there).
    fun matchAndroidBlocking(packageName: String, webDomain: String?, certFingerprints: List<String>): List<LoginMatch> =
        Json.matches(vault.matchAndroid(packageName, webDomain, certFingerprints))
    fun androidAppUrl(packageName: String, certFingerprints: List<String>): String = vault.androidAppUrl(packageName, certFingerprints)
    fun credentialsBlocking(id: String): Pair<String, String> {
        val o = org.json.JSONObject(vault.loginCredentials(id))
        return o.getString("username") to o.getString("password")
    }
    fun addLoginBlocking(inputJson: String): String = vault.addItem(inputJson).also { _revision.value++ }

    // Passkeys (Credential Manager provider)
    fun passkeyRegisterWeb(options: String, origin: String, clientDataHash: ByteArray?, userVerified: Boolean) =
        vault.passkeyRegisterWeb(options, origin, clientDataHash, userVerified)
    fun passkeyCandidatesWeb(options: String, origin: String) = vault.passkeyCandidatesWeb(options, origin)
    fun passkeyAssertWeb(options: String, origin: String, itemId: String, clientDataHash: ByteArray?, userVerified: Boolean) =
        vault.passkeyAssertWeb(options, origin, itemId, clientDataHash, userVerified)
    fun passkeyRegisterApp(options: String, packageName: String, certSha256: ByteArray, clientDataHash: ByteArray?, userVerified: Boolean) =
        vault.passkeyRegisterApp(options, packageName, certSha256, clientDataHash, userVerified)
    fun passkeyCandidatesApp(options: String, packageName: String, certSha256: ByteArray) = vault.passkeyCandidatesApp(options, packageName, certSha256)
    fun passkeyAssertApp(options: String, packageName: String, certSha256: ByteArray, itemId: String, clientDataHash: ByteArray?, userVerified: Boolean) =
        vault.passkeyAssertApp(options, packageName, certSha256, itemId, clientDataHash, userVerified)

    // Sync
    suspend fun setSyncConfig(json: String) = changing { setSyncConfig(json) }
    suspend fun clearSyncConfig() = changing { clearSyncConfig() }
    suspend fun signInWithGoogle(idToken: String): String = changing { signInWithGoogle(idToken) }
    suspend fun emulatorSignIn(email: String): String = changing { emulatorSignIn(email) }
    suspend fun joinAccountVault(password: String) = changing { joinAccountVault(password) }
    suspend fun useAccountVault() = changing { useAccountVault() }
    suspend fun signOut() = changing { signOut() }
    suspend fun syncNow() = changing { syncNow() }
    suspend fun acknowledgeSyncNotices() = changing { acknowledgeSyncNotices() }
    fun googleWebClientId(): String? = vault.googleWebClientId()

    companion object {
        @Volatile private var instance: VaultRepository? = null

        fun get(context: Context): VaultRepository =
            instance ?: synchronized(this) { instance ?: VaultRepository(context.applicationContext).also { instance = it } }

        fun describe(error: Throwable): String = when (error) {
            is FfiException.WrongPassword -> "Wrong master password"
            is FfiException.Locked -> "PassAway is locked"
            is FfiException.NeedsSignIn -> "Sign in again to keep syncing"
            is FfiException.Failed -> error.message ?: "Something went wrong"
            else -> error.message ?: error.toString()
        }
    }
}
