package com.passaway.android.vault

import org.json.JSONArray
import org.json.JSONObject

// Plain data mirrors of passaway-core's JSON DTOs (core/src/app/dto.rs).

enum class ItemKind { LOGIN, NOTE, CARD, PASSKEY }

data class ItemSummary(
    val id: String,
    val kind: ItemKind,
    val title: String,
    val subtitle: String,
    val url: String?,
    val hasTotp: Boolean,
)

sealed interface ItemDetail {
    val id: String
    val title: String

    data class Login(
        override val id: String,
        override val title: String,
        val username: String,
        val password: String,
        val url: String?,
        val totpSecret: String?,
        val notes: String?,
    ) : ItemDetail

    data class Note(override val id: String, override val title: String, val content: String) : ItemDetail

    data class Card(
        override val id: String,
        override val title: String,
        val cardholderName: String,
        val number: String,
        val expiry: String,
        val cvv: String,
        val notes: String?,
    ) : ItemDetail

    data class Passkey(override val id: String, override val title: String, val username: String?, val createdAt: Long) : ItemDetail
}

data class LoginMatch(val id: String, val title: String, val username: String, val exact: Boolean)

data class TotpCode(val code: String, val remainingSeconds: Int, val period: Int)

data class ImportSummary(val imported: Int, val duplicates: Int, val skipped: List<String>)

data class SyncInfo(
    val configured: Boolean,
    val emulator: Boolean,
    val email: String?,
    val signedIn: Boolean,
    val lastSuccessAt: Long?,
    val lastError: String?,
    val needsSignIn: Boolean,
    val conflicts: Int,
    val passwordChangedElsewhere: Boolean,
)

data class VaultStatus(
    val vaultExists: Boolean,
    val unlocked: Boolean,
    val deviceUnlockEnabled: Boolean,
    val pendingJoin: Boolean,
    val differentVault: Boolean,
    val sync: SyncInfo,
)

private fun JSONObject.optStringOrNull(key: String): String? = if (isNull(key) || !has(key)) null else getString(key)

private fun kindOf(value: String) = when (value) {
    "login" -> ItemKind.LOGIN
    "note" -> ItemKind.NOTE
    "card" -> ItemKind.CARD
    else -> ItemKind.PASSKEY
}

object Json {
    fun status(json: String): VaultStatus {
        val o = JSONObject(json)
        val s = o.getJSONObject("sync")
        return VaultStatus(
            vaultExists = o.getBoolean("vault_exists"),
            unlocked = o.getBoolean("unlocked"),
            deviceUnlockEnabled = o.getBoolean("device_unlock_enabled"),
            pendingJoin = o.getBoolean("pending_join"),
            differentVault = o.getBoolean("different_vault"),
            sync = SyncInfo(
                configured = s.getBoolean("configured"),
                emulator = s.getBoolean("emulator"),
                email = s.optStringOrNull("email"),
                signedIn = s.getBoolean("signed_in"),
                lastSuccessAt = if (s.isNull("last_success_at")) null else s.getLong("last_success_at"),
                lastError = s.optStringOrNull("last_error"),
                needsSignIn = s.getBoolean("needs_sign_in"),
                conflicts = s.getInt("conflicts"),
                passwordChangedElsewhere = s.getBoolean("password_changed_elsewhere"),
            ),
        )
    }

    fun summaries(json: String): List<ItemSummary> {
        val array = JSONArray(json)
        return (0 until array.length()).map { i ->
            val o = array.getJSONObject(i)
            ItemSummary(
                id = o.getString("id"),
                kind = kindOf(o.getString("kind")),
                title = o.getString("title"),
                subtitle = o.getString("subtitle"),
                url = o.optStringOrNull("url"),
                hasTotp = o.getBoolean("has_totp"),
            )
        }
    }

    fun detail(json: String): ItemDetail {
        val o = JSONObject(json)
        val id = o.getString("id")
        return when (o.getString("kind")) {
            "login" -> ItemDetail.Login(
                id, o.getString("title"), o.getString("username"), o.getString("password"),
                o.optStringOrNull("url"), o.optStringOrNull("totp_secret"), o.optStringOrNull("notes"),
            )
            "note" -> ItemDetail.Note(id, o.getString("title"), o.getString("content"))
            "card" -> ItemDetail.Card(
                id, o.getString("title"), o.getString("cardholder_name"), o.getString("number"),
                o.getString("expiry"), o.getString("cvv"), o.optStringOrNull("notes"),
            )
            else -> ItemDetail.Passkey(id, o.getString("rp_id"), o.optStringOrNull("username"), o.optLong("created_at"))
        }
    }

    fun matches(json: String): List<LoginMatch> {
        val array = JSONArray(json)
        return (0 until array.length()).map { i ->
            val o = array.getJSONObject(i)
            LoginMatch(o.getString("id"), o.getString("title"), o.getString("username"), o.getBoolean("exact"))
        }
    }

    fun totp(json: String): TotpCode {
        val o = JSONObject(json)
        return TotpCode(o.getString("code"), o.getInt("remaining_seconds"), o.getInt("period"))
    }

    fun importSummary(json: String): ImportSummary {
        val o = JSONObject(json)
        val skipped = o.getJSONArray("skipped")
        return ImportSummary(o.getInt("imported"), o.getInt("duplicates"), (0 until skipped.length()).map { skipped.getString(it) })
    }

    fun loginInput(title: String, username: String, password: String, url: String?, totpSecret: String?, notes: String?): String =
        JSONObject()
            .put("kind", "login")
            .put("title", title)
            .put("username", username)
            .put("password", password)
            .put("url", url?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            .put("totp_secret", totpSecret?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            .put("notes", notes?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            .toString()

    fun noteInput(title: String, content: String): String =
        JSONObject().put("kind", "note").put("title", title).put("content", content).toString()

    fun cardInput(title: String, holder: String, number: String, expiry: String, cvv: String, notes: String?): String =
        JSONObject()
            .put("kind", "card")
            .put("title", title)
            .put("cardholder_name", holder)
            .put("number", number)
            .put("expiry", expiry)
            .put("cvv", cvv)
            .put("notes", notes?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            .toString()
}
