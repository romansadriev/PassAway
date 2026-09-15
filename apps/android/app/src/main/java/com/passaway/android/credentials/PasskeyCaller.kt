package com.passaway.android.credentials

import android.content.Context
import androidx.credentials.provider.CallingAppInfo
import com.passaway.android.security.TrustedApps
import com.passaway.android.vault.VaultRepository

/**
 * Who is asking for a passkey, as established by the platform — never by the
 * request JSON:
 * - a privileged browser (Google's allowlist, signature-checked by
 *   Credential Manager) supplies the web origin it verified itself;
 * - any other app is identified by package name + signing certificate, and
 *   the Rust core only proceeds if the rp's Digital Asset Links vouch for it.
 */
sealed interface PasskeyCaller {
    data class Web(val origin: String) : PasskeyCaller
    class App(val packageName: String, val certSha256: ByteArray) : PasskeyCaller

    companion object {
        fun resolve(context: Context, info: CallingAppInfo): PasskeyCaller {
            val origin = runCatching { info.getOrigin(TrustedApps.privilegedBrowsersJson(context)) }.getOrNull()
            if (!origin.isNullOrBlank()) return Web(origin.trimEnd('/'))
            // Current signer of the calling APK (never a retired key from the rotation history).
            val signature = info.signingInfo.apkContentsSigners.first()
            return App(info.packageName, TrustedApps.sha256(signature.toByteArray()))
        }
    }
}

fun VaultRepository.passkeyCandidates(caller: PasskeyCaller, requestJson: String): String = when (caller) {
    is PasskeyCaller.Web -> passkeyCandidatesWeb(requestJson, caller.origin)
    is PasskeyCaller.App -> passkeyCandidatesApp(requestJson, caller.packageName, caller.certSha256)
}

fun VaultRepository.passkeyRegister(caller: PasskeyCaller, requestJson: String, clientDataHash: ByteArray?, userVerified: Boolean): String = when (caller) {
    is PasskeyCaller.Web -> passkeyRegisterWeb(requestJson, caller.origin, clientDataHash, userVerified)
    is PasskeyCaller.App -> passkeyRegisterApp(requestJson, caller.packageName, caller.certSha256, clientDataHash, userVerified)
}

fun VaultRepository.passkeyAssert(caller: PasskeyCaller, requestJson: String, itemId: String, clientDataHash: ByteArray?, userVerified: Boolean): String = when (caller) {
    is PasskeyCaller.Web -> passkeyAssertWeb(requestJson, caller.origin, itemId, clientDataHash, userVerified)
    is PasskeyCaller.App -> passkeyAssertApp(requestJson, caller.packageName, caller.certSha256, itemId, clientDataHash, userVerified)
}
