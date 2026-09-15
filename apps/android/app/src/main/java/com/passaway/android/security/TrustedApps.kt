package com.passaway.android.security

import android.content.Context
import android.content.pm.PackageManager
import com.passaway.android.R
import java.security.MessageDigest
import org.json.JSONObject

/**
 * Browsers whose reported web domain can be trusted.
 *
 * Any app can put an arbitrary `webDomain` into its autofill view structure,
 * so a malicious app could claim to be `bank.com` and receive the bank's
 * password. The web domain is only honoured for packages on Google's
 * privileged-browser list (res/raw/privileged_browsers.json, the same list
 * Credential Manager uses for passkey origins) *and* signed with a listed
 * certificate — a sideloaded app merely reusing a browser's package name
 * fails the signature check.
 */
object TrustedApps {
    @Volatile private var allowlist: Map<String, Set<String>>? = null

    fun privilegedBrowsersJson(context: Context): String =
        context.resources.openRawResource(R.raw.privileged_browsers).bufferedReader().use { it.readText() }

    private fun load(context: Context): Map<String, Set<String>> = allowlist ?: synchronized(this) {
        allowlist ?: run {
            val apps = JSONObject(privilegedBrowsersJson(context)).getJSONArray("apps")
            (0 until apps.length())
                .map { apps.getJSONObject(it).getJSONObject("info") }
                .associate { info ->
                    val signatures = info.getJSONArray("signatures")
                    info.getString("package_name") to (0 until signatures.length())
                        .map { signatures.getJSONObject(it).getString("cert_fingerprint_sha256").uppercase() }
                        .toSet()
                }
                .also { allowlist = it }
        }
    }

    fun isTrustedBrowser(context: Context, packageName: String): Boolean {
        val allowed = load(context)[packageName] ?: return false
        return signingCertFingerprints(context, packageName).any { it in allowed }
    }

    fun signingCertFingerprints(context: Context, packageName: String): List<String> = runCatching {
        val info = context.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val signing = info.signingInfo ?: return emptyList()
        // The APK's *current* signers only: the rotation history also lists
        // retired (possibly compromised) keys, which must not grant trust.
        signing.apkContentsSigners.map { fingerprint(sha256(it.toByteArray())) }
    }.getOrDefault(emptyList())

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun fingerprint(hash: ByteArray): String = hash.joinToString(":") { "%02X".format(it) }
}
