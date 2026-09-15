package com.passaway.android.credentials

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.passaway.android.vault.VaultRepository
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONArray

/**
 * Passkey provider for Android 14+ Credential Manager (ТЗ.md section G).
 * The begin-phase only lists what's available; actual key use happens in
 * [PasskeyActivity] after an explicit user confirmation.
 */
@RequiresApi(34)
class PassAwayCredentialProviderService : CredentialProviderService() {
    private val requestCodes = AtomicInteger(1000)

    private fun pendingIntent(intent: Intent): PendingIntent =
        PendingIntent.getActivity(this, requestCodes.incrementAndGet(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onError(CreateCredentialUnsupportedException("PassAway only stores passkeys here"))
            return
        }
        val entry = CreateEntry.Builder("PassAway", pendingIntent(PasskeyActivity.createIntent(this)))
            .setDescription("Save this passkey in your PassAway vault")
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val options = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
        if (options.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }
        val repo = VaultRepository.get(this)
        val callingApp = request.callingAppInfo
        if (!repo.isUnlocked() || callingApp == null) {
            val unlock = AuthenticationAction("Unlock PassAway", pendingIntent(PasskeyActivity.unlockForGetIntent(this)))
            callback.onResult(BeginGetCredentialResponse.Builder().addAuthenticationAction(unlock).build())
            return
        }
        callback.onResult(buildGetResponse(this, repo, callingApp, options) { pendingIntent(it) })
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        fun buildGetResponse(
            context: android.content.Context,
            repo: VaultRepository,
            callingApp: CallingAppInfo,
            options: List<BeginGetPublicKeyCredentialOption>,
            pending: (Intent) -> PendingIntent,
        ): BeginGetCredentialResponse {
            val caller = PasskeyCaller.resolve(context, callingApp)
            val builder = BeginGetCredentialResponse.Builder()
            options.forEachIndexed { index, option ->
                val candidates = runCatching { JSONArray(repo.passkeyCandidates(caller, option.requestJson)) }.getOrNull() ?: return@forEachIndexed
                for (i in 0 until candidates.length()) {
                    val candidate = candidates.getJSONObject(i)
                    val username = candidate.optString("username").ifBlank { candidate.getString("rp_id") }
                    val intent = PasskeyActivity.getIntent(context, candidate.getString("id"), index)
                    builder.addCredentialEntry(
                        PublicKeyCredentialEntry.Builder(context, username, pending(intent), option)
                            .setDisplayName(candidate.getString("rp_id"))
                            .build(),
                    )
                }
            }
            return builder.build()
        }
    }
}
