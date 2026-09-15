package com.passaway.android.credentials

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.passaway.android.security.DeviceConfirm
import com.passaway.android.ui.ErrorText
import com.passaway.android.ui.Muted
import com.passaway.android.ui.PassAwayTheme
import com.passaway.android.ui.Screen
import com.passaway.android.ui.UnlockPanel
import com.passaway.android.ui.rememberActionState
import com.passaway.android.ui.secureWindow
import com.passaway.android.vault.VaultRepository
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Completes passkey requests routed through [PassAwayCredentialProviderService]:
 * unlock if needed, show exactly which site/app is asking, and only sign on
 * an explicit tap (user verification).
 */
@RequiresApi(34)
class PasskeyActivity : FragmentActivity() {
    private val requestCodes = AtomicInteger(5000)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow(this)
        val repo = VaultRepository.get(this)
        val mode = intent.getStringExtra(EXTRA_MODE)

        setContent {
            PassAwayTheme {
                val status by repo.status.collectAsStateWithLifecycle()
                if (!status.unlocked) {
                    Screen("PassAway passkey") {
                        UnlockPanel(repo, this@PasskeyActivity, status, onUnlocked = { if (mode == MODE_UNLOCK_FOR_GET) finishUnlockForGet(repo) })
                        TextButton(onClick = { cancel(mode) }) { Text("Cancel") }
                    }
                } else when (mode) {
                    MODE_CREATE -> CreateScreen(repo)
                    MODE_GET -> GetScreen(repo)
                    else -> finishUnlockForGet(repo)
                }
            }
        }
    }

    private fun cancel(mode: String?) {
        val result = Intent()
        when (mode) {
            MODE_CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException("Cancelled"))
            MODE_GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException("Cancelled"))
        }
        setResult(Activity.RESULT_CANCELED, result)
        finish()
    }

    private fun callerLabel(caller: PasskeyCaller): String = when (caller) {
        is PasskeyCaller.Web -> caller.origin
        is PasskeyCaller.App -> com.passaway.android.autofill.PassAwayAutofillService.appLabel(this, caller.packageName)
    }

    @Composable
    private fun CreateScreen(repo: VaultRepository) {
        val action = rememberActionState()
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val publicKeyRequest = request?.callingRequest as? CreatePublicKeyCredentialRequest
        if (request == null || publicKeyRequest == null) {
            finish()
            return
        }
        val caller = PasskeyCaller.resolve(this, request.callingAppInfo)
        val options = JSONObject(publicKeyRequest.requestJson)
        val rpId = options.optJSONObject("rp")?.optString("id").orEmpty()
        val user = options.optJSONObject("user")?.optString("name").orEmpty()

        Screen("Save passkey") {
            Text("Create a passkey for ${rpId.ifBlank { callerLabel(caller) }}")
            if (user.isNotBlank()) Muted("Account: $user")
            Muted("Requested by ${callerLabel(caller)}")
            Button(
                onClick = {
                    action.run {
                        // User verification: biometrics or the device PIN, for this very request.
                        val verified = DeviceConfirm.confirm(this@PasskeyActivity, "Save passkey for ${rpId.ifBlank { callerLabel(caller) }}")
                        val responseJson = withContext(Dispatchers.IO) { repo.passkeyRegister(caller, publicKeyRequest.requestJson, publicKeyRequest.clientDataHash, verified) }
                        val result = Intent()
                        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(responseJson))
                        setResult(Activity.RESULT_OK, result)
                        finish()
                    }
                },
                enabled = !action.busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Save in PassAway") }
            TextButton(onClick = { cancel(MODE_CREATE) }) { Text("Cancel") }
            ErrorText(action.error)
            if (action.error != null) {
                TextButton(onClick = {
                    val result = Intent()
                    PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(action.error))
                    setResult(Activity.RESULT_OK, result)
                    finish()
                }) { Text("Close") }
            }
        }
    }

    @Composable
    private fun GetScreen(repo: VaultRepository) {
        val action = rememberActionState()
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val optionIndex = intent.getIntExtra(EXTRA_OPTION_INDEX, 0)
        val option = request?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.getOrNull(optionIndex)
        if (request == null || option == null || itemId == null) {
            finish()
            return
        }
        val caller = PasskeyCaller.resolve(this, request.callingAppInfo)
        val rpId = JSONObject(option.requestJson).optString("rpId")

        Screen("Sign in with passkey") {
            Text("Sign in to ${rpId.ifBlank { callerLabel(caller) }}")
            Muted("Requested by ${callerLabel(caller)}")
            Button(
                onClick = {
                    action.run {
                        val verified = DeviceConfirm.confirm(this@PasskeyActivity, "Sign in to ${rpId.ifBlank { callerLabel(caller) }}")
                        val responseJson = withContext(Dispatchers.IO) { repo.passkeyAssert(caller, option.requestJson, itemId, option.clientDataHash, verified) }
                        val result = Intent()
                        PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(responseJson)))
                        setResult(Activity.RESULT_OK, result)
                        finish()
                    }
                },
                enabled = !action.busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Use passkey") }
            TextButton(onClick = { cancel(MODE_GET) }) { Text("Cancel") }
            ErrorText(action.error)
            if (action.error != null) {
                TextButton(onClick = {
                    val result = Intent()
                    PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(action.error))
                    setResult(Activity.RESULT_OK, result)
                    finish()
                }) { Text("Close") }
            }
        }
    }

    /** After unlocking from the provider's "Unlock PassAway" action, return the real entries. */
    private fun finishUnlockForGet(repo: VaultRepository) {
        val begin = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
        val callingApp = begin?.callingAppInfo
        if (begin == null || callingApp == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val options = begin.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
        val response = PassAwayCredentialProviderService.buildGetResponse(this, repo, callingApp, options) {
            PendingIntent.getActivity(this, requestCodes.incrementAndGet(), it, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val result = Intent()
        PendingIntentHandler.setBeginGetCredentialResponse(result, response)
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    companion object {
        private const val EXTRA_MODE = "com.passaway.android.passkey.MODE"
        private const val EXTRA_ITEM_ID = "com.passaway.android.passkey.ITEM_ID"
        private const val EXTRA_OPTION_INDEX = "com.passaway.android.passkey.OPTION_INDEX"
        private const val MODE_CREATE = "create"
        private const val MODE_GET = "get"
        private const val MODE_UNLOCK_FOR_GET = "unlock-get"

        fun createIntent(context: Context) = Intent(context, PasskeyActivity::class.java).putExtra(EXTRA_MODE, MODE_CREATE)

        fun getIntent(context: Context, itemId: String, optionIndex: Int) = Intent(context, PasskeyActivity::class.java)
            .putExtra(EXTRA_MODE, MODE_GET)
            .putExtra(EXTRA_ITEM_ID, itemId)
            .putExtra(EXTRA_OPTION_INDEX, optionIndex)

        fun unlockForGetIntent(context: Context) = Intent(context, PasskeyActivity::class.java).putExtra(EXTRA_MODE, MODE_UNLOCK_FOR_GET)
    }
}
