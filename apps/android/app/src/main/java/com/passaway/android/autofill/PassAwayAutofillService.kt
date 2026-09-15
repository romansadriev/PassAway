package com.passaway.android.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.passaway.android.R
import com.passaway.android.security.TrustedApps
import com.passaway.android.vault.Json
import com.passaway.android.vault.VaultRepository

/**
 * Android autofill (ТЗ.md section F). Matching is the core's strict rules:
 * native apps by exact `androidapp://package`, web pages by eTLD+1 — and a
 * web domain is only believed when it comes from a verified browser.
 */
class PassAwayAutofillService : AutofillService() {

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val packageName = structure.activityComponent.packageName
        if (packageName == this.packageName) return callback.onSuccess(null)
        val fields = StructureParser.parse(structure) ?: return callback.onSuccess(null)
        val webDomain = trustedWebDomain(this, packageName, fields)
        callback.onSuccess(AutofillResponses.build(this, fields, packageName, webDomain, requestCode = request.id))
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess()
        val packageName = structure.activityComponent.packageName
        val fields = StructureParser.parse(structure) ?: return callback.onSuccess()
        val password = fields.passwordValue ?: return callback.onSuccess()
        val repo = VaultRepository.get(this)
        if (!repo.isUnlocked()) return callback.onFailure("Unlock PassAway to save this login")
        val webDomain = trustedWebDomain(this, packageName, fields)
        val title = webDomain ?: appLabel(this, packageName)
        // Logins captured from an app are pinned to its signing certificate.
        val url = if (webDomain != null) "https://$webDomain" else repo.androidAppUrl(packageName, TrustedApps.signingCertFingerprints(this, packageName))
        runCatching { repo.addLoginBlocking(Json.loginInput(title, fields.usernameValue.orEmpty(), password, url, null, null)) }
            .onSuccess { callback.onSuccess() }
            .onFailure { callback.onFailure(VaultRepository.describe(it)) }
    }

    companion object {
        fun trustedWebDomain(context: Context, packageName: String, fields: LoginFields): String? =
            fields.webDomain?.takeIf { TrustedApps.isTrustedBrowser(context, packageName) }

        fun appLabel(context: Context, packageName: String): String = runCatching {
            context.packageManager.getApplicationLabel(context.packageManager.getApplicationInfo(packageName, 0)).toString()
        }.getOrDefault(packageName)
    }
}

object AutofillResponses {
    private fun presentation(context: Context, title: String, subtitle: String) =
        RemoteViews(context.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }

    @Suppress("DEPRECATION")
    fun build(context: Context, fields: LoginFields, packageName: String, webDomain: String?, requestCode: Int): FillResponse? {
        val repo = VaultRepository.get(context)
        val response = FillResponse.Builder()
        var hasContent = false

        if (!repo.isUnlocked()) {
            val intent = Intent(context, AutofillAuthActivity::class.java)
                .putExtra(AutofillAuthActivity.EXTRA_PACKAGE, packageName)
                .putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, webDomain)
            val sender = PendingIntent.getActivity(context, requestCode, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
            response.setAuthentication(fields.ids.toTypedArray(), sender, presentation(context, context.getString(R.string.autofill_locked), webDomain ?: ""))
            hasContent = true
        } else {
            val certs = TrustedApps.signingCertFingerprints(context, packageName)
            val matches = runCatching { repo.matchAndroidBlocking(packageName, webDomain, certs) }.getOrDefault(emptyList())
            for (match in matches.take(6)) {
                val (username, password) = runCatching { repo.credentialsBlocking(match.id) }.getOrNull() ?: continue
                val dataset = Dataset.Builder(presentation(context, match.title, match.username))
                fields.usernameId?.let { dataset.setValue(it, AutofillValue.forText(username)) }
                fields.passwordId?.let { dataset.setValue(it, AutofillValue.forText(password)) }
                response.addDataset(dataset.build())
                hasContent = true
            }
        }

        val saveIds = listOfNotNull(fields.passwordId)
        if (saveIds.isNotEmpty()) {
            val saveInfo = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME, saveIds.toTypedArray())
            fields.usernameId?.let { saveInfo.setOptionalIds(arrayOf(it)) }
            response.setSaveInfo(saveInfo.build())
            hasContent = true
        }
        return if (hasContent) response.build() else null
    }

    fun parseFromIntent(intent: Intent): AssistStructure? =
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(android.view.autofill.AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(android.view.autofill.AutofillManager.EXTRA_ASSIST_STRUCTURE)
        }
}
