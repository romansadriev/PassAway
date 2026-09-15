package com.passaway.android.autofill

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.passaway.android.ui.Muted
import com.passaway.android.ui.PassAwayTheme
import com.passaway.android.ui.Screen
import com.passaway.android.ui.UnlockPanel
import com.passaway.android.ui.secureWindow
import com.passaway.android.vault.VaultRepository

/** Shown when a locked vault is asked to autofill: unlock, then hand back the matching logins. */
class AutofillAuthActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow(this)
        val repo = VaultRepository.get(this)
        val packageName = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
        val webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)

        setContent {
            PassAwayTheme {
                val status by repo.status.collectAsStateWithLifecycle()
                Screen("Unlock to autofill") {
                    Muted(webDomain ?: PassAwayAutofillService.appLabel(this@AutofillAuthActivity, packageName))
                    UnlockPanel(repo, this@AutofillAuthActivity, status, onUnlocked = { finishWithLogins(packageName, webDomain) })
                    TextButton(onClick = { setResult(Activity.RESULT_CANCELED); finish() }) { Text("Cancel") }
                }
            }
        }
    }

    private fun finishWithLogins(packageName: String, webDomain: String?) {
        val structure = AutofillResponses.parseFromIntent(intent)
        val fields = structure?.let { StructureParser.parse(it) }
        val response = fields?.let { AutofillResponses.build(this, it, packageName, webDomain, requestCode = 0) }
        if (response == null) {
            setResult(Activity.RESULT_CANCELED)
        } else {
            setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
        }
        finish()
    }

    companion object {
        const val EXTRA_PACKAGE = "com.passaway.android.autofill.PACKAGE"
        const val EXTRA_WEB_DOMAIN = "com.passaway.android.autofill.WEB_DOMAIN"
    }
}
