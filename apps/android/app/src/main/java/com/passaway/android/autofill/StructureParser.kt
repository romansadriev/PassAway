package com.passaway.android.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

data class LoginFields(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val usernameValue: String?,
    val passwordValue: String?,
    val webDomain: String?,
) {
    val ids: List<AutofillId> get() = listOfNotNull(usernameId, passwordId)
}

/** Finds the username/password fields (and any typed values) in an autofill request. */
object StructureParser {
    fun parse(structure: AssistStructure): LoginFields? {
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var usernameValue: String? = null
        var passwordValue: String? = null
        var webDomain: String? = null
        var lastTextField: AssistStructure.ViewNode? = null

        fun visit(node: AssistStructure.ViewNode) {
            if (webDomain == null && !node.webDomain.isNullOrBlank()) webDomain = node.webDomain
            val id = node.autofillId
            if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE) {
                when {
                    isPassword(node) -> if (passwordId == null) {
                        passwordId = id
                        passwordValue = node.autofillValue?.textValue?.toString()
                        // Unlabelled username field right before the password field.
                        if (usernameId == null) lastTextField?.let {
                            usernameId = it.autofillId
                            usernameValue = it.autofillValue?.textValue?.toString()
                        }
                    }
                    isUsername(node) -> if (usernameId == null) {
                        usernameId = id
                        usernameValue = node.autofillValue?.textValue?.toString()
                    }
                    else -> lastTextField = node
                }
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i))
        }

        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode)
        if (usernameId == null && passwordId == null) return null
        return LoginFields(usernameId, passwordId, usernameValue?.takeIf { it.isNotEmpty() }, passwordValue?.takeIf { it.isNotEmpty() }, webDomain)
    }

    private fun hints(node: AssistStructure.ViewNode): String =
        (node.autofillHints.orEmpty().joinToString(" ") + " " + node.idEntry.orEmpty() + " " + node.hint.orEmpty() + " " +
            node.htmlInfo?.attributes.orEmpty().joinToString(" ") { "${it.first}=${it.second}" }).lowercase()

    private fun isPassword(node: AssistStructure.ViewNode): Boolean {
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val klass = node.inputType and InputType.TYPE_MASK_CLASS
        val passwordInput = (klass == InputType.TYPE_CLASS_TEXT &&
            variation in setOf(InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) ||
            (klass == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)
        val h = hints(node)
        return passwordInput || "password" in h || "type=password" in h
    }

    private fun isUsername(node: AssistStructure.ViewNode): Boolean {
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return true
        val h = hints(node)
        return listOf("username", "emailaddress", "email", "login", "user", "type=email").any { it in h }
    }
}
