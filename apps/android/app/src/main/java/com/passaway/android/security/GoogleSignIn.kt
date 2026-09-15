package com.passaway.android.security

import android.app.Activity
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import java.util.UUID

/**
 * Google sign-in through Credential Manager. Only the resulting ID token is
 * used, and only to obtain a Firebase session (access to ciphertext); the
 * master password is never involved.
 */
object GoogleSignIn {
    suspend fun idToken(activity: Activity, webClientId: String): String {
        val option = GetSignInWithGoogleOption.Builder(webClientId).setNonce(UUID.randomUUID().toString()).build()
        val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
        val credential = CredentialManager.create(activity).getCredential(activity, request).credential
        if (credential is CustomCredential && credential.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
            return GoogleIdTokenCredential.createFrom(credential.data).idToken
        }
        throw IllegalStateException("Google sign-in returned an unexpected credential")
    }
}
