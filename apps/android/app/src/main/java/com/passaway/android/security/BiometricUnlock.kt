package com.passaway.android.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.passaway.android.R
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Biometric quick-unlock (ТЗ.md section A).
 *
 * The Rust core wraps the vault key under a random 32-byte device key. That
 * device key is stored only encrypted by an AES-GCM key living in the
 * Android Keystore (StrongBox when available) which:
 * - can be used only right after a successful Class 3 (strong) biometric;
 * - is permanently invalidated when a new fingerprint/face is enrolled
 *   (`setInvalidatedByBiometricEnrollment(true)`), so an attacker who adds
 *   their own finger to an unlocked phone gains nothing — the master
 *   password is required again.
 */
class BiometricUnlock(private val context: Context) {
    private val prefs = context.getSharedPreferences("biometric", Context.MODE_PRIVATE)

    fun isAvailable(): Boolean =
        BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun hasStoredKey(): Boolean = prefs.contains(KEY_CIPHERTEXT) && keyStore().containsAlias(ALIAS)

    fun clear() {
        prefs.edit().clear().apply()
        runCatching { keyStore().deleteEntry(ALIAS) }
    }

    /** Encrypts [deviceKey] behind a biometric prompt and stores the result. */
    suspend fun enroll(activity: FragmentActivity, deviceKey: ByteArray) {
        clear()
        createKey()
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, secretKey()) }
        val authenticated = authenticate(activity, cipher)
        val ciphertext = authenticated.doFinal(deviceKey)
        deviceKey.fill(0)
        prefs.edit()
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .putString(KEY_IV, Base64.encodeToString(authenticated.iv, Base64.NO_WRAP))
            .apply()
    }

    /**
     * Returns the device key after a biometric prompt, or throws
     * [BiometricInvalidatedException] if biometrics changed since enrollment.
     */
    suspend fun unlock(activity: FragmentActivity): ByteArray {
        val iv = Base64.decode(prefs.getString(KEY_IV, null) ?: throw IllegalStateException("biometric unlock is not set up"), Base64.NO_WRAP)
        val ciphertext = Base64.decode(prefs.getString(KEY_CIPHERTEXT, null)!!, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        try {
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clear()
            throw BiometricInvalidatedException()
        }
        return authenticate(activity, cipher).doFinal(ciphertext)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun secretKey(): SecretKey = keyStore().getKey(ALIAS, null) as SecretKey

    private fun createKey() {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                }
                if (strongBox) setIsStrongBoxBacked(true)
            }
            .build()

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        try {
            generator.init(spec(strongBox = true))
            generator.generateKey()
        } catch (e: Exception) {
            // No StrongBox on this device: fall back to the TEE-backed keystore.
            generator.init(spec(strongBox = false))
            generator.generateKey()
        }
    }

    private suspend fun authenticate(activity: FragmentActivity, cipher: Cipher): Cipher =
        suspendCancellableCoroutine { continuation ->
            val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticated = result.cryptoObject?.cipher
                    if (authenticated == null) continuation.resumeWithException(IllegalStateException("no cipher")) else continuation.resume(authenticated)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (continuation.isActive) continuation.resumeWithException(BiometricCancelledException(errString.toString()))
                }
            })
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(context.getString(R.string.biometric_title))
                .setSubtitle(context.getString(R.string.biometric_subtitle))
                .setNegativeButtonText(context.getString(R.string.biometric_use_password))
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            continuation.invokeOnCancellation { prompt.cancelAuthentication() }
        }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "passaway-device-unlock"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_CIPHERTEXT = "ciphertext"
        private const val KEY_IV = "iv"
    }
}

class BiometricInvalidatedException : Exception("Biometrics changed on this device. Unlock with the master password and turn biometric unlock on again.")

class BiometricCancelledException(message: String) : Exception(message)
