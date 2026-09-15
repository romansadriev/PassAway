package com.passaway.android.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.passaway.android.security.BiometricCancelledException
import com.passaway.android.security.BiometricInvalidatedException
import com.passaway.android.security.BiometricUnlock
import com.passaway.android.vault.VaultRepository
import com.passaway.android.vault.VaultStatus

/** Master password or biometric unlock; shared by the app, autofill and passkey screens. */
@Composable
fun UnlockPanel(
    repo: VaultRepository,
    activity: FragmentActivity,
    status: VaultStatus,
    onUnlocked: () -> Unit,
    onRecover: (() -> Unit)? = null,
) {
    val action = rememberActionState()
    var password by remember { mutableStateOf("") }
    val biometric = remember { BiometricUnlock(activity) }
    val biometricReady = status.deviceUnlockEnabled && biometric.hasStoredKey()

    fun unlockWithBiometrics() = action.run {
        try {
            val deviceKey = biometric.unlock(activity)
            try {
                repo.unlockWithDeviceKey(deviceKey)
            } finally {
                deviceKey.fill(0)
            }
            onUnlocked()
        } catch (e: BiometricInvalidatedException) {
            repo.disableDeviceUnlock()
            throw e
        } catch (e: BiometricCancelledException) {
            // User chose the master password instead.
        }
    }

    LaunchedEffect(biometricReady) {
        if (biometricReady) unlockWithBiometrics()
    }

    PasswordField(password, { password = it }, "Master password")
    Button(
        onClick = {
            action.run {
                repo.unlock(password)
                password = ""
                onUnlocked()
            }
        },
        enabled = !action.busy && password.isNotEmpty(),
        modifier = Modifier.fillMaxWidth(),
    ) { Text(if (action.busy) "Unlocking…" else "Unlock") }
    if (biometricReady) {
        OutlinedButton(onClick = { unlockWithBiometrics() }, enabled = !action.busy, modifier = Modifier.fillMaxWidth()) {
            Text("Use biometrics")
        }
    }
    ErrorText(action.error)
    if (onRecover != null) TextButton(onClick = onRecover) { Text("Forgot the master password?") }
}
