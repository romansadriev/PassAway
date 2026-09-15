package com.passaway.android.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock

/**
 * Copies secrets flagged as sensitive (hidden from the clipboard preview and
 * excluded from clipboard sync on Android 13+, ТЗ.md section A) and clears
 * them again after 30 seconds.
 */
object SecureClipboard {
    private const val LABEL = "PassAway secret"
    private const val CLEAR_AFTER_MS = 30_000L
    private val handler = Handler(Looper.getMainLooper())
    private val token = Any()

    fun copy(context: Context, value: String) {
        val clipboard = context.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(LABEL, value)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= 33) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clipboard.setPrimaryClip(clip)
        handler.removeCallbacksAndMessages(token)
        handler.postAtTime({
            // In the background the clip itself is unreadable; only clear if
            // nothing else was copied since (label still ours, or unknown).
            val description = runCatching { clipboard.primaryClipDescription }.getOrNull()
            if (description == null || description.label == LABEL) clipboard.clearPrimaryClip()
        }, token, SystemClock.uptimeMillis() + CLEAR_AFTER_MS)
    }
}
