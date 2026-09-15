package com.passaway.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.passaway.android.vault.VaultRepository

/**
 * Auto-lock (ТЗ.md section A): the vault locks when the screen turns off, and
 * a short while after PassAway leaves the foreground. Locking drops the Rust
 * `Vault`, which zeroizes the vault key.
 */
class PassAwayApp : Application() {
    private val handler = Handler(Looper.getMainLooper())
    private val lockRunnable = Runnable { VaultRepository.get(this).lock() }

    override fun onCreate() {
        super.onCreate()
        val repository = VaultRepository.get(this)

        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) {
                handler.removeCallbacks(lockRunnable)
            }

            override fun onStop(owner: LifecycleOwner) {
                if (repository.isUnlocked()) handler.postDelayed(lockRunnable, backgroundLockMillis(this@PassAwayApp))
            }
        })

        registerReceiver(object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                repository.lock()
            }
        }, IntentFilter(Intent.ACTION_SCREEN_OFF))
    }

    companion object {
        private const val PREFS = "settings"
        private const val KEY_LOCK_SECONDS = "background_lock_seconds"
        const val DEFAULT_LOCK_SECONDS = 60

        fun backgroundLockMillis(context: Context): Long =
            context.getSharedPreferences(PREFS, MODE_PRIVATE).getInt(KEY_LOCK_SECONDS, DEFAULT_LOCK_SECONDS) * 1000L

        fun setBackgroundLockSeconds(context: Context, seconds: Int) {
            context.getSharedPreferences(PREFS, MODE_PRIVATE).edit().putInt(KEY_LOCK_SECONDS, seconds).apply()
        }

        fun backgroundLockSeconds(context: Context): Int =
            context.getSharedPreferences(PREFS, MODE_PRIVATE).getInt(KEY_LOCK_SECONDS, DEFAULT_LOCK_SECONDS)
    }
}
