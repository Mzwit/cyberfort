package io.cyberfort.android.applock

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.cyberfort.android.ui.CyberfortTheme
import io.cyberfort.android.ui.IconTile
import io.cyberfort.core.applock.AppLockPin

/** The PIN screen shown over a locked app. Back goes to the home screen, never into the locked app. */
class LockActivity : ComponentActivity() {
    private val pin = AppLockPin()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        showing = true
        val pkg = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
        val store = AppLockStore(this)
        val label = try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString() } catch (_: Exception) { pkg }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() = goHome()
        })
        setContent {
            CyberfortTheme {
                var entry by remember { mutableStateOf("") }
                var message by remember { mutableStateOf("Enter your CYBERFORT PIN to open $label") }
                Column(Modifier.fillMaxSize().padding(32.dp), verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally) {
                    IconTile(Icons.Rounded.Lock, MaterialTheme.colorScheme.primary, 64)
                    Text("$label is locked", style = MaterialTheme.typography.titleLarge)
                    Text(message, style = MaterialTheme.typography.bodyMedium)
                    OutlinedTextField(entry, { v -> entry = v.filter { it.isDigit() }.take(12) }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text("PIN") }, visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
                    Button(onClick = {
                        val stored = store.pin()
                        if (stored == null) { AppLockStore.unlocked = pkg; finish(); return@Button }
                        val (outcome, next) = pin.check(entry, stored, store.attempts, System.currentTimeMillis())
                        store.attempts = next
                        entry = ""
                        when (outcome) {
                            AppLockPin.Outcome.Correct -> { AppLockStore.unlocked = pkg; finish() }
                            is AppLockPin.Outcome.Wrong -> message = "Wrong PIN. ${outcome.attemptsLeft} tries left."
                            is AppLockPin.Outcome.LockedOut -> message = "Too many wrong PINs. Try again in ${((outcome.retryAtMs - System.currentTimeMillis()) / 1000).coerceAtLeast(1)} seconds."
                        }
                    }, modifier = Modifier.fillMaxWidth()) { Text("Unlock") }
                }
            }
        }
    }

    private fun goHome() {
        startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }

    override fun onDestroy() {
        showing = false
        super.onDestroy()
    }

    companion object {
        const val EXTRA_PACKAGE = "package"
        @Volatile var showing = false
    }
}
