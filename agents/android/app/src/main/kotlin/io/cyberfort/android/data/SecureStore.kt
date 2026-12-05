package io.cyberfort.android.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.cyberfort.core.backend.DeviceCredentials
import io.cyberfort.core.backend.BackendClient
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device credentials encrypted with a non-exportable AES-256-GCM key in the Android Keystore
 * (hardware-backed where the device supports it). Excluded from backup (data_extraction_rules.xml).
 */
class SecureStore(context: Context) {
    private val prefs = context.getSharedPreferences("cyberfort_secure", Context.MODE_PRIVATE)

    fun saveCredentials(c: DeviceCredentials, backendUrl: String) {
        val json = BackendClient.JSON_CODEC.encodeToString(DeviceCredentials.serializer(), c)
        prefs.edit().putString(KEY_CREDS, encrypt(json.toByteArray())).putString(KEY_URL, backendUrl).remove(KEY_BOUND).apply()
    }

    fun credentials(): DeviceCredentials? = prefs.getString(KEY_CREDS, null)?.let {
        runCatching { BackendClient.JSON_CODEC.decodeFromString(DeviceCredentials.serializer(), String(decrypt(it))) }.getOrNull()
    }

    fun backendUrl(): String? = prefs.getString(KEY_URL, null)

    /** True once the backend has the Keystore public key for this enrolment. */
    fun keyBound(): Boolean = prefs.getBoolean(KEY_BOUND, false)
    fun setKeyBound() = prefs.edit().putBoolean(KEY_BOUND, true).apply()

    fun clear() = prefs.edit().clear().apply()

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build())
        return gen.generateKey()
    }

    private fun encrypt(plain: ByteArray): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        return Base64.encodeToString(c.iv + c.doFinal(plain), Base64.NO_WRAP)
    }

    private fun decrypt(blob: String): ByteArray {
        val b = Base64.decode(blob, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12)) }
        return c.doFinal(b, 12, b.size - 12)
    }

    private companion object {
        const val ALIAS = "cyberfort-device-credentials"
        const val KEY_CREDS = "creds"
        const val KEY_URL = "backend_url"
        const val KEY_BOUND = "key_bound"
    }
}
