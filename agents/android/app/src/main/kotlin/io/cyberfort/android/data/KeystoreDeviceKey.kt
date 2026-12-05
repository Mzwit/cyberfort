package io.cyberfort.android.data

import android.content.pm.PackageManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.cyberfort.core.backend.DeviceKeySigner
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * Non-exportable EC P-256 key in the Android Keystore (StrongBox when the device has it, otherwise the
 * TEE or, on devices without hardware backing, software keystore). The private key never leaves the
 * keystore, so a copied device secret cannot be used from another device.
 */
class KeystoreDeviceKey private constructor(private val alias: String) : DeviceKeySigner {
    private fun entry(): KeyStore.PrivateKeyEntry =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.getEntry(alias, null) as KeyStore.PrivateKeyEntry

    override fun publicKeySpki(): String = Base64.getEncoder().encodeToString(entry().certificate.publicKey.encoded)

    override fun sign(message: ByteArray): ByteArray {
        val key: PrivateKey = entry().privateKey
        return Signature.getInstance("SHA256withECDSA").run { initSign(key); update(message); sign() }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "cyberfort-device-binding"

        fun existing(): KeystoreDeviceKey? =
            if (KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.containsAlias(ALIAS)) KeystoreDeviceKey(ALIAS) else null

        /** Creates the key if needed. Re-enrolment reuses it; deleting app data removes it. */
        fun getOrCreate(context: Context): KeystoreDeviceKey {
            existing()?.let { return it }
            val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            try {
                generate(strongBox)
            } catch (e: StrongBoxUnavailableException) {
                generate(false)
            }
            return KeystoreDeviceKey(ALIAS)
        }

        private fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(strongBox)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run { initialize(spec); generateKeyPair() }
        }
    }
}
