package io.cyberfort.core.apk

/**
 * Platform-neutral description of an app. Built from PackageManager for installed apps (in :app)
 * or from an APK file by [ApkInspector]. All risk logic works on this type only.
 */
data class AppProfile(
    val packageName: String,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val permissions: Set<String> = emptySet(),
    val components: List<Component> = emptyList(),
    val debuggable: Boolean = false,
    val usesCleartextTraffic: Boolean? = null,
    val allowBackup: Boolean? = null,
    /** SHA-256 of each signer certificate (DER), lowercase hex. */
    val signerCertSha256: List<String> = emptyList(),
    /** Installer package (e.g. com.android.vending) when known; null for APK files. */
    val installer: String? = null,
    val isSystemApp: Boolean = false,
    val apkSha256: String? = null,
) {
    enum class Kind { ACTIVITY, SERVICE, RECEIVER, PROVIDER }

    data class Component(
        val kind: Kind,
        val name: String,
        val exported: Boolean,
        /** android:permission guarding the component, e.g. android.permission.BIND_ACCESSIBILITY_SERVICE. */
        val permission: String? = null,
        val intentActions: Set<String> = emptySet(),
    )

    fun hasPermission(p: String) = p in permissions
    fun hasBoundService(bindPermission: String) =
        components.any { (it.kind == Kind.SERVICE || it.kind == Kind.RECEIVER) && it.permission == bindPermission }
    fun handlesAction(action: String) = components.any { action in it.intentActions }
}
