# kotlinx.serialization: keep generated serializers for wire models.
-keepclassmembers @kotlinx.serialization.Serializable class io.cyberfort.** { *** Companion; *** serializer(...); }
-keep class io.cyberfort.core.backend.** { *; }
# BouncyCastle Ed25519 is referenced reflectively by nothing, but keep its signers intact.
-keep class org.bouncycastle.crypto.signers.Ed25519Signer { *; }
-dontwarn org.bouncycastle.**
-dontwarn okhttp3.internal.platform.**
