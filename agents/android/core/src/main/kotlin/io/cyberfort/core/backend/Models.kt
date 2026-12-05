package io.cyberfort.core.backend

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

// Wire models for /api/v1/agent/*. Field names mirror backend/app/schemas/common.py.

@Serializable
data class EnrollRequest(
    @SerialName("enrollment_token") val enrollmentToken: String,
    val platform: String = "android",
    val hostname: String,
    @SerialName("os_name") val osName: String = "Android",
    @SerialName("os_version") val osVersion: String,
    @SerialName("os_build") val osBuild: String? = null,
    val architecture: String? = null,
    @SerialName("agent_version") val agentVersion: String,
    @SerialName("hardware_fingerprint") val hardwareFingerprint: String? = null,
    /** Base64 SPKI of the device-bound key; once set, every token request must be signed by that key. */
    @SerialName("device_public_key") val devicePublicKey: String? = null,
)

@Serializable
data class DeviceCredentials(
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_secret") val deviceSecret: String,
    @SerialName("organisation_id") val organisationId: String,
)

@Serializable
internal data class TokenRequest(
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_secret") val deviceSecret: String,
    val proof: DeviceProof? = null,
)

@Serializable
data class DeviceProof(@SerialName("timestamp_ms") val timestampMs: Long, val signature: String)

@Serializable
internal data class BindKeyRequest(@SerialName("device_public_key") val devicePublicKey: String, val proof: DeviceProof)

@Serializable
internal data class TokenResponse(@SerialName("access_token") val accessToken: String, @SerialName("expires_in") val expiresIn: Long)

@Serializable
data class ProtectionState(
    @SerialName("realtime_protection") val realtimeProtection: Boolean? = null,
    @SerialName("network_protection") val networkProtection: Boolean? = null,
    @SerialName("web_protection") val webProtection: Boolean? = null,
    @SerialName("os_defender_active") val osDefenderActive: Boolean? = null,
    @SerialName("signature_version") val signatureVersion: String? = null,
    @SerialName("engine_version") val engineVersion: String? = null,
    @SerialName("last_full_scan_at") val lastFullScanAt: String? = null,
    @SerialName("last_quick_scan_at") val lastQuickScanAt: String? = null,
    @SerialName("device_integrity") val deviceIntegrity: String? = null,
    /** Build.VERSION.SECURITY_PATCH, used by the backend for Android Security Bulletin matching. */
    @SerialName("security_patch") val securityPatch: String? = null,
    /** Build.SOC_MANUFACTURER (API 31+); lets chipset-vendor CVEs be matched instead of guessed. */
    @SerialName("soc_manufacturer") val socManufacturer: String? = null,
    val manufacturer: String? = null,
    val model: String? = null,
)

@Serializable
data class HeartbeatRequest(
    @SerialName("agent_version") val agentVersion: String,
    @SerialName("os_version") val osVersion: String? = null,
    @SerialName("os_build") val osBuild: String? = null,
    val protection: ProtectionState? = null,
)

@Serializable
data class HeartbeatResponse(
    @SerialName("server_time") val serverTime: String,
    @SerialName("policy_id") val policyId: String? = null,
    @SerialName("policy_version") val policyVersion: Int? = null,
)

@Serializable
data class SoftwareItem(
    val name: String,
    val vendor: String? = null,
    val version: String? = null,
    @SerialName("package_id") val packageId: String? = null,
    @SerialName("install_source") val installSource: String? = null,
)

@Serializable
data class InventoryUpload(@SerialName("collected_at") val collectedAt: String, val items: List<SoftwareItem>)

@Serializable
data class SecurityEvent(
    @SerialName("client_event_id") val clientEventId: String,
    @SerialName("event_type") val eventType: String,
    val severity: String,
    val source: String,
    val summary: String,
    val details: JsonObject? = null,
    @SerialName("occurred_at") val occurredAt: String,
)

@Serializable
data class EventBatch(val events: List<SecurityEvent>)

@Serializable
data class Threat(
    @SerialName("threat_name") val threatName: String,
    val family: String? = null,
    val category: String? = null,
    val severity: String,
    @SerialName("detection_method") val detectionMethod: String,
    val confidence: Double,
    val explanation: String? = null,
    @SerialName("action_taken") val actionTaken: String = "none",
)

@Serializable
data class ScanResultItem(
    @SerialName("object_path") val objectPath: String,
    val sha256: String? = null,
    val verdict: String,
    @SerialName("detection_method") val detectionMethod: String? = null,
    @SerialName("threat_name") val threatName: String? = null,
    val confidence: Double? = null,
    val explanation: String? = null,
    val threat: Threat? = null,
)

@Serializable
data class ScanReport(
    @SerialName("client_scan_id") val clientScanId: String,
    @SerialName("scan_type") val scanType: String,
    val status: String,
    @SerialName("started_at") val startedAt: String,
    @SerialName("finished_at") val finishedAt: String,
    @SerialName("objects_scanned") val objectsScanned: Int,
    @SerialName("engine_version") val engineVersion: String? = null,
    @SerialName("signature_version") val signatureVersion: String? = null,
    val error: String? = null,
    val results: List<ScanResultItem> = emptyList(),
)

@Serializable
data class ScanSession(val id: String, @SerialName("threats_found") val threatsFound: Int, val status: String)

@Serializable
data class IngestResult(val accepted: Int, val duplicates: Int)

/** Single-use nonce to pass to the Play Integrity API (`IntegrityTokenRequest.setNonce`). */
@Serializable
data class IntegrityChallenge(val nonce: String, @SerialName("expires_at") val expiresAt: String)

@Serializable
data class IntegrityVerdictRequest(@SerialName("integrity_token") val integrityToken: String)

/** Verdict as verified by the backend with Google; "compromised" can only come from here. */
@Serializable
data class IntegrityVerdict(
    @SerialName("device_integrity") val deviceIntegrity: String,
    @SerialName("device_labels") val deviceLabels: List<String>,
    @SerialName("app_verdict") val appVerdict: String? = null,
    val licensing: String? = null,
)
