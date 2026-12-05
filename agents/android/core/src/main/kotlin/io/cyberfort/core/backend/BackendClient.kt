package io.cyberfort.core.backend

import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import java.time.Duration
import java.time.Instant

class BackendException(val status: Int, message: String) : Exception(message) {
    /** 4xx other than 401/408/429 will not succeed on retry: drop the outbox item. */
    val permanent: Boolean get() = status in 400..499 && status !in setOf(401, 408, 429)
}

/**
 * Blocking client for the backend agent API. Call it from a background thread (WorkManager).
 * HTTPS is required except for loopback / emulator-host development URLs.
 */
class BackendClient(
    baseUrl: String,
    private val credentials: () -> DeviceCredentials?,
    pinner: CertificatePinner? = null,
    http: OkHttpClient? = null,
    /** When the device enrolled with a bound key, every token request is signed with it. */
    private val signer: DeviceKeySigner? = null,
) {
    private val base: HttpUrl = baseUrl.trimEnd('/').plus("/").toHttpUrl()
    private val client: OkHttpClient
    private var token: String? = null
    private var tokenExpiry: Instant = Instant.EPOCH

    init {
        val devHost = base.host in setOf("localhost", "127.0.0.1", "10.0.2.2", "::1")
        require(base.isHttps || devHost) { "backend URL must use HTTPS" }
        client = (http?.newBuilder() ?: OkHttpClient.Builder())
            .connectTimeout(Duration.ofSeconds(15)).readTimeout(Duration.ofSeconds(60))
            .apply { if (pinner != null) certificatePinner(pinner) }
            .build()
    }

    fun enroll(req: EnrollRequest): DeviceCredentials =
        decode(DeviceCredentials.serializer(), execute(post("api/v1/agent/enroll", encode(EnrollRequest.serializer(), req)), auth = false))

    fun heartbeat(req: HeartbeatRequest): HeartbeatResponse =
        decode(HeartbeatResponse.serializer(), authed { post("api/v1/agent/heartbeat", encode(HeartbeatRequest.serializer(), req)) })

    fun uploadScan(report: ScanReport): ScanSession =
        decode(ScanSession.serializer(), authed { post("api/v1/agent/scans", encode(ScanReport.serializer(), report)) })

    fun uploadEvents(batch: EventBatch): IngestResult =
        decode(IngestResult.serializer(), authed { post("api/v1/agent/events", encode(EventBatch.serializer(), batch)) })

    /** Step 1 of Play Integrity: get a nonce. Fails with HTTP 501 when the server has no Google credentials. */
    fun integrityChallenge(): IntegrityChallenge =
        decode(IntegrityChallenge.serializer(), authed { post("api/v1/agent/integrity/challenge", "".toRequestBody(JSON)) })

    /** Step 2: send the token the Play Integrity API returned for that nonce; the server verifies it with Google. */
    fun submitIntegrityToken(token: String): IntegrityVerdict =
        decode(IntegrityVerdict.serializer(), authed {
            post("api/v1/agent/integrity/verdict", encode(IntegrityVerdictRequest.serializer(), IntegrityVerdictRequest(token)))
        })

    /** Upgrade an already-enrolled device to key binding (one-time; the server refuses to replace a key). */
    fun bindKey(key: DeviceKeySigner) {
        val c = credentials() ?: throw BackendException(401, "device is not enrolled")
        authed { post("api/v1/agent/bind-key", encode(BindKeyRequest.serializer(),
            BindKeyRequest(key.publicKeySpki(), DeviceProofs.next(key, c.deviceId)))) }
    }

    fun uploadInventory(inv: InventoryUpload): String =
        authed { Request.Builder().url(base.resolve("api/v1/agent/inventory")!!).put(encode(InventoryUpload.serializer(), inv)) }

    /** Raw upload used by the app's outbox (kind -> endpoint), so queued JSON is sent unchanged. */
    fun sendQueued(kind: String, json: String): String {
        val body = json.toRequestBody(JSON)
        return authed {
            when (kind) {
                "scan" -> post("api/v1/agent/scans", body)
                "events" -> post("api/v1/agent/events", body)
                "network_events" -> post("api/v1/agent/network-events", body)
                "inventory" -> Request.Builder().url(base.resolve("api/v1/agent/inventory")!!).put(body)
                else -> throw BackendException(400, "unknown outbox kind $kind")
            }
        }
    }

    fun policyJson(): String = authed { Request.Builder().url(base.resolve("api/v1/agent/policy")!!).get() }

    @Synchronized
    private fun accessToken(force: Boolean): String {
        val now = Instant.now()
        val cached = token
        if (!force && cached != null && now.isBefore(tokenExpiry.minusSeconds(60))) return cached
        val c = credentials() ?: throw BackendException(401, "device is not enrolled")
        val r = decode(TokenResponse.serializer(), execute(post("api/v1/agent/token",
            encode(TokenRequest.serializer(), TokenRequest(c.deviceId, c.deviceSecret,
                signer?.let { DeviceProofs.next(it, c.deviceId) }))), auth = false))
        token = r.accessToken
        tokenExpiry = now.plusSeconds(r.expiresIn)
        return r.accessToken
    }

    private fun authed(build: () -> Request.Builder): String {
        for (attempt in 0..1) {
            // Token first: a signed token request must precede any key proof built into the request body.
            val bearer = accessToken(force = attempt > 0)
            val req = build().header("Authorization", "Bearer $bearer").build()
            client.newCall(req).execute().use { r ->
                val text = r.body.string()
                if (r.code == 401 && attempt == 0) return@use
                if (!r.isSuccessful) throw BackendException(r.code, "HTTP ${r.code}: ${text.take(500)}")
                return text
            }
        }
        throw BackendException(401, "device token rejected")
    }

    private fun execute(b: Request.Builder, auth: Boolean): String {
        check(!auth)
        client.newCall(b.build()).execute().use { r ->
            val text = r.body.string()
            if (!r.isSuccessful) throw BackendException(r.code, "HTTP ${r.code}: ${text.take(500)}")
            return text
        }
    }

    private fun post(path: String, body: RequestBody) = Request.Builder().url(base.resolve(path)!!).post(body)
    private fun <T> encode(s: KSerializer<T>, v: T) = JSON_CODEC.encodeToString(s, v).toRequestBody(JSON)
    private fun <T> decode(s: KSerializer<T>, text: String) = JSON_CODEC.decodeFromString(s, text)

    companion object {
        private val JSON = "application/json".toMediaType()
        val JSON_CODEC = Json { ignoreUnknownKeys = true; explicitNulls = false; encodeDefaults = true }
    }
}
