package io.cyberfort.core

import io.cyberfort.core.backend.BackendClient
import io.cyberfort.core.backend.BackendException
import io.cyberfort.core.backend.DeviceCredentials
import io.cyberfort.core.backend.DeviceProofs
import io.cyberfort.core.backend.SoftwareDeviceKey
import io.cyberfort.core.backend.EnrollRequest
import io.cyberfort.core.backend.EventBatch
import io.cyberfort.core.backend.HeartbeatRequest
import io.cyberfort.core.backend.ProtectionState
import io.cyberfort.core.backend.ScanReport
import io.cyberfort.core.backend.ScanResultItem
import io.cyberfort.core.backend.SecurityEvent
import io.cyberfort.core.backend.Threat
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.time.temporal.ChronoUnit
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BackendClientTest {
    @Test
    fun `requires https for non-development hosts`() {
        assertFailsWith<IllegalArgumentException> { BackendClient("http://api.cyberfort.example", { null }) }
        BackendClient("https://api.cyberfort.example", { null })
        BackendClient("http://10.0.2.2:8000", { null })
    }

    @Test
    fun `refreshes the device token once on 401`() {
        MockWebServer().use { s ->
            s.start()
            s.enqueue(MockResponse.Builder().code(200).body("""{"access_token":"t1","token_type":"bearer","expires_in":900}""").build())
            s.enqueue(MockResponse.Builder().code(401).body("{}").build())
            s.enqueue(MockResponse.Builder().code(200).body("""{"access_token":"t2","token_type":"bearer","expires_in":900}""").build())
            s.enqueue(MockResponse.Builder().code(200).body("""{"server_time":"2026-12-05T00:00:00Z","policy_id":null,"policy_version":null}""").build())
            val c = BackendClient(s.url("/").toString(), { DeviceCredentials(UUID.randomUUID().toString(), "s".repeat(40), "org") })
            c.heartbeat(HeartbeatRequest("0.4.0"))
            assertEquals("/api/v1/agent/token", s.takeRequest().url.encodedPath)
            assertEquals("Bearer t1", s.takeRequest().headers["Authorization"])
            s.takeRequest()
            val hb = s.takeRequest()
            assertEquals("Bearer t2", hb.headers["Authorization"])
            assertTrue(hb.body!!.utf8().contains("\"agent_version\":\"0.4.0\""))
        }
    }

    @Test
    fun `token requests carry a verifiable key proof with increasing timestamps`() {
        MockWebServer().use { s ->
            s.start()
            s.enqueue(MockResponse.Builder().code(200).body("""{"access_token":"t","token_type":"bearer","expires_in":900}""").build())
            s.enqueue(MockResponse.Builder().code(200).body("""{"bound":true}""").build())
            val key = SoftwareDeviceKey()
            val id = UUID.randomUUID().toString()
            val c = BackendClient(s.url("/").toString(), { DeviceCredentials(id, "s".repeat(40), "org") }, signer = key)
            c.bindKey(key)
            val proof = Json.parseToJsonElement(s.takeRequest().body!!.utf8()).jsonObject["proof"]!!.jsonObject
            val ts = proof["timestamp_ms"]!!.jsonPrimitive.content.toLong()
            val sig = Base64.getDecoder().decode(proof["signature"]!!.jsonPrimitive.content)
            val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(key.publicKeySpki())))
            val ok = Signature.getInstance("SHA256withECDSA").run { initVerify(pub); update(DeviceProofs.message(id, ts)); verify(sig) }
            assertTrue(ok, "the proof must verify against the registered public key")
            assertEquals("cyberfort-device-token-v1\n$id\n$ts", String(DeviceProofs.message(id, ts)))
            val bind = Json.parseToJsonElement(s.takeRequest().body!!.utf8()).jsonObject
            assertEquals(key.publicKeySpki(), bind["device_public_key"]!!.jsonPrimitive.content)
            val bindTs = bind["proof"]!!.jsonObject["timestamp_ms"]!!.jsonPrimitive.content.toLong()
            assertTrue(bindTs > ts, "proof timestamps must strictly increase")
        }
    }

    @Test
    fun `play integrity challenge and verdict round trip`() {
        MockWebServer().use { s ->
            s.start()
            s.enqueue(MockResponse.Builder().code(200).body("""{"access_token":"t1","token_type":"bearer","expires_in":900}""").build())
            s.enqueue(MockResponse.Builder().code(200).body("""{"nonce":"bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U","expires_at":"2026-12-05T00:10:00Z"}""").build())
            s.enqueue(MockResponse.Builder().code(200).body("""{"device_integrity":"warning","device_labels":["MEETS_BASIC_INTEGRITY"],"app_verdict":"PLAY_RECOGNIZED","licensing":null}""").build())
            val c = BackendClient(s.url("/").toString(), { DeviceCredentials(UUID.randomUUID().toString(), "s".repeat(40), "org") })
            val ch = c.integrityChallenge()
            assertEquals("bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U", ch.nonce)
            val v = c.submitIntegrityToken("eyJ.token.from-play-integrity")
            assertEquals("warning", v.deviceIntegrity)
            assertEquals(listOf("MEETS_BASIC_INTEGRITY"), v.deviceLabels)
            s.takeRequest()
            val chReq = s.takeRequest()
            assertEquals("/api/v1/agent/integrity/challenge", chReq.url.encodedPath)
            assertEquals("POST", chReq.method)
            val vReq = s.takeRequest()
            assertEquals("/api/v1/agent/integrity/verdict", vReq.url.encodedPath)
            assertEquals("Bearer t1", vReq.headers["Authorization"])
            assertTrue(vReq.body!!.utf8().contains("\"integrity_token\":\"eyJ.token.from-play-integrity\""))
        }
    }

    @Test
    fun `permanent vs retryable errors`() {
        assertTrue(BackendException(422, "").permanent)
        assertFalse(BackendException(429, "").permanent)
        assertFalse(BackendException(503, "").permanent)
    }

    /** Live end-to-end run against a real backend (set CYBERFORT_E2E_API and CYBERFORT_E2E_ENROLL_TOKEN). */
    @Test
    fun `end to end against a running backend`() {
        val api = System.getenv("CYBERFORT_E2E_API").orEmpty()
        val tok = System.getenv("CYBERFORT_E2E_ENROLL_TOKEN").orEmpty()
        assumeTrue(api.isNotEmpty() && tok.isNotEmpty(), "E2E backend not configured")
        var creds: DeviceCredentials? = null
        val key = SoftwareDeviceKey()
        val c = BackendClient(api, { creds }, signer = key)
        creds = c.enroll(EnrollRequest(tok, hostname = "android-e2e-${UUID.randomUUID().toString().take(8)}", osVersion = "16", osBuild = "BP2A.250605", agentVersion = "0.4.0", architecture = "arm64-v8a", devicePublicKey = key.publicKeySpki()))
        // Once the device is key-bound, the secret alone must not yield a token.
        assertFailsWith<BackendException> { BackendClient(api, { creds }).heartbeat(HeartbeatRequest("0.4.0")) }
        val hb = c.heartbeat(HeartbeatRequest("0.4.0", "16", protection = ProtectionState(realtimeProtection = false, webProtection = true, deviceIntegrity = "unknown")))
        assertTrue(hb.serverTime.isNotEmpty())
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val ing = c.uploadEvents(EventBatch(listOf(SecurityEvent("ev-${UUID.randomUUID()}", "app.risk_assessed", "medium", "android-app-scanner",
            "com.flashlight.free has banking-trojan capabilities", occurredAt = now.toString()))))
        assertEquals(1, ing.accepted)
        val scan = c.uploadScan(ScanReport("scan-${UUID.randomUUID()}", "apk", "completed", now.minusSeconds(5).toString(), now.toString(), 1,
            engineVersion = "android-core-0.4.0", results = listOf(ScanResultItem("content://downloads/eicar.apk", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "malicious", "signature", "EICAR-Test-File", 1.0, "SHA-256 matches signature EICAR-Test-File",
                Threat("EICAR-Test-File", "EICAR", "test", "low", "signature", 1.0, actionTaken = "none")))))
        assertEquals(1, scan.threatsFound)
        println("E2E ok: device=${creds.deviceId} scan=${scan.id}")
    }
}
