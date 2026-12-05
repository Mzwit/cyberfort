package io.cyberfort.core

import io.cyberfort.core.signatures.SignatureSet
import io.cyberfort.core.signed.SignedPackage
import io.cyberfort.core.signed.SignedPackage.RejectedException
import java.io.File
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SignedPackageTest {
    private val eicarSha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    @Test
    fun `verifies packages signed by the Rust release tooling (cross-language interop)`() {
        val trust = SignedPackage.TrustStore().addKeyHex("test", File(TestSupport.fixtures, "test-key.pub").readText())
        val v = SignedPackage.verify(File(TestSupport.fixtures, "signatures.pkg").readBytes(), trust, "signatures", 0)
        assertFalse(v.expired)
        val set = SignatureSet.fromVerified(v)
        assertEquals("EICAR-Test-File", set.lookup(eicarSha)?.name)
        assertEquals("EICAR-Test-File", set.lookup(eicarSha.uppercase())?.name)
        // A YARA package must not be accepted as a signature set.
        assertFailsWith<RejectedException> {
            SignedPackage.verify(File(TestSupport.fixtures, "yara.pkg").readBytes(), trust, "signatures", 0)
        }
    }

    @Test
    fun `tampered payload fails signature check`() {
        val bytes = File(TestSupport.fixtures, "signatures.pkg").readText()
        val trust = SignedPackage.TrustStore().addKeyHex("test", File(TestSupport.fixtures, "test-key.pub").readText())
        val payloadStart = bytes.indexOf("\"payload\": \"") + 12
        val c = bytes[payloadStart + 40]
        val tampered = bytes.substring(0, payloadStart + 40) + (if (c == 'A') 'B' else 'A') + bytes.substring(payloadStart + 41)
        val e = assertFailsWith<RejectedException> { SignedPackage.verify(tampered.toByteArray(), trust, "signatures", 0) }
        assertTrue("signature" in e.message!! || "base64" in e.message!!)
    }

    @Test
    fun `unknown, revoked and wrong keys are rejected`() {
        val s = TestSupport.Signer("k1")
        val pkg = s.sign("signatures", 3, """{"entries":[]}""")
        assertFailsWith<RejectedException> { SignedPackage.verify(pkg, SignedPackage.TrustStore(), "signatures", 0) }
        val other = TestSupport.Signer("k1")
        assertFailsWith<RejectedException> { SignedPackage.verify(pkg, SignedPackage.TrustStore().addKeyHex("k1", other.publicHex), "signatures", 0) }
        val trust = SignedPackage.TrustStore().addKeyHex("k1", s.publicHex)
        assertNotNull(SignedPackage.verify(pkg, trust, "signatures", 0))
        trust.revoke("k1")
        assertFailsWith<RejectedException> { SignedPackage.verify(pkg, trust, "signatures", 0) }
    }

    @Test
    fun `rollback, expiry and content hash are enforced`() {
        val s = TestSupport.Signer()
        val trust = SignedPackage.TrustStore().addKeyHex(s.keyId, s.publicHex)
        val v5 = s.sign("signatures", 5, """{"entries":[]}""")
        assertFailsWith<RejectedException> { SignedPackage.verifyForInstall(v5, trust, "signatures", installed = 5) }
        assertFailsWith<RejectedException> { SignedPackage.verifyForInstall(v5, trust, "signatures", installed = 7) }
        assertEquals(5, SignedPackage.verifyForInstall(v5, trust, "signatures", installed = 4).manifest.version)

        val old = s.sign("signatures", 9, """{"entries":[]}""", expires = Instant.now().minusSeconds(60))
        assertTrue(SignedPackage.verify(old, trust, "signatures", 0).expired) // usable if already installed
        assertFailsWith<RejectedException> { SignedPackage.verifyForInstall(old, trust, "signatures", 1) }

        val badHash = s.sign("signatures", 10, """{"entries":[]}""", tamperHash = true)
        assertFailsWith<RejectedException> { SignedPackage.verify(badHash, trust, "signatures", 0) }
        assertFailsWith<RejectedException> { SignedPackage.verify("not json".toByteArray(), trust, "signatures", 0) }
    }

    @Test
    fun `signature set rejects malformed entries`() {
        val s = TestSupport.Signer()
        val trust = SignedPackage.TrustStore().addKeyHex(s.keyId, s.publicHex)
        val bad = s.sign("signatures", 1, """{"entries":[{"sha256":"xyz","name":"n","severity":"high"}]}""")
        assertFailsWith<IllegalArgumentException> { SignatureSet.fromVerified(SignedPackage.verify(bad, trust, "signatures", 0)) }
        val badSev = s.sign("signatures", 1, """{"entries":[{"sha256":"${"a".repeat(64)}","name":"n","severity":"extreme"}]}""")
        assertFailsWith<IllegalArgumentException> { SignatureSet.fromVerified(SignedPackage.verify(badSev, trust, "signatures", 0)) }
    }
}
