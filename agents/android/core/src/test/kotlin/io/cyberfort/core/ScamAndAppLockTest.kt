package io.cyberfort.core

import io.cyberfort.core.applock.AppLockPin
import io.cyberfort.core.scam.ScamDetector
import io.cyberfort.core.url.UrlAnalyzer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ScamDetectorTest {
    private val d = ScamDetector(UrlAnalyzer(blocklist = setOf("evil-parcel.example")))

    @Test fun blocklisted_link_is_a_scam() {
        assertEquals(ScamDetector.Verdict.SCAM, d.analyze("Your parcel is on hold, pay here https://evil-parcel.example/pay").verdict)
    }

    @Test fun classic_bank_phish_is_a_scam() {
        val r = d.analyze("ABSA: unusual activity on your account. It has been suspended. Verify your account within 24 hours: https://absa-secure-login.top/verify and confirm your card details")
        assertEquals(ScamDetector.Verdict.SCAM, r.verdict, r.findings.toString())
    }

    @Test fun asking_for_an_otp_with_pressure_is_flagged() {
        val r = d.analyze("URGENT this is your bank. Reply with the OTP we just sent so we can stop the fraudulent payment")
        assertTrue(r.verdict != ScamDetector.Verdict.NO_INDICATORS, r.findings.toString())
    }

    @Test fun gift_card_request_is_flagged() {
        val r = d.analyze("Hi mum, this is my new number. Urgent, please buy two Google Play cards and send me the codes, call me")
        assertTrue(r.verdict != ScamDetector.Verdict.NO_INDICATORS, r.findings.toString())
    }

    @Test fun ordinary_messages_are_not_flagged() {
        listOf(
            "Your OTP is 482913. Do not share it with anyone. FNB will never ask for it.",
            "Hi, are we still on for lunch tomorrow?",
            "Your Uber is arriving now",
            "Reminder: your dentist appointment is on Tuesday at 10:00. Reply C to cancel",
            "Urgent: the meeting moved to 3pm",
            "Netflix: your new sign-in from Chrome on Windows. If this was you, no action needed.",
        ).forEach { assertEquals(ScamDetector.Verdict.NO_INDICATORS, d.analyze(it).verdict, it) }
    }
}

class AppLockPinTest {
    private val lock = AppLockPin(iterations = 1_000, maxAttempts = 3)

    @Test fun weak_pins_are_refused() {
        listOf("1234", "0000", "4321", "5678", "12", "abcd", "1111111").forEach { assertTrue(!lock.validNewPin(it), it) }
        assertTrue(lock.validNewPin("4826"))
    }

    @Test fun correct_wrong_and_lockout() {
        val stored = lock.create("4826")
        var state = AppLockPin.AttemptState()
        val (ok, s0) = lock.check("4826", stored, state, 0)
        assertIs<AppLockPin.Outcome.Correct>(ok); state = s0
        val (w1, s1) = lock.check("0001", stored, state, 0)
        assertEquals(AppLockPin.Outcome.Wrong(2), w1)
        val (_, s2) = lock.check("0002", stored, s1, 0)
        val (out, s3) = lock.check("0003", stored, s2, 0)
        assertEquals(AppLockPin.Outcome.LockedOut(30_000), out)
        // Even the right PIN is refused until the delay passes, then works.
        assertIs<AppLockPin.Outcome.LockedOut>(lock.check("4826", stored, s3, 10_000).first)
        assertIs<AppLockPin.Outcome.Correct>(lock.check("4826", stored, s3, 30_001).first)
        // A second lockout doubles the delay.
        var s = s3
        repeat(3) { s = lock.check("9999", stored, s, 40_000).second }
        assertEquals(40_000 + 60_000L, s.lockedUntilMs)
    }
}
