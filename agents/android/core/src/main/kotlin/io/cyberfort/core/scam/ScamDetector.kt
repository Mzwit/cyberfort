package io.cyberfort.core.scam

import io.cyberfort.core.Finding
import io.cyberfort.core.Severity
import io.cyberfort.core.url.UrlAnalyzer

/**
 * Scam alerts for messages (SMS, chat notifications, text shared to CYBERFORT).
 *
 * A message is flagged only when its links are bad on their own ([UrlAnalyzer]: blocklisted or
 * suspicious), or when several independent scam signs appear together: pressure ("within 24 hours",
 * "account suspended"), a request for codes, passwords or card details, a payment or prize hook, and a
 * link or number to act on. A single sign never flags a message, so ordinary bank notices and
 * one-time codes sent *to* you are not reported. Verdicts: SCAM, SUSPICIOUS, NO_INDICATORS (never "safe").
 */
class ScamDetector(private val urls: UrlAnalyzer = UrlAnalyzer()) {
    enum class Verdict { NO_INDICATORS, SUSPICIOUS, SCAM }

    data class Result(val verdict: Verdict, val score: Int, val findings: List<Finding>, val links: List<UrlAnalyzer.Result>)

    fun analyze(text: String, sender: String? = null): Result {
        val t = text.lowercase()
        val findings = ArrayList<Finding>()
        var score = 0

        val links = LINK.findAll(text).map { it.value.trimEnd('.', ',', ')', '!', '?') }.distinct().take(10).map { urls.analyze(it) }.toList()
        links.firstOrNull { it.verdict == UrlAnalyzer.Verdict.MALICIOUS }?.let {
            findings += Finding("scam.link_blocklisted", Severity.HIGH, "Known dangerous link", "${it.host} is on the CYBERFORT blocklist.")
            score += 100
        }
        links.firstOrNull { it.verdict == UrlAnalyzer.Verdict.SUSPICIOUS }?.let { r ->
            findings += Finding("scam.link_suspicious", Severity.MEDIUM, "Suspicious link", r.findings.joinToString("; ") { it.title })
            score += 45
        }

        val urgency = URGENCY.filter { it in t }
        if (urgency.isNotEmpty()) {
            findings += Finding("scam.urgency", Severity.LOW, "Pressure to act fast", urgency.take(3).joinToString(", ") { "\"$it\"" })
            score += if (urgency.size >= 2) 25 else 15
        }
        val loginLink = links.firstOrNull { l -> l.registrableDomain != null && LOGIN_WORDS.any { it in l.registrableDomain } }
        if (loginLink != null) {
            findings += Finding("scam.login_domain", Severity.MEDIUM, "Login-looking web address",
                "'${loginLink.registrableDomain}' is dressed up to look like a sign-in page; real services use their own name.")
            score += 15
        }
        if (links.any { l -> RISKY_TLDS.any { l.host?.endsWith(it) == true } }) score += 10
        val secret = SECRETS.firstOrNull { it.containsMatchIn(t) }
        val asksSecret = secret != null && !OTP_DELIVERY.containsMatchIn(t)
        if (asksSecret) { findings += Finding("scam.asks_secret", Severity.HIGH, "Asks for a code, password or card details",
            "Banks and real services never ask you to send these by message or a link."); score += 35 }
        val hook = HOOKS.firstOrNull { it in t }
        if (hook != null) { findings += Finding("scam.hook", Severity.MEDIUM, "Prize, refund or payment bait", "\"$hook\""); score += 20 }
        val impersonated = IMPERSONATED.firstOrNull { it in t }
        if (impersonated != null && (asksSecret || hook != null || links.isNotEmpty())) {
            findings += Finding("scam.impersonation", Severity.LOW, "Claims to be $impersonated", "Check by contacting them through their official app or number.")
            score += 10
        }
        if (links.any { it.registrableDomain in UrlAnalyzer.SHORTENERS }) score += 10
        if (CRYPTO_GIFTCARD.containsMatchIn(t)) { findings += Finding("scam.payment_method", Severity.MEDIUM, "Asks for gift cards or crypto",
            "Payment by gift card or cryptocurrency is a hallmark of scams."); score += 30 }
        if (sender != null && sender.any { it.isLetter() } && links.isNotEmpty() && WRONG_NUMBER.any { it in t }) score += 10

        // Several weak signs only count when there is something to act on (a link or a request to reply/call).
        val actionable = links.isNotEmpty() || asksSecret || CALL_TO_ACTION.any { it in t }
        if (!actionable) score = minOf(score, 30)
        score = score.coerceAtMost(100)
        val verdict = when {
            score >= 70 -> Verdict.SCAM
            score >= 45 -> Verdict.SUSPICIOUS
            else -> Verdict.NO_INDICATORS
        }
        return Result(verdict, score, findings, links)
    }

    companion object {
        private val LINK = Regex("""(?i)\b(?:https?://|www\.)[^\s<>"]+|\b[a-z0-9-]{2,63}\.(?:com|net|org|info|xyz|top|click|link|site|online|shop|live|co\.za|co\.uk|ly|me|io|app)(?:/[^\s<>"]*)?""")
        private val LOGIN_WORDS = listOf("login", "signin", "secure", "verify", "verification", "update-account", "account-", "-account", "banking-", "auth")
        private val RISKY_TLDS = listOf(".top", ".xyz", ".click", ".link", ".live", ".online", ".site", ".shop", ".icu", ".buzz", ".rest")
        private val URGENCY = listOf("within 24 hours", "within 24hrs", "immediately", "urgent", "final notice", "last warning", "account will be",
            "has been suspended", "has been locked", "unusual activity", "suspicious activity", "verify your account", "act now", "expires today")
        private val SECRETS = listOf(
            Regex("""\b(send|share|give|reply with|confirm|enter|provide)\b.{0,40}\b(otp|one[- ]time (pin|code|password)|verification code|pin|password|cvv|card number|login details)"""),
            Regex("""\b(update|confirm|verify)\b.{0,30}\b(card|banking|bank) (details|information|info)"""),
        )
        // "Your OTP is 123456. Do not share it" is the bank delivering a code, not a scam asking for one.
        private val OTP_DELIVERY = Regex("""\b(your|the)\b.{0,20}\b(otp|code|pin)\b.{0,10}\b(is|:)\s*\d{4,8}\b.{0,80}\b(do not|don't|never) share""")
        private val HOOKS = listOf("you have won", "you've won", "claim your prize", "claim your reward", "refund", "unclaimed", "free gift",
            "lottery", "inheritance", "investment opportunity", "guaranteed return", "parcel is on hold", "delivery fee", "customs fee", "unpaid toll")
        private val IMPERSONATED = listOf("bank", "sars", "irs", "hmrc", "post office", "dhl", "fedex", "ups", "amazon", "paypal", "netflix",
            "whatsapp support", "microsoft support", "apple support", "police")
        private val CRYPTO_GIFTCARD = Regex("""\b(gift ?cards?|itunes cards?|google play cards?|steam cards?|bitcoin|btc|usdt|crypto ?wallet)\b""")
        private val CALL_TO_ACTION = listOf("click", "tap", "call", "reply", "visit", "log in", "login", "sign in")
        private val WRONG_NUMBER = listOf("hi mum", "hi mom", "hi dad", "new number")
    }
}
