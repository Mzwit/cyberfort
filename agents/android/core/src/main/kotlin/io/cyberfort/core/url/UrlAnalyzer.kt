package io.cyberfort.core.url

import io.cyberfort.core.Finding
import io.cyberfort.core.Severity
import java.net.IDN
import java.net.URI

/**
 * Phishing / malicious-link analysis for URLs the user opens or shares to CYBERFORT.
 *
 * * `MALICIOUS` only for an exact domain match in the signed reputation blocklist.
 * * `SUSPICIOUS` when heuristic weight reaches [suspiciousThreshold]. Every contributing rule is listed.
 * * `NO_INDICATORS` otherwise. This is deliberately not called "safe".
 *
 * The registrable-domain calculation uses a compact multi-label suffix list rather than the full
 * Public Suffix List, so for rare suffixes the "registrable domain" may be one label too short.
 */
class UrlAnalyzer(
    private val blocklist: Set<String> = emptySet(),
    private val brands: Map<String, Set<String>> = DEFAULT_BRANDS,
    private val suspiciousThreshold: Int = 50,
) {
    enum class Verdict(val wire: String) { NO_INDICATORS("clean"), SUSPICIOUS("suspicious"), MALICIOUS("malicious"), INVALID("error") }

    data class Result(val url: String, val host: String?, val registrableDomain: String?, val verdict: Verdict, val score: Int, val findings: List<Finding>)

    private data class Hit(val finding: Finding, val weight: Int)

    fun analyze(raw: String): Result {
        val trimmed = raw.trim()
        val schemeOnly = "://" !in trimmed && OTHER_SCHEME.containsMatchIn(trimmed) // javascript:, data:, mailto:, intent:
        val uri = if (schemeOnly) null else try { URI(if ("://" in trimmed) trimmed else "http://$trimmed") } catch (_: Exception) { null }
        val scheme = uri?.scheme?.lowercase()
        val rawHost = uri?.rawAuthority?.substringAfterLast('@')?.substringBefore(':')?.trimEnd('.')?.lowercase()
        if (uri == null || rawHost.isNullOrEmpty() || scheme !in setOf("http", "https")) {
            return Result(raw, null, null, Verdict.INVALID, 0, listOf(Finding("url.invalid", Severity.INFO, "Not a web link", "Could not parse an http(s) URL.")))
        }
        val asciiHost = try { IDN.toASCII(rawHost, IDN.ALLOW_UNASSIGNED) } catch (_: Exception) { rawHost }.lowercase()
        val registrable = registrableDomain(asciiHost)

        // Exact reputation match on the host or any parent domain.
        var d: String? = asciiHost
        while (d != null) {
            if (d in blocklist) {
                return Result(raw, asciiHost, registrable, Verdict.MALICIOUS, 100, listOf(
                    Finding("reputation.domain", Severity.HIGH, "Known malicious domain", "'$d' is on the signed CYBERFORT blocklist.")))
            }
            d = d.substringAfter('.', "").ifEmpty { null }
        }

        val hits = ArrayList<Hit>()
        val isIp = IPV4.matches(asciiHost) || asciiHost.startsWith("[")
        if (uri.rawAuthority.contains('@')) hits += Hit(Finding("url.userinfo", Severity.HIGH, "Hidden destination",
            "The link contains '@'; everything before it is ignored and the real site is '$asciiHost'."), 45)
        if (isIp) hits += Hit(Finding("url.ip_host", Severity.MEDIUM, "Raw IP address", "Link points to an IP address instead of a domain name."), 30)
        if (asciiHost.split('.').any { it.startsWith("xn--") }) {
            val unicode = IDN.toUnicode(asciiHost)
            if (mixedScripts(unicode)) hits += Hit(Finding("url.homograph", Severity.HIGH, "Look-alike characters",
                "The domain '$unicode' mixes alphabets (for example Latin and Cyrillic), a common impersonation trick."), 50)
            else hits += Hit(Finding("url.punycode", Severity.LOW, "Internationalised domain", "Domain uses non-Latin characters ('$unicode')."), 10)
        }

        if (!isIp && registrable != null) {
            val regLabel = registrable.substringBefore('.')
            for ((brand, official) in brands) {
                if (official.any { asciiHost == it || asciiHost.endsWith(".$it") }) continue
                val inHostOrPath = asciiHost.contains(brand) || (uri.rawPath ?: "").lowercase().contains(brand)
                val lookalike = regLabel != brand && regLabel.length >= 4 && levenshtein(regLabel, brand) in 1..2 && brand.length >= 5
                if (lookalike) hits += Hit(Finding("url.lookalike", Severity.HIGH, "Imitates $brand",
                    "'$registrable' is one or two characters away from $brand's real domain."), 50)
                else if (inHostOrPath) hits += Hit(Finding("url.brand_mismatch", Severity.MEDIUM, "Mentions $brand on another site",
                    "The link mentions '$brand' but is hosted on '$registrable', not ${official.joinToString(" / ")}."), 35)
            }
            val sub = asciiHost.removeSuffix(registrable).trimEnd('.')
            if (sub.count { it == '.' } >= 3) hits += Hit(Finding("url.deep_subdomain", Severity.LOW, "Many subdomains",
                "Unusually deep subdomain chain, often used to push the real domain out of view."), 15)
        }
        val pathQuery = ((uri.rawPath ?: "") + "?" + (uri.rawQuery ?: "")).lowercase()
        if (scheme == "http" && CREDENTIAL_WORDS.any { it in pathQuery }) hits += Hit(Finding("url.cleartext_login", Severity.MEDIUM,
            "Login page without encryption", "Credential-related page served over plain HTTP."), 25)
        if (raw.length > 200) hits += Hit(Finding("url.long", Severity.LOW, "Very long link", "Link is ${raw.length} characters long."), 10)
        if (registrable in SHORTENERS) hits += Hit(Finding("url.shortener", Severity.INFO, "Shortened link",
            "The final destination is hidden behind a URL shortener."), 5)
        if (asciiHost.count { it == '-' } >= 4) hits += Hit(Finding("url.hyphens", Severity.LOW, "Many hyphens in domain", "Hyphen-heavy domains are common in phishing kits."), 10)

        val score = hits.sumOf { it.weight }.coerceAtMost(99)
        val verdict = if (score >= suspiciousThreshold) Verdict.SUSPICIOUS else Verdict.NO_INDICATORS
        return Result(raw, asciiHost, registrable, verdict, score, hits.map { it.finding })
    }

    companion object {
        private val OTHER_SCHEME = Regex("^[A-Za-z][A-Za-z0-9+.-]*:(?!\\d)")
        private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        private val CREDENTIAL_WORDS = listOf("login", "signin", "sign-in", "verify", "password", "account", "wallet", "banking", "otp")
        private val MULTI_LABEL_SUFFIXES = setOf(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.za", "org.za", "gov.za", "co.nz", "co.jp",
            "co.in", "co.kr", "com.br", "com.mx", "com.cn", "com.tr", "com.sg", "com.ng", "co.ke", "com.eg", "github.io", "blogspot.com",
        )
        val SHORTENERS = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "s.id")
        val DEFAULT_BRANDS: Map<String, Set<String>> = mapOf(
            "paypal" to setOf("paypal.com", "paypal.me"),
            "google" to setOf("google.com", "goo.gl", "youtube.com", "gmail.com", "google.co.za", "google.co.uk"),
            "microsoft" to setOf("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"),
            "apple" to setOf("apple.com", "icloud.com"),
            "amazon" to setOf("amazon.com", "amazon.co.uk", "amazon.co.za", "amazon.de", "aws.amazon.com"),
            "facebook" to setOf("facebook.com", "fb.com", "meta.com"),
            "instagram" to setOf("instagram.com"),
            "whatsapp" to setOf("whatsapp.com", "whatsapp.net", "wa.me"),
            "netflix" to setOf("netflix.com"),
            "binance" to setOf("binance.com"),
            "coinbase" to setOf("coinbase.com"),
        )

        fun registrableDomain(host: String): String? {
            val labels = host.split('.').filter { it.isNotEmpty() }
            if (labels.size < 2) return null
            val two = labels.takeLast(2).joinToString(".")
            return if (two in MULTI_LABEL_SUFFIXES && labels.size >= 3) labels.takeLast(3).joinToString(".") else two
        }

        internal fun mixedScripts(s: String): Boolean {
            val scripts = s.filter { it.isLetter() }.map { Character.UnicodeScript.of(it.code) }.toSet()
            return scripts.size > 1 && Character.UnicodeScript.LATIN in scripts ||
                scripts.contains(Character.UnicodeScript.CYRILLIC) && s.any { it in "aeopcxy" }
        }

        internal fun levenshtein(a: String, b: String): Int {
            val dp = IntArray(b.length + 1) { it }
            for (i in 1..a.length) {
                var prev = dp[0]; dp[0] = i
                for (j in 1..b.length) {
                    val tmp = dp[j]
                    dp[j] = minOf(dp[j] + 1, dp[j - 1] + 1, prev + if (a[i - 1] == b[j - 1]) 0 else 1)
                    prev = tmp
                }
            }
            return dp[b.length]
        }
    }
}
