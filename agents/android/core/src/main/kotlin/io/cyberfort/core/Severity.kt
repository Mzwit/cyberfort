package io.cyberfort.core

/** Matches the backend `Severity` enum. */
enum class Severity(val wire: String) {
    INFO("info"), LOW("low"), MEDIUM("medium"), HIGH("high"), CRITICAL("critical");

    fun bump(): Severity = entries[minOf(ordinal + 1, CRITICAL.ordinal)]
}

/** A single explainable observation. Findings describe capability or risk; they are not malware verdicts. */
data class Finding(val id: String, val severity: Severity, val title: String, val explanation: String)
