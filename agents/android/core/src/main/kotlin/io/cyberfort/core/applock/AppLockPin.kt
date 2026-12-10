package io.cyberfort.core.applock

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * App lock PIN: stored only as a salted PBKDF2-HMAC-SHA256 hash, with an attempt limit. After
 * [maxAttempts] wrong PINs the lock refuses further tries for a delay that doubles each time
 * (30 s, 60 s, 120 s ... up to 1 hour).
 */
class AppLockPin(private val iterations: Int = 120_000, private val maxAttempts: Int = 5) {
    data class Stored(val salt: ByteArray, val hash: ByteArray, val iterations: Int) {
        override fun equals(other: Any?) = other is Stored && salt.contentEquals(other.salt) && hash.contentEquals(other.hash) && iterations == other.iterations
        override fun hashCode() = salt.contentHashCode() * 31 + hash.contentHashCode()
    }

    data class AttemptState(val failures: Int = 0, val lockedUntilMs: Long = 0, val lockouts: Int = 0)

    sealed interface Outcome {
        data object Correct : Outcome
        data class Wrong(val attemptsLeft: Int) : Outcome
        data class LockedOut(val retryAtMs: Long) : Outcome
    }

    fun validNewPin(pin: String): Boolean =
        pin.length in 4..12 && pin.all { it.isDigit() } && pin.toSet().size > 1 && pin !in WEAK && !isSequence(pin)

    fun create(pin: String): Stored {
        require(validNewPin(pin)) { "PIN must be 4-12 digits and not a simple pattern" }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        return Stored(salt, derive(pin, salt, iterations), iterations)
    }

    /** Checks [pin]; returns the outcome and the attempt state to store. */
    fun check(pin: String, stored: Stored, state: AttemptState, nowMs: Long): Pair<Outcome, AttemptState> {
        if (nowMs < state.lockedUntilMs) return Outcome.LockedOut(state.lockedUntilMs) to state
        val ok = MessageDigest.isEqual(derive(pin, stored.salt, stored.iterations), stored.hash)
        if (ok) return Outcome.Correct to AttemptState()
        val failures = state.failures + 1
        if (failures >= maxAttempts) {
            val delay = (30_000L shl state.lockouts.coerceAtMost(7)).coerceAtMost(3_600_000L)
            val next = AttemptState(0, nowMs + delay, state.lockouts + 1)
            return Outcome.LockedOut(next.lockedUntilMs) to next
        }
        return Outcome.Wrong(maxAttempts - failures) to state.copy(failures = failures)
    }

    private fun derive(pin: String, salt: ByteArray, iter: Int): ByteArray =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(pin.toCharArray(), salt, iter, 256)).encoded

    private fun isSequence(p: String): Boolean {
        val d = p.zipWithNext { a, b -> b - a }.toSet()
        return d == setOf(1) || d == setOf(-1)
    }

    private companion object {
        val WEAK = setOf("1234", "0000", "1111", "1212", "7777", "1004", "2000", "4444", "2222", "6969", "123456", "654321", "121212", "112233")
    }
}
