package com.infrascan.web

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The web panel password as a salted PBKDF2-HMAC-SHA256 hash. The password itself is never
 * stored; the app keeps only [encode]d hashes (and encrypts those with the Android Keystore).
 */
class PasswordHash(val iterations: Int, private val salt: ByteArray, private val hash: ByteArray) {

    fun matches(password: String): Boolean =
        password.isNotEmpty() && password.length <= MAX_LENGTH &&
            MessageDigest.isEqual(derive(password, salt, iterations, hash.size), hash)

    fun encode(): String = "$SCHEME:$iterations:${hex(salt)}:${hex(hash)}"

    companion object {
        const val ITERATIONS = 120_000
        const val MIN_LENGTH = 6
        const val MAX_LENGTH = 128
        private const val SCHEME = "pbkdf2-sha256"
        private val rnd = SecureRandom()

        /** Why [password] can't be the panel password, or null when it can. */
        fun problem(password: String): String? = when {
            password.length < MIN_LENGTH -> "Use at least $MIN_LENGTH characters"
            password.isBlank() -> "Use more than spaces"
            password.length > MAX_LENGTH -> "Use at most $MAX_LENGTH characters"
            else -> null
        }

        fun create(password: String, iterations: Int = ITERATIONS): PasswordHash {
            problem(password)?.let { throw IllegalArgumentException(it) }
            val salt = ByteArray(16).also { rnd.nextBytes(it) }
            return PasswordHash(iterations, salt, derive(password, salt, iterations, 32))
        }

        fun decode(s: String?): PasswordHash? {
            val p = s?.split(':') ?: return null
            if (p.size != 4 || p[0] != SCHEME) return null
            val iter = p[1].toIntOrNull()?.takeIf { it in 1..10_000_000 } ?: return null
            val salt = unhex(p[2])?.takeIf { it.size >= 8 } ?: return null
            val hash = unhex(p[3])?.takeIf { it.size >= 16 } ?: return null
            return PasswordHash(iter, salt, hash)
        }

        /**
         * PBKDF2 (RFC 8018) with HMAC-SHA256. Written out because Android before 8.0 has no
         * PBKDF2WithHmacSHA256; a unit test checks it against the JDK's own.
         */
        fun derive(password: String, salt: ByteArray, iterations: Int, length: Int): ByteArray {
            require(password.isNotEmpty() && iterations > 0 && length > 0)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(password.toByteArray(Charsets.UTF_8), "HmacSHA256"))
            val out = ByteArray(length)
            var block = 1
            var off = 0
            while (off < length) {
                mac.update(salt)
                mac.update(byteArrayOf((block ushr 24).toByte(), (block ushr 16).toByte(), (block ushr 8).toByte(), block.toByte()))
                var u = mac.doFinal()
                val t = u.copyOf()
                for (i in 1 until iterations) {
                    u = mac.doFinal(u)
                    for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
                val n = minOf(t.size, length - off)
                System.arraycopy(t, 0, out, off, n)
                off += n
                block++
            }
            return out
        }

        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        private fun unhex(s: String): ByteArray? {
            if (s.length % 2 != 0) return null
            return ByteArray(s.length / 2) { i ->
                ((Character.digit(s[2 * i], 16) shl 4) or Character.digit(s[2 * i + 1], 16)).also { if (it < 0) return null }.toByte()
            }
        }
    }
}

/**
 * Password login for the web panel; the password is set in the app. Wrong guesses lock the
 * guessing address out for longer each time, and after [MAX_FAILURES] wrong guesses in total
 * logins stay closed until they are let in again from the app.
 */
class WebAuth(password: PasswordHash?, private val now: () -> Long = { System.currentTimeMillis() }) {
    @Volatile private var secret: PasswordHash? = password

    private val sessions = ConcurrentHashMap<String, Long>()
    private class Lock(var fails: Int = 0, var until: Long = 0)
    private val locks = HashMap<String, Lock>()

    @Volatile var failures: Int = 0
        private set

    val hasPassword: Boolean get() = secret != null
    val blocked: Boolean get() = failures >= MAX_FAILURES
    val sessionCount: Int get() { prune(); return sessions.size }

    sealed class Result {
        data class Ok(val token: String) : Result()
        data class Wrong(val attemptsLeft: Int) : Result()
        data class Locked(val seconds: Long) : Result()
        object Blocked : Result()
        object NoPassword : Result()
    }

    /** Checks are made before the (slow) hash, so a locked or blocked address costs nothing. */
    @Synchronized
    fun login(ip: String, attempt: String): Result {
        val s = secret ?: return Result.NoPassword
        if (blocked) return Result.Blocked
        val t = now()
        val l = locks.getOrPut(ip) { Lock() }
        if (l.until > t) return Result.Locked((l.until - t + 999) / 1000)
        if (s.matches(attempt)) {
            locks.remove(ip)
            val token = randomHex(32)
            sessions[token] = t + SESSION_MS
            prune()
            return Result.Ok(token)
        }
        l.fails++
        failures++
        if (blocked) return Result.Blocked
        if (l.fails >= FREE_TRIES) {
            val wait = (30_000L shl (l.fails - FREE_TRIES).coerceAtMost(5)).coerceAtMost(15 * 60_000L)
            l.until = t + wait
            return Result.Locked(wait / 1000)
        }
        return Result.Wrong(FREE_TRIES - l.fails)
    }

    /** True for a live session; each use extends it. */
    fun check(token: String?): Boolean {
        if (token.isNullOrEmpty()) return false
        val exp = sessions[token] ?: return false
        val t = now()
        if (exp < t) { sessions.remove(token); return false }
        sessions[token] = t + SESSION_MS
        return true
    }

    fun logout(token: String?) { token?.let { sessions.remove(it) } }

    /** Ends every browser session. */
    fun logoutAll() = sessions.clear()

    /** A new password: every browser has to log in again and lockouts are cleared. */
    @Synchronized
    fun setPassword(p: PasswordHash?) {
        secret = p
        sessions.clear()
        locks.clear()
        failures = 0
    }

    /** Lets logins in again after too many wrong passwords; the password and sessions stay. */
    @Synchronized
    fun unblock() {
        locks.clear()
        failures = 0
    }

    private fun prune() {
        val t = now()
        sessions.entries.removeIf { it.value < t }
    }

    companion object {
        const val SESSION_MS = 12 * 60 * 60 * 1000L
        const val FREE_TRIES = 5
        const val MAX_FAILURES = 60
        private val rnd = SecureRandom()

        fun randomHex(bytes: Int): String = ByteArray(bytes).also { rnd.nextBytes(it) }.joinToString("") { "%02x".format(it) }
    }
}
