package com.infrascan.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.infrascan.net.HostKeyPins
import com.infrascan.net.SshCredential
import com.infrascan.net.Subnet
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts secrets with an AES-256-GCM key that lives in the Android Keystore. The key never
 * leaves the secure hardware/OS store and is not included in backups.
 */
object Vault {
    private const val ALIAS = "infrascan.vault.v1"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return kg.generateKey()
    }

    fun encrypt(plain: String): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val ct = c.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(c.iv + ct, Base64.NO_WRAP)
    }

    fun decrypt(s: String): String? = runCatching {
        val raw = Base64.decode(s, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 0, 12))
        String(c.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)
    }.getOrNull()
}

/** What the UI may show about a saved credential: never the secret itself. */
data class CredentialEntry(
    val id: Long,
    val label: String,
    val username: String,
    val scope: String,
    val hasPassword: Boolean,
    val hasKey: Boolean,
)

/** SSH credentials for credentialed scans, encrypted at rest; plus trust-on-first-use host key pins. */
class CredentialStore(ctx: Context) : HostKeyPins {
    private val file = File(ctx.filesDir, "credentials.json")
    private val pinsFile = File(ctx.filesDir, "ssh_pins.json")

    private fun read(): JSONArray = runCatching { JSONArray(file.readText()) }.getOrDefault(JSONArray())

    fun list(): List<CredentialEntry> {
        val a = read()
        return (0 until a.length()).map { a.getJSONObject(it) }.map { o ->
            CredentialEntry(o.getLong("id"), o.optString("label"), o.optString("username"), o.optString("scope", "*"),
                o.optBoolean("hasPassword"), o.optBoolean("hasKey"))
        }
    }

    fun add(label: String, username: String, password: String?, privateKey: String?, passphrase: String?, scope: String) {
        val secret = JSONObject().apply {
            password?.takeIf { it.isNotEmpty() }?.let { put("password", it) }
            privateKey?.takeIf { it.isNotBlank() }?.let { put("key", it) }
            passphrase?.takeIf { it.isNotEmpty() }?.let { put("passphrase", it) }
        }
        val a = read()
        a.put(JSONObject().apply {
            put("id", System.currentTimeMillis()); put("label", label.ifBlank { username }); put("username", username)
            put("scope", scope.ifBlank { "*" }); put("hasPassword", !password.isNullOrEmpty()); put("hasKey", !privateKey.isNullOrBlank())
            put("secret", Vault.encrypt(secret.toString()))
        })
        file.writeText(a.toString())
    }

    fun delete(id: Long) {
        val a = read()
        val keep = JSONArray()
        (0 until a.length()).map { a.getJSONObject(it) }.filter { it.getLong("id") != id }.forEach { keep.put(it) }
        file.writeText(keep.toString())
    }

    /** Decrypts one credential for immediate use. */
    fun resolve(id: Long): SshCredential? {
        val a = read()
        val o = (0 until a.length()).map { a.getJSONObject(it) }.firstOrNull { it.getLong("id") == id } ?: return null
        val s = Vault.decrypt(o.getString("secret"))?.let { JSONObject(it) } ?: return null
        return SshCredential(o.optString("label"), o.getString("username"), s.optString("password").ifEmpty { null },
            s.optString("key").ifEmpty { null }, s.optString("passphrase").ifEmpty { null })
    }

    /** First credential whose scope covers the address: "*", an IP, a prefix like 192.168.1. or a CIDR. */
    fun forHost(ip: String): SshCredential? = list().firstOrNull { scopeMatches(it.scope, ip) }?.let { resolve(it.id) }

    // ---- host key pins (TOFU) ----
    private fun pins(): JSONObject = runCatching { JSONObject(pinsFile.readText()) }.getOrDefault(JSONObject())
    override fun get(host: String): String? = pins().optString(host).ifEmpty { null }
    override fun put(host: String, fingerprint: String) { pinsFile.writeText(pins().put(host, fingerprint).toString()) }
    fun pinnedHosts(): Map<String, String> = pins().let { o -> o.keys().asSequence().associateWith { o.getString(it) } }
    fun unpin(host: String) { pinsFile.writeText(pins().apply { remove(host) }.toString()) }

    companion object {
        fun scopeMatches(scope: String, ip: String): Boolean = scope.split(',').map { it.trim() }.filter { it.isNotEmpty() }.any { s ->
            when {
                s == "*" -> true
                '/' in s -> runCatching {
                    val (net, bits) = s.split('/')
                    val p = bits.toInt().coerceIn(0, 32)
                    val mask = if (p == 0) 0 else (-1 shl (32 - p))
                    (Subnet.toInt(net) and mask) == (Subnet.toInt(ip) and mask)
                }.getOrDefault(false)
                s.endsWith(".") -> ip.startsWith(s)
                else -> s == ip
            }
        }
    }
}
