package com.infrascan.net

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.UIKeyboardInteractive
import com.jcraft.jsch.UserInfo
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** Credentials for a credentialed scan, decrypted only for the duration of the audit. */
data class SshCredential(
    val label: String,
    val username: String,
    val password: String?,
    val privateKey: String?,
    val passphrase: String?,
)

/** Trust-on-first-use host key pins, so credentials are never sent to a host whose key changed. */
interface HostKeyPins {
    fun get(host: String): String?
    fun put(host: String, fingerprint: String)
}

/**
 * Credentialed (authenticated) Linux/Unix audit over SSH, like a Nessus credentialed scan.
 * Runs read-only commands: OS release, installed package versions, pending updates and a few
 * sshd settings. It never uses sudo and never changes anything on the target.
 */
object SshAudit {
    data class Result(val facts: Map<String, String>, val error: String? = null, val fingerprint: String? = null)

    const val SCRIPT = "echo '##UNAME'; uname -srm 2>/dev/null; " +
        "echo '##OS'; cat /etc/os-release 2>/dev/null; " +
        "echo '##PKG'; (dpkg-query -W -f='\${Package} \${Version}\\n' 2>/dev/null || rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null || apk info -v 2>/dev/null) | head -n 30000; " +
        "echo '##APT'; command -v apt >/dev/null 2>&1 && LANG=C apt list --upgradable 2>/dev/null | head -n 3000; " +
        "echo '##DNF'; (command -v dnf >/dev/null 2>&1 && dnf -C -q updateinfo list --security 2>/dev/null | head -n 3000) || (command -v yum >/dev/null 2>&1 && yum -C -q updateinfo list security 2>/dev/null | head -n 3000); " +
        "echo '##DNFALL'; command -v dnf >/dev/null 2>&1 && dnf -C -q check-update 2>/dev/null | grep -c '\\.' ; " +
        "echo '##REBOOT'; test -f /var/run/reboot-required && (echo yes; head -n 20 /var/run/reboot-required.pkgs 2>/dev/null); " +
        "echo '##SSHD'; cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | grep -iE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)[[:space:]]'; " +
        "echo '##END'"

    private val KEEP_PKGS = setOf(
        "xz-utils", "xz", "liblzma5", "xz-libs", "openssl", "libssl3", "libssl3t64", "libssl1.1", "openssh-server", "openssh",
        "sudo", "bash", "libc6", "glibc", "polkit", "policykit-1", "linux-image-generic", "kernel",
    )

    private class Pins(private val pins: HostKeyPins) : HostKeyRepository {
        var fingerprint: String? = null
        var changed = false
        override fun check(host: String, key: ByteArray): Int {
            val fp = "SHA256:" + android.util.Base64.encodeToString(
                MessageDigest.getInstance("SHA-256").digest(key), android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING,
            )
            fingerprint = fp
            val known = pins.get(host)
            return when {
                known == null -> { pins.put(host, fp); HostKeyRepository.OK }
                known == fp -> HostKeyRepository.OK
                else -> { changed = true; HostKeyRepository.CHANGED }
            }
        }
        override fun add(hostkey: HostKey?, ui: UserInfo?) {}
        override fun remove(host: String?, type: String?) {}
        override fun remove(host: String?, type: String?, key: ByteArray?) {}
        override fun getKnownHostsRepositoryID() = "infrascan-pins"
        override fun getHostKey(): Array<HostKey> = emptyArray()
        override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
    }

    /** Answers password prompts only, never other keyboard-interactive questions (e.g. OTP). */
    private class Ui(private val password: String?) : UserInfo, UIKeyboardInteractive {
        override fun getPassphrase(): String? = null
        override fun getPassword(): String? = password
        override fun promptPassword(message: String?) = password != null
        override fun promptPassphrase(message: String?) = false
        override fun promptYesNo(message: String?) = false
        override fun showMessage(message: String?) {}
        override fun promptKeyboardInteractive(
            destination: String?, name: String?, instruction: String?, prompt: Array<out String>?, echo: BooleanArray?,
        ): Array<String>? {
            val p = prompt ?: return null
            if (password == null || p.isEmpty() || p.any { !it.contains("password", true) }) return null
            return Array(p.size) { password }
        }
    }

    fun run(ip: String, port: Int, cred: SshCredential, pins: HostKeyPins, timeoutMs: Int = 15000): Result {
        val repo = Pins(pins)
        return try {
            val jsch = JSch()
            jsch.hostKeyRepository = repo
            cred.privateKey?.takeIf { it.isNotBlank() }?.let {
                jsch.addIdentity("infrascan-key", it.toByteArray(), null, cred.passphrase?.takeIf { p -> p.isNotEmpty() }?.toByteArray())
            }
            val session = jsch.getSession(cred.username, ip, port)
            cred.password?.let { session.setPassword(it) }
            session.userInfo = Ui(cred.password)
            session.setConfig("StrictHostKeyChecking", "yes")
            session.setConfig("PreferredAuthentications", "publickey,keyboard-interactive,password")
            session.timeout = timeoutMs
            session.connect(timeoutMs)
            try {
                val out = exec(session, SCRIPT, timeoutMs * 4)
                Result(parse(out) + ("cred.status" to "ok") + ("cred.user" to cred.username), fingerprint = repo.fingerprint)
            } finally {
                session.disconnect()
            }
        } catch (e: Exception) {
            val msg = when {
                repo.changed -> "Host key changed since the first audit. Credentials were not sent. If the change is expected, clear the pinned key in SYS > Credentials."
                e.message?.contains("Auth fail", true) == true || e.message?.contains("Auth cancel", true) == true -> "Authentication failed for ${cred.username}"
                else -> e.message ?: e.javaClass.simpleName
            }
            Result(mapOf("cred.status" to "error"), msg, repo.fingerprint)
        }
    }

    private fun exec(session: com.jcraft.jsch.Session, cmd: String, timeoutMs: Int): String {
        val ch = session.openChannel("exec") as ChannelExec
        ch.setCommand(cmd)
        ch.setInputStream(null)
        val out = ByteArrayOutputStream()
        val inp = ch.inputStream
        ch.connect(timeoutMs)
        val buf = ByteArray(16384)
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            while (System.currentTimeMillis() < deadline && out.size() < 8_000_000) {
                while (inp.available() > 0) {
                    val n = inp.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                }
                if (ch.isClosed && inp.available() == 0) break
                Thread.sleep(40)
            }
        } finally {
            ch.disconnect()
        }
        return out.toString(Charsets.UTF_8.name())
    }

    /** Turns the script output into cred.* and pkg.* facts. */
    fun parse(out: String): Map<String, String> {
        val sections = LinkedHashMap<String, MutableList<String>>()
        var cur = ""
        out.lineSequence().forEach { l ->
            if (l.startsWith("##")) { cur = l.removePrefix("##").trim(); sections.getOrPut(cur) { mutableListOf() } }
            else if (cur.isNotEmpty()) sections.getOrPut(cur) { mutableListOf() } += l
        }
        val f = LinkedHashMap<String, String>()
        sections["UNAME"]?.firstOrNull { it.isNotBlank() }?.let { f["cred.kernel"] = it.trim() }
        val os = sections["OS"].orEmpty().mapNotNull { l -> l.indexOf('=').takeIf { it > 0 }?.let { l.substring(0, it) to l.substring(it + 1).trim('"', ' ') } }.toMap()
        os["ID"]?.let { f["cred.os.id"] = it }
        os["VERSION_ID"]?.let { f["cred.os.version"] = it }
        (os["PRETTY_NAME"] ?: os["NAME"])?.let { f["cred.os.pretty"] = it }

        val pkgs = sections["PKG"].orEmpty().filter { it.isNotBlank() }
        if (pkgs.isNotEmpty()) f["cred.pkgs.count"] = pkgs.size.toString()
        pkgs.forEach { l ->
            val parts = l.trim().split(' ')
            if (parts.size >= 2) {
                if (parts[0] in KEEP_PKGS) f["pkg.${parts[0]}"] = parts[1]
            } else {
                // apk info -v: name-1.2.3-r0
                Regex("^(.+?)-([0-9][^-]*-r[0-9]+)$").find(l.trim())?.let { m -> if (m.groupValues[1] in KEEP_PKGS) f["pkg.${m.groupValues[1]}"] = m.groupValues[2] }
            }
        }

        val apt = sections["APT"].orEmpty().filter { "[upgradable from:" in it }
        val dnf = sections["DNF"].orEmpty().filter { Regex("/Sec\\.|\\bsecurity\\b", RegexOption.IGNORE_CASE).containsMatchIn(it) && it.trim().split(Regex("\\s+")).size >= 3 }
        if (apt.isNotEmpty() || sections.containsKey("APT") && pkgs.isNotEmpty() && sections["DNF"].orEmpty().none { it.isNotBlank() }) {
            val sec = apt.filter { Regex("-security").containsMatchIn(it.substringBefore(' ')) }
            f["cred.updates.total"] = apt.size.toString()
            f["cred.updates.security"] = sec.size.toString()
            if (sec.isNotEmpty()) f["cred.updates.list"] = sec.take(15).joinToString(", ") { it.substringBefore('/') }
        }
        if (dnf.isNotEmpty()) {
            f["cred.updates.security"] = dnf.size.toString()
            f["cred.updates.list"] = dnf.take(15).joinToString(", ") { it.trim().split(Regex("\\s+")).last() }
            sections["DNFALL"]?.firstOrNull()?.trim()?.toIntOrNull()?.let { f["cred.updates.total"] = maxOf(it, dnf.size).toString() }
        }
        sections["REBOOT"]?.let { r ->
            if (r.firstOrNull()?.trim() == "yes") {
                f["cred.rebootRequired"] = "true"
                r.drop(1).filter { it.isNotBlank() }.takeIf { it.isNotEmpty() }?.let { f["cred.rebootPkgs"] = it.joinToString(", ") }
            }
        }
        sections["SSHD"].orEmpty().forEach { l ->
            val p = l.trim().split(Regex("\\s+"))
            if (p.size >= 2) {
                val k = "cred.sshd.${p[0].lowercase()}"
                if (k !in f) f[k] = p[1] // sshd uses the first value it reads
            }
        }
        return f
    }
}
