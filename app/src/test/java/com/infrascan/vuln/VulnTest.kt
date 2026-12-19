package com.infrascan.vuln

import com.infrascan.data.CredentialStore
import com.infrascan.data.Report
import com.infrascan.data.ReportModel
import com.infrascan.data.ReportOptions
import com.infrascan.data.ScheduleConfig
import com.infrascan.net.Checks
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.OpenPort
import com.infrascan.net.OsGuess
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.SshAudit
import com.infrascan.work.ScanWorker
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class VulnTest {
    companion object {
        private lateinit var db: CveDb

        /** The baseline database shipped in the APK. */
        @BeforeClass @JvmStatic fun loadDb() {
            db = CveDb.parse(File("src/main/assets/vulndb.json").readText())
        }
    }

    private val now = Lifecycle.millis("2026-12-19")

    @After fun reset() {
        Vuln.setDb(db)
        Vuln.setRules(emptyList())
    }

    private fun host(vararg ports: OpenPort, facts: Map<String, String> = emptyMap()) =
        Host(ip = "192.168.1.9", mac = "00:11:22:33:44:55", openPorts = ports.toList(), facts = facts)

    // ------------------------------------------------------------------ versions & products

    @Test fun versionOrdering() {
        assertTrue(Version.compare("9.8p1", "9.8") > 0)
        assertTrue(Version.compare("9.7p1", "9.8") < 0)
        assertTrue(Version.compare("1.0.2k", "1.0.2") > 0)
        assertTrue(Version.compare("2.4.49", "2.4.50") < 0)
        assertTrue(Version.compare("10.0", "9.9") > 0)
        assertTrue(Version.compare("3.0.0-rc1", "3.0.0") < 0)
        assertEquals(0, Version.compare("2.3.4", "2.3.4"))
        assertTrue(Version.inRange("8.9p1", geq = "8.6", gt = null, leq = "9.8", lt = null))
        assertFalse(Version.inRange("9.8p1", geq = "8.6", gt = null, leq = "9.8", lt = null))
    }

    @Test fun productDetection() {
        val ssh = Products.detect("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6").single()
        assertEquals("openssh", ssh.id); assertEquals("8.9p1", ssh.version); assertTrue(ssh.distro)

        val web = Products.detect("HTTP/1.1 200 OK | Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3").associateBy { it.id }
        assertEquals("2.4.49", web["apache"]?.version)
        assertEquals("1.1.1k", web["openssl"]?.version)
        assertEquals("7.4.3", web["php"]?.version)
        assertFalse(web.getValue("apache").distro)

        assertEquals("2.3.4", Products.detect("220 (vsFTPd 2.3.4)").single().version)
        val maria = Products.detect("MySQL 5.5.5-10.3.29-MariaDB-0+deb10u1")
        assertEquals(listOf("mariadb"), maria.map { it.id })
        assertEquals("10.3.29", maria.single().version)
        assertEquals("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", Products.cpeName(ssh))
    }

    // ------------------------------------------------------------------ CVE database

    @Test fun cveMatchingIncludingRegresshion() {
        fun ids(key: String, v: String) = db.match(key, v).map { it.info.id }.toSet()
        assertTrue("CVE-2024-6387" in ids("openbsd:openssh", "8.9p1"))
        assertTrue("CVE-2024-6387" in ids("openbsd:openssh", "9.7p1"))
        assertTrue("CVE-2024-6387" in ids("openbsd:openssh", "8.5p1"))
        assertFalse("CVE-2024-6387" in ids("openbsd:openssh", "9.8p1"))
        assertFalse("CVE-2024-6387" in ids("openbsd:openssh", "8.4p1"))
        assertTrue("CVE-2011-2523" in ids("vsftpd_project:vsftpd", "2.3.4"))
        assertFalse("CVE-2011-2523" in ids("vsftpd_project:vsftpd", "3.0.5"))
        assertTrue(db.kevCount > 1000)
        assertTrue(db.cveCount > 1000)
    }

    @Test fun ubuntuBackportsAreRecognised() {
        assertTrue(Backports.fixed("CVE-2024-6387", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"))
        assertFalse(Backports.fixed("CVE-2024-6387", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"))
        assertTrue(Backports.fixed("CVE-2024-6387", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"))
        Vuln.setDb(db)
        val patched = Vuln.evaluate(host(OpenPort(22, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")), Templates.BASIC, now)
        assertFalse(patched.flatMap { it.cves }.contains("CVE-2024-6387"))
        val unpatched = Vuln.evaluate(host(OpenPort(22, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")), Templates.BASIC, now)
        val cve = unpatched.single { it.pluginId == "IS-CVE-openssh" }
        assertTrue("CVE-2024-6387" in cve.cves)
        assertFalse("distro package is version-only", cve.confirmed)
    }

    @Test fun overlayAndMergeKeepNewestData() {
        val u = CveDb.build("u1", emptyMap(), emptyList(), mapOf("CVE-2099-0001" to KevEntry("2099-01-01", false)),
            mapOf("CVE-2011-2523" to 0.5), "2099.01.01", "2099-01-01", 1L)
        val o = db.overlay(u)
        assertEquals(db.revision + "+u1", o.revision)
        assertEquals(1, o.kevCount)
        assertEquals(0.5, o.epss("CVE-2011-2523")!!, 1e-9)
        assertTrue(o.match("vsftpd_project:vsftpd", "2.3.4").isNotEmpty())
        val m = u.merge(CveDb.build("u2", emptyMap(), emptyList(), emptyMap(), mapOf("CVE-1" to 0.1), null, null, 2L))
        assertEquals("u2", m.revision); assertEquals(1, m.kevCount); assertEquals(2, m.epssCount)
        val round = CveDb.parse(m.toJson())
        assertEquals(m.kevCount, round.kevCount); assertEquals("2099.01.01", round.kevVersion)
    }

    // ------------------------------------------------------------------ evaluation

    @Test fun evaluatesBannersIntoFindings() {
        Vuln.setDb(db)
        val h = host(
            OpenPort(23, "telnet"),
            OpenPort(22, "ssh", "SSH-2.0-OpenSSH_7.4"),
            OpenPort(21, "ftp", "220 (vsFTPd 2.3.4)"),
        )
        val fs = Vuln.evaluate(h, Templates.BASIC, now)
        val ids = fs.map { it.pluginId }
        assertTrue(ids.toString(), "IS-TELNET" in ids)
        assertTrue(ids.toString(), "IS-CVE-openssh" in ids)
        assertTrue(ids.toString(), "IS-CVE-vsftpd" in ids)
        assertEquals(Severity.CRITICAL, fs.first().severity)
        val ftp = fs.single { it.pluginId == "IS-CVE-vsftpd" }
        assertTrue("CVE-2011-2523" in ftp.cves)
        assertTrue(ftp.confirmed)
        assertEquals(9.8, ftp.cvss!!, 1e-9)
        assertTrue(ftp.solution!!.startsWith("Upgrade vsftpd"))
        // Findings survive a JSON round trip with everything the reports need.
        val back = com.infrascan.net.Finding.fromJson(ftp.toJson())
        assertEquals(ftp, back)
    }

    @Test fun pluginsRunOnFacts() {
        Vuln.setDb(db)
        val facts = mapOf(
            "smb.v1" to "true", "smb.signing" to "enabled", "smb.dialect" to "3.1.1", "smb.osVersion" to "6.1.7601",
            "ssh.22.kex" to "curve25519-sha256,ecdh-sha2-nistp256", "ssh.22.enc" to "chacha20-poly1305@openssh.com,aes128-ctr",
            "ssh.22.mac" to "hmac-sha2-256", "ssh.22.hostkey" to "ssh-ed25519",
            "redis.6379.auth" to "none", "redis.6379.version" to "6.0.9",
            "tls.443.proto" to "TLSv1.2", "tls.443.notAfter" to (now - 86_400_000L).toString(), "tls.443.selfSigned" to "true",
        )
        val h = host(OpenPort(445, "smb"), OpenPort(22, "ssh", "SSH-2.0-OpenSSH_8.0"), OpenPort(6379, "redis"),
            OpenPort(443, "https", "TLS: TLSv1.2"), facts = facts)
        val ids = Vuln.evaluate(h, Templates.FULL, now).map { it.pluginId }.toSet()
        listOf("IS-SMB-V1", "IS-SMB-SIGNING", "IS-WIN-EOL", "IS-SSH-TERRAPIN", "IS-REDIS-NOAUTH", "IS-TLS-EXPIRED")
            .forEach { assertTrue("$it in $ids", it in ids) }
    }

    @Test fun templatesNarrowWhatIsReported() {
        Vuln.setDb(db)
        val h = host(OpenPort(23, "telnet"), OpenPort(22, "ssh", "SSH-2.0-OpenSSH_8.9p1"), OpenPort(21, "ftp", "220 (vsFTPd 2.3.4)"))
        val regre = Vuln.evaluate(h, Templates.byId("x-regresshion"), now)
        assertEquals(listOf("IS-CVE-openssh"), regre.map { it.pluginId })
        assertEquals(listOf("CVE-2024-6387"), regre.single().cves)
        val kev = Vuln.evaluate(h, Templates.byId("x-kev"), now)
        assertTrue(kev.all { it.kev })
        assertTrue(kev.none { it.pluginId == "IS-TELNET" })
        assertEquals(Templates.BASIC, Templates.byId("nope"))
        val adv = Templates.resolve(Templates.ADVANCED, AdvancedConfig(families = setOf(Family.SSH), webChecks = false))
        assertEquals(setOf(Family.SSH), adv.families)
        assertTrue(Vuln.evaluate(h, adv, now).none { it.pluginId == "IS-TELNET" })
    }

    @Test fun userRulesRecastAcceptAndSnooze() {
        Vuln.setDb(db)
        val h = host(OpenPort(23, "telnet"))
        Vuln.setRules(listOf(UserRule(1, "IS-TELNET", "Telnet", RuleAction.RECAST, severity = Severity.LOW)))
        val recast = Vuln.evaluate(h, Templates.BASIC, now).single { it.pluginId == "IS-TELNET" }
        assertEquals(Severity.LOW, recast.severity); assertEquals(Severity.HIGH, recast.originalSeverity); assertTrue(recast.active)

        Vuln.setRules(listOf(UserRule(2, "IS-TELNET", "Telnet", RuleAction.ACCEPT, host = h.key, note = "lab")))
        val accepted = Vuln.evaluate(h, Templates.BASIC, now).single { it.pluginId == "IS-TELNET" }
        assertFalse(accepted.active); assertEquals("Accepted risk: lab", accepted.suppressed)
        assertNull(h.copy(findings = listOf(accepted)).worstSeverity)

        Vuln.setRules(listOf(UserRule(3, "IS-TELNET", "Telnet", RuleAction.SNOOZE, until = now - 1)))
        assertTrue("expired snooze is ignored", Vuln.evaluate(h, Templates.BASIC, now).single { it.pluginId == "IS-TELNET" }.active)

        Vuln.setRules(listOf(UserRule(4, "IS-TELNET", "Telnet", RuleAction.ACCEPT, host = "10.9.9.9")))
        assertTrue("rule for another host", Vuln.evaluate(h, Templates.BASIC, now).single { it.pluginId == "IS-TELNET" }.active)

        val r1 = Vuln.revision
        Vuln.setRules(emptyList())
        assertFalse("revision follows the rules", r1 == Vuln.revision)
        val json = UserRule.listToJson(listOf(UserRule(5, "IS-X", "x", RuleAction.SNOOZE, "h", Severity.LOW, 9L, "n")))
        assertEquals(UserRule(5, "IS-X", "x", RuleAction.SNOOZE, "h", Severity.LOW, 9L, "n"), UserRule.listFromJson(json).single())
    }

    @Test fun liveResultsAndDiff() {
        Vuln.setDb(db)
        val net = NetworkSnapshot("lab", null, "192.168.1.2", 24, "192.168.1.1", emptyList(), null, null, null, null, true)
        val old = ScanRecord(1, 1, 10, net, listOf(host(OpenPort(23, "telnet"))), policy = "basic", rulesVersion = "old")
        val now2 = Vuln.reevaluate(old, Templates.BASIC, now)
        assertEquals(Vuln.revision, now2.rulesVersion)
        val d = Vuln.diff(old, now2)
        assertTrue(d.added.any { it.second.pluginId == "IS-TELNET" })
        assertTrue(d.removed.isEmpty())
    }

    @Test fun priorityScore() {
        assertEquals(9.9, Vuln.priority(9.8, Severity.CRITICAL, true, 0.9, 0.0, true), 1e-9)
        assertEquals(1.6, Vuln.priority(null, Severity.LOW, false, null, 0.0, true), 1e-9)
        assertTrue(Vuln.priority(7.5, Severity.HIGH, false, 0.0, 0.0, false) < Vuln.priority(7.5, Severity.HIGH, false, 0.0, 0.0, true))
        assertEquals(0.1, Vuln.priority(null, Severity.INFO, false, null, 0.0, true), 1e-9)
    }

    @Test fun groupingAcrossHosts() {
        Vuln.setDb(db)
        val a = host(OpenPort(23, "telnet")).let { it.copy(findings = Vuln.evaluate(it, Templates.BASIC, now)) }
        val b = Host(ip = "192.168.1.10", openPorts = listOf(OpenPort(23, "telnet"))).let { it.copy(findings = Vuln.evaluate(it, Templates.BASIC, now)) }
        val g = Groups.byPlugin(listOf(a, b)).single { it.key == "IS-TELNET" }
        assertEquals(2, g.hostCount)
        assertEquals(2, Groups.counts(listOf(a, b)).getValue(Severity.HIGH))
        assertTrue(FindingFilter(query = "192.168.1.10").accepts(b, b.findings.first()))
        assertFalse(FindingFilter(kevOnly = true).accepts(b, b.findings.first()))
    }

    // ------------------------------------------------------------------ protocol parsers

    private fun le16(v: Int) = byteArrayOf((v and 0xff).toByte(), (v shr 8 and 0xff).toByte())

    @Test fun smb2NegotiateResponse() {
        val r = ByteArray(64 + 65)
        r[0] = 0xFE.toByte(); r[1] = 'S'.code.toByte(); r[2] = 'M'.code.toByte(); r[3] = 'B'.code.toByte()
        le16(65).copyInto(r, 64); le16(1).copyInto(r, 66); le16(0x0311).copyInto(r, 68)
        assertEquals(mapOf("smb.dialect" to "3.1.1", "smb.signing" to "enabled"), Checks.parseNegotiate(r))
        le16(3).copyInto(r, 66)
        assertEquals("required", Checks.parseNegotiate(r)["smb.signing"])
        assertTrue(Checks.parseNegotiate(ByteArray(10)).isEmpty())
        // Our own request is well-formed SMB2 with the 3.1.1 dialect offered.
        val req = Checks.smb2NegotiateRequest()
        assertTrue(req.size > 100)
    }

    @Test fun smb1NegotiateReplies() {
        fun utf16z(v: String) = v.toByteArray(Charsets.UTF_16LE) + byteArrayOf(0, 0)
        // Non-extended reply as sent by a Windows host with SMB2 switched off (names replaced).
        val hdr = ByteArray(32).also {
            it[0] = 0xFF.toByte(); it[1] = 'S'.code.toByte(); it[2] = 'M'.code.toByte(); it[3] = 'B'.code.toByte()
            it[4] = 0x72; it[9] = 0x98.toByte(); it[10] = 0x01; it[11] = 0xC0.toByte()
        }
        val words = ByteBuffer.allocate(34).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(0).put(0x0f).putShort(50).putShort(1).putInt(4356).putInt(65536).putInt(0)
            .putInt(0x0001e3fc).putLong(0).putShort(0).put(8).array()
        val data = ByteArray(8) + utf16z("WORKGROUP") + utf16z("TESTHOST")
        val reply = hdr + byteArrayOf(17) + words + byteArrayOf(data.size.toByte(), 0) + data
        val n = Checks.parseSmb1Negotiate(reply)!!
        assertEquals("WORKGROUP", n.domain); assertEquals("TESTHOST", n.server)
        assertEquals(0x0f, n.securityMode); assertFalse(n.extendedSecurity)
        // DialectIndex 0xFFFF = no dialect accepted = SMBv1 refused.
        val refused = reply.copyOf().also { it[33] = 0xFF.toByte(); it[34] = 0xFF.toByte() }
        assertNull(Checks.parseSmb1Negotiate(refused))
        assertEquals("5.1.2600", Checks.nativeOsVersion("Windows 5.1"))
        assertEquals("5.2.3790", Checks.nativeOsVersion("Windows Server 2003 3790 Service Pack 2"))
        assertEquals("6.1.7601", Checks.nativeOsVersion("Windows 7 Professional 7601 Service Pack 1"))
        assertNull(Checks.nativeOsVersion("Unix"))
        // Our SESSION_SETUP_ANDX keeps the Unicode strings 2-byte aligned.
        val ss = Checks.smb1SessionSetup(Checks.ntlmNegotiateToken())
        assertEquals(ss.size - 4, ((ss[1].toInt() and 0xff) shl 16) or ((ss[2].toInt() and 0xff) shl 8) or (ss[3].toInt() and 0xff))
    }

    @Test fun ntlmChallengeGivesWindowsBuildAndNames() {
        fun utf16(s: String) = s.toByteArray(Charsets.UTF_16LE)
        val info = ByteArrayOutputStream().apply {
            fun av(id: Int, v: String) { write(le16(id)); write(le16(utf16(v).size)); write(utf16(v)) }
            av(1, "DESKTOP-01"); av(2, "WORKGROUP"); av(3, "desktop-01"); write(byteArrayOf(0, 0, 0, 0))
        }.toByteArray()
        val m = ByteBuffer.allocate(56 + info.size).order(ByteOrder.LITTLE_ENDIAN)
        m.put("NTLMSSP".toByteArray()).put(0)
        m.putInt(2)                         // CHALLENGE
        m.putShort(0).putShort(0).putInt(56) // target name (empty)
        m.putInt(0x02000000 or 0x00800000)   // NEGOTIATE_VERSION | TARGET_INFO
        m.put(ByteArray(16))                 // challenge + reserved
        m.putShort(info.size.toShort()).putShort(info.size.toShort()).putInt(56)
        m.put(10).put(0).putShort(19045).put(byteArrayOf(0, 0, 0, 15))
        m.put(info)
        val blob = ByteArray(40) + m.array() // preceded by SMB2 header bytes in a real reply
        val f = Checks.parseChallenge(blob)
        assertEquals("10.0.19045", f["smb.osVersion"])
        assertEquals("DESKTOP-01", f["smb.netbios"])
        assertEquals("WORKGROUP", f["smb.domain"])
        assertEquals("desktop-01", f["smb.dnsName"])
    }

    @Test fun rdpNegotiationResponse() {
        val nla = byteArrayOf(14, 0xD0.toByte(), 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 2, 0, 0, 0)
        assertEquals(2 to 2, Checks.parseRdp(nla))
        val failure = byteArrayOf(14, 0xD0.toByte(), 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0)
        assertEquals(3 to 5, Checks.parseRdp(failure))
        assertNull(Checks.parseRdp(byteArrayOf(1, 2, 3)))
    }

    @Test fun sshKexInitPayload() {
        val lists = listOf("curve25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519,rsa-sha2-512",
            "aes128-ctr,aes256-gcm@openssh.com", "aes128-ctr,aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "")
        val out = ByteArrayOutputStream()
        out.write(20); out.write(ByteArray(16))
        lists.forEach { s -> val b = s.toByteArray(); out.write(ByteBuffer.allocate(4).putInt(b.size).array()); out.write(b) }
        out.write(0); out.write(ByteArray(4))
        val parsed = Checks.parseKexInitPayload(out.toByteArray())
        assertEquals(lists.take(6), parsed)
        assertNull(Checks.parseKexInitPayload(byteArrayOf(21, 0, 0)))
    }

    // ------------------------------------------------------------------ lifecycle & OS

    @Test fun lifecycle() {
        assertTrue(Lifecycle.windowsName(10, 0, 19045).startsWith("Windows 10"))
        assertTrue(Lifecycle.windowsName(10, 0, 26100).startsWith("Windows 11"))
        assertEquals(Severity.CRITICAL, Lifecycle.windowsEol(6, 1, 7601, now)?.severity)
        assertNull(Lifecycle.windowsEol(10, 0, 26100, now))
        assertNotNull(Lifecycle.linuxEol("ubuntu", "18.04", now))
        assertNull(Lifecycle.linuxEol("ubuntu", "24.04", now))
        assertNotNull(Lifecycle.softwareEol("php", "7.4.3", now))
        assertNull(Lifecycle.softwareEol("php", "8.4.1", now))
    }

    @Test fun osGuess() {
        assertEquals("Ubuntu 22.04", OsGuess.ssh("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"))
        assertEquals("Debian 12", OsGuess.ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"))
        assertEquals("Windows", OsGuess.header("HTTP/1.1 200 OK | Server: Microsoft-IIS/10.0"))
        assertEquals("Windows", OsGuess.ttl(128))
        assertTrue(OsGuess.ttl(64)!!.startsWith("Linux"))
        val smb = Host(ip = "10.0.0.5", facts = mapOf("smb.osVersion" to "10.0.19045", "ttl" to "128"))
        assertEquals("SMB", OsGuess.guess(smb)?.second)
        val cred = smb.copy(facts = smb.facts + ("cred.os.pretty" to "Ubuntu 22.04.4 LTS"))
        assertEquals("Ubuntu 22.04.4 LTS" to "SSH login", OsGuess.guess(cred))
        assertEquals("TTL 64", OsGuess.guess(Host(ip = "10.0.0.6", facts = mapOf("ttl" to "64")))?.second)
    }

    // ------------------------------------------------------------------ credentialed

    @Test fun sshAuditOutputParsing() {
        val out = """
            ##UNAME
            Linux 5.15.0-91-generic x86_64
            ##OS
            NAME="Ubuntu"
            VERSION_ID="22.04"
            ID=ubuntu
            PRETTY_NAME="Ubuntu 22.04.3 LTS"
            ##PKG
            xz-utils 5.2.5-2ubuntu1
            openssl 3.0.2-0ubuntu1.12
            bash 5.1-6ubuntu1
            vim 2:8.2.3995-1ubuntu2
            ##APT
            Listing...
            openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
            vim/jammy-updates 2:8.2.3995-1ubuntu2.15 amd64 [upgradable from: 2:8.2.3995-1ubuntu2]
            ##DNF
            ##DNFALL
            ##REBOOT
            yes
            linux-image-5.15.0-94-generic
            ##SSHD
            PermitRootLogin yes
            PasswordAuthentication no
            PermitRootLogin no
            ##END
        """.trimIndent()
        val f = SshAudit.parse(out)
        assertEquals("ubuntu", f["cred.os.id"]); assertEquals("22.04", f["cred.os.version"])
        assertEquals("Ubuntu 22.04.3 LTS", f["cred.os.pretty"])
        assertEquals("5.2.5-2ubuntu1", f["pkg.xz-utils"]); assertNull(f["pkg.vim"])
        assertEquals("2", f["cred.updates.total"]); assertEquals("1", f["cred.updates.security"])
        assertEquals("true", f["cred.rebootRequired"])
        assertEquals("yes", f["cred.sshd.permitrootlogin"])
        assertEquals("4", f["cred.pkgs.count"])

        Vuln.setDb(db)
        val h = host(OpenPort(22, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"), facts = f + ("cred.status" to "ok"))
        val ids = Vuln.evaluate(h, Templates.BASIC, now).map { it.pluginId }
        assertTrue(ids.toString(), "IS-LOCAL-UPDATES" in ids)
        assertTrue(ids.toString(), "IS-LOCAL-ROOTLOGIN" in ids)
        assertTrue(ids.toString(), "IS-LOCAL-REBOOT" in ids)
    }

    @Test fun credentialScopes() {
        assertTrue(CredentialStore.scopeMatches("*", "10.0.0.5"))
        assertTrue(CredentialStore.scopeMatches("10.0.0.0/24", "10.0.0.5"))
        assertFalse(CredentialStore.scopeMatches("10.0.1.0/24", "10.0.0.5"))
        assertTrue(CredentialStore.scopeMatches("192.168.1.", "192.168.1.77"))
        assertTrue(CredentialStore.scopeMatches("10.9.9.9, 10.0.0.5", "10.0.0.5"))
        assertFalse(CredentialStore.scopeMatches("10.0.0.50", "10.0.0.5"))
    }

    // ------------------------------------------------------------------ settings & reports

    @Test fun scheduleAndReportOptionsRoundTrip() {
        val s = ScheduleConfig(true, com.infrascan.data.Frequency.DAILY, 3, "full", "net|key", "Lab Wi-Fi")
        assertEquals(s, ScheduleConfig.fromJson(JSONObject(s.toJson().toString())))
        val o = ReportOptions(title = "T", org = "Org", author = "Me", minSeverity = Severity.HIGH, includeUnconfirmed = false)
        assertEquals(o, ReportOptions.fromJson(JSONObject(o.toJson().toString())))
        val d = ScanWorker.delayUntil(2, Lifecycle.millis("2026-12-19"))
        assertTrue(d in 1..86_400_000L)
    }

    @Test fun reportsListFindings() {
        Vuln.setDb(db)
        val net = NetworkSnapshot("lab", null, "192.168.1.2", 24, "192.168.1.1", emptyList(), null, null, null, null, true)
        val h = host(OpenPort(23, "telnet"), OpenPort(21, "ftp", "220 (vsFTPd 2.3.4)")).let { it.copy(findings = Vuln.evaluate(it, Templates.BASIC, now)) }
        val r = ScanRecord(5, now, 1000, net, listOf(h), policy = "basic", rulesVersion = Vuln.revision)
        val m = ReportModel(r, emptyMap(), ReportOptions(org = "ACME <lab>"))
        val csv = Report.csv(m).lines()
        assertTrue(csv.first().startsWith("Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Synopsis,Solution,See Also,Plugin Output"))
        assertTrue(csv.any { "IS-CVE-vsftpd" in it && "CVE-2011-2523" in it && "\"Critical\"" in it })
        val html = Report.html(m)
        assertTrue("ACME &lt;lab&gt;" in html)
        assertFalse("<lab>" in html)
        assertTrue("Remediation plan" in html && "CVE-2011-2523" in html)
        assertEquals("CRITICAL", m.rating)
        assertTrue(m.fixes.first().solution.startsWith("Upgrade vsftpd"))
    }
}
