package com.infrascan.vuln

import com.infrascan.net.Severity
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/**
 * End-of-support dates. Checks compare against the current date, so a release is only reported
 * once its date has passed. Builds or versions shared by a supported edition (Windows Server,
 * LTSC) are reported softly or not at all.
 */
object Lifecycle {
    data class Eol(val name: String, val date: String, val severity: Severity, val note: String? = null)

    private val DAY = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    fun millis(date: String): Long = synchronized(DAY) { DAY.parse(date)!!.time }

    // ------------------------------------------------------------------ Windows (from SMB/NTLM)

    private data class Win(val name: String, val eol: String?, val sev: Severity = Severity.CRITICAL, val note: String? = null)

    private val WIN10 = mapOf(
        10240 to Win("Windows 10 1507", "2017-05-09"),
        10586 to Win("Windows 10 1511", "2017-10-10"),
        14393 to Win("Windows 10 1607 / Server 2016", "2027-01-12", note = "Server 2016 is supported until 2027-01-12."),
        15063 to Win("Windows 10 1703", "2018-10-09"),
        16299 to Win("Windows 10 1709", "2020-10-13"),
        17134 to Win("Windows 10 1803", "2021-05-11"),
        17763 to Win("Windows 10 1809 / Server 2019", "2029-01-09"),
        18362 to Win("Windows 10 1903", "2020-12-08"),
        18363 to Win("Windows 10 1909", "2022-05-10"),
        19041 to Win("Windows 10 2004", "2021-12-14"),
        19042 to Win("Windows 10 20H2", "2023-05-09"),
        19043 to Win("Windows 10 21H1", "2022-12-13"),
        19044 to Win("Windows 10 21H2 / LTSC 2021", "2027-01-12", note = "Enterprise LTSC 2021 is supported until 2027-01-12."),
        19045 to Win("Windows 10 22H2", "2025-10-14", Severity.HIGH,
            "Supported only with Extended Security Updates (ESU) enrolment after 2025-10-14."),
        20348 to Win("Windows Server 2022", "2031-10-14"),
        22000 to Win("Windows 11 21H2", "2024-10-08"),
        22621 to Win("Windows 11 22H2", "2025-10-14"),
        22631 to Win("Windows 11 23H2", "2026-11-10"),
        26100 to Win("Windows 11 24H2 / Server 2025", null),
        26200 to Win("Windows 11 25H2", null),
    )

    /** Readable name for an NTLM version triple, e.g. 10.0.22631 -> "Windows 11 23H2". */
    fun windowsName(major: Int, minor: Int, build: Int): String = when {
        build == 0 -> "Samba or embedded SMB server"
        major == 5 && minor == 0 -> "Windows 2000"
        major == 5 && minor == 1 -> "Windows XP"
        major == 5 && minor == 2 -> "Windows Server 2003 / XP x64"
        major == 6 && minor == 0 -> "Windows Vista / Server 2008"
        major == 6 && minor == 1 -> "Windows 7 / Server 2008 R2"
        major == 6 && minor == 2 -> "Windows 8 / Server 2012"
        major == 6 && minor == 3 -> "Windows 8.1 / Server 2012 R2"
        major == 10 -> WIN10[build]?.name ?: if (build >= 22000) "Windows 11" else "Windows 10"
        else -> "Windows $major.$minor"
    } + if (build > 0) " (build $build)" else ""

    fun windowsEol(major: Int, minor: Int, build: Int, now: Long): Eol? {
        if (build == 0) return null
        val old = when {
            major < 6 -> "2015-07-14"
            major == 6 && minor == 0 -> "2017-04-11"
            major == 6 && minor == 1 -> "2020-01-14"
            major == 6 && minor == 2 -> "2023-10-10"
            major == 6 && minor == 3 -> "2023-10-10"
            else -> null
        }
        if (old != null) return Eol(windowsName(major, minor, build), old, Severity.CRITICAL)
        if (major != 10) return null
        val w = WIN10[build] ?: return null
        val eol = w.eol ?: return null
        if (now < millis(eol)) return null
        return Eol(w.name + " (build $build)", eol, w.sev, w.note)
    }

    // ------------------------------------------------------------------ Linux (credentialed os-release)

    private data class Distro(val id: String, val version: String, val name: String, val eol: String, val sev: Severity, val note: String? = null)

    private val DISTROS = listOf(
        Distro("ubuntu", "14.04", "Ubuntu 14.04 LTS", "2019-04-30", Severity.HIGH, "Only Ubuntu Pro / Legacy support still ships fixes."),
        Distro("ubuntu", "16.04", "Ubuntu 16.04 LTS", "2021-04-30", Severity.HIGH, "Only Ubuntu Pro (ESM) still ships fixes."),
        Distro("ubuntu", "18.04", "Ubuntu 18.04 LTS", "2023-05-31", Severity.HIGH, "Only Ubuntu Pro (ESM) still ships fixes."),
        Distro("ubuntu", "20.04", "Ubuntu 20.04 LTS", "2025-05-31", Severity.HIGH, "Only Ubuntu Pro (ESM) still ships fixes."),
        Distro("ubuntu", "22.04", "Ubuntu 22.04 LTS", "2027-06-01", Severity.HIGH, "Only Ubuntu Pro (ESM) still ships fixes."),
        Distro("ubuntu", "23.04", "Ubuntu 23.04", "2024-01-25", Severity.CRITICAL),
        Distro("ubuntu", "23.10", "Ubuntu 23.10", "2024-07-11", Severity.CRITICAL),
        Distro("ubuntu", "24.10", "Ubuntu 24.10", "2025-07-10", Severity.CRITICAL),
        Distro("ubuntu", "25.04", "Ubuntu 25.04", "2026-01-31", Severity.CRITICAL),
        Distro("debian", "8", "Debian 8 (jessie)", "2020-06-30", Severity.CRITICAL),
        Distro("debian", "9", "Debian 9 (stretch)", "2022-06-30", Severity.CRITICAL),
        Distro("debian", "10", "Debian 10 (buster)", "2024-06-30", Severity.CRITICAL),
        Distro("debian", "11", "Debian 11 (bullseye)", "2026-08-31", Severity.CRITICAL),
        Distro("debian", "12", "Debian 12 (bookworm)", "2028-06-30", Severity.CRITICAL),
        Distro("raspbian", "9", "Raspbian 9 (stretch)", "2022-06-30", Severity.CRITICAL),
        Distro("raspbian", "10", "Raspbian 10 (buster)", "2024-06-30", Severity.CRITICAL),
        Distro("raspbian", "11", "Raspberry Pi OS 11 (bullseye)", "2026-08-31", Severity.CRITICAL),
        Distro("centos", "6", "CentOS 6", "2020-11-30", Severity.CRITICAL),
        Distro("centos", "7", "CentOS 7", "2024-06-30", Severity.CRITICAL),
        Distro("centos", "8", "CentOS 8 / Stream 8", "2024-05-31", Severity.CRITICAL),
        Distro("centos", "9", "CentOS Stream 9", "2027-05-31", Severity.CRITICAL),
        Distro("rhel", "6", "Red Hat Enterprise Linux 6", "2020-11-30", Severity.HIGH, "Extended Life-cycle Support may still apply."),
        Distro("rhel", "7", "Red Hat Enterprise Linux 7", "2024-06-30", Severity.HIGH, "Extended Life-cycle Support may still apply."),
        Distro("fedora", "38", "Fedora 38", "2024-05-21", Severity.CRITICAL),
        Distro("fedora", "39", "Fedora 39", "2024-11-26", Severity.CRITICAL),
        Distro("fedora", "40", "Fedora 40", "2025-05-13", Severity.CRITICAL),
        Distro("fedora", "41", "Fedora 41", "2025-12-15", Severity.CRITICAL),
        Distro("alpine", "3.16", "Alpine 3.16", "2024-05-23", Severity.CRITICAL),
        Distro("alpine", "3.17", "Alpine 3.17", "2024-11-22", Severity.CRITICAL),
        Distro("alpine", "3.18", "Alpine 3.18", "2025-05-09", Severity.CRITICAL),
        Distro("alpine", "3.19", "Alpine 3.19", "2025-11-01", Severity.CRITICAL),
        Distro("alpine", "3.20", "Alpine 3.20", "2026-04-01", Severity.CRITICAL),
        Distro("alpine", "3.21", "Alpine 3.21", "2026-11-01", Severity.CRITICAL),
        Distro("amzn", "2", "Amazon Linux 2", "2026-06-30", Severity.CRITICAL),
        Distro("opensuse-leap", "15.4", "openSUSE Leap 15.4", "2023-12-07", Severity.CRITICAL),
        Distro("opensuse-leap", "15.5", "openSUSE Leap 15.5", "2024-12-31", Severity.CRITICAL),
    )

    fun linuxEol(id: String, versionId: String, now: Long): Eol? {
        val i = id.lowercase().trim('"')
        val v = versionId.trim('"')
        val d = DISTROS.firstOrNull { it.id == i && (v == it.version || v.startsWith(it.version + ".")) } ?: return null
        if (now < millis(d.eol)) return null
        return Eol(d.name, d.eol, d.sev, d.note)
    }

    // ------------------------------------------------------------------ server software (from banners)

    private data class Sw(val product: String, val branch: String, val eol: String)

    private val SOFTWARE = listOf(
        Sw("php", "5", "2018-12-31"), Sw("php", "7.0", "2019-01-10"), Sw("php", "7.1", "2019-12-01"),
        Sw("php", "7.2", "2020-11-30"), Sw("php", "7.3", "2021-12-06"), Sw("php", "7.4", "2022-11-28"),
        Sw("php", "8.0", "2023-11-26"), Sw("php", "8.1", "2025-12-31"), Sw("php", "8.2", "2026-12-31"),
        Sw("apache", "2.0", "2013-07-10"), Sw("apache", "2.2", "2017-07-11"),
        Sw("iis", "5.0", "2010-07-13"), Sw("iis", "5.1", "2014-04-08"), Sw("iis", "6.0", "2015-07-14"),
        Sw("iis", "7.0", "2020-01-14"), Sw("iis", "7.5", "2020-01-14"), Sw("iis", "8.0", "2023-10-10"), Sw("iis", "8.5", "2023-10-10"),
        Sw("tomcat", "7", "2021-03-31"), Sw("tomcat", "8.0", "2018-06-30"), Sw("tomcat", "8.5", "2024-03-31"), Sw("tomcat", "10.0", "2022-10-31"),
        Sw("jetty", "9", "2022-06-01"), Sw("jetty", "10", "2024-01-01"), Sw("jetty", "11", "2024-01-01"),
        Sw("mysql", "5.5", "2018-12-31"), Sw("mysql", "5.6", "2021-02-28"), Sw("mysql", "5.7", "2023-10-31"), Sw("mysql", "8.0", "2026-04-30"),
        Sw("openssl", "1.0", "2019-12-31"), Sw("openssl", "1.1.0", "2019-09-11"), Sw("openssl", "1.1.1", "2023-09-11"),
        Sw("openssl", "3.0", "2026-09-07"), Sw("openssl", "3.1", "2025-03-14"), Sw("openssl", "3.2", "2025-11-23"),
        Sw("openssl", "3.3", "2026-04-09"), Sw("openssl", "3.4", "2026-10-22"),
        Sw("elasticsearch", "5", "2019-03-11"), Sw("elasticsearch", "6", "2022-02-10"), Sw("elasticsearch", "7", "2026-01-15"),
    )

    /** The release branch a version belongs to: "7.4" for 7.4.33, "1.1.1" for 1.1.1w. */
    private fun inBranch(version: String, branch: String): Boolean {
        val v = Regex("^[0-9]+(?:\\.[0-9]+)*").find(version)?.value ?: return false
        return v == branch || v.startsWith("$branch.") || (branch.count { it == '.' } >= 2 && version.startsWith(branch))
    }

    fun softwareEol(productId: String, version: String, now: Long): String? =
        SOFTWARE.filter { it.product == productId && inBranch(version, it.branch) }
            .maxByOrNull { it.branch.length }?.takeIf { now >= millis(it.eol) }?.eol
}
