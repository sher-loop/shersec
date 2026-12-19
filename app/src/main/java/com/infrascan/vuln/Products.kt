package com.infrascan.vuln

/**
 * Software identified on a port.
 * `key` is the NVD vendor:product pair used to look up CVE version ranges.
 * `distro` = packaged by a Linux distribution, which may have backported fixes without
 * changing the upstream version number, so version-only CVE matches stay unconfirmed.
 */
data class Product(
    val id: String,
    val name: String,
    val version: String,
    val key: String?,
    val distro: Boolean,
    val family: Family,
) {
    val label: String get() = "$name $version"
}

object Products {
    private data class Sig(val id: String, val name: String, val regex: Regex, val key: String?, val family: Family)

    private val I = RegexOption.IGNORE_CASE

    // vendor:product pairs checked against the NVD API (cpeName queries return CVEs for each).
    private val SIGS = listOf(
        Sig("openssh", "OpenSSH", Regex("OpenSSH[_-]([0-9]+\\.[0-9]+(?:p[0-9]+)?)", I), "openbsd:openssh", Family.SSH),
        Sig("dropbear", "Dropbear SSH", Regex("dropbear[_-]([0-9]{4}\\.[0-9]+)", I), "dropbear_ssh_project:dropbear_ssh", Family.SSH),
        Sig("apache", "Apache httpd", Regex("Apache/([0-9]+\\.[0-9]+\\.[0-9]+)"), "apache:http_server", Family.WEB),
        Sig("nginx", "nginx", Regex("nginx/([0-9]+\\.[0-9]+\\.[0-9]+)", I), "f5:nginx", Family.WEB),
        Sig("iis", "Microsoft IIS", Regex("Microsoft-IIS/([0-9]+\\.[0-9]+)"), "microsoft:internet_information_services", Family.WEB),
        Sig("lighttpd", "lighttpd", Regex("lighttpd/([0-9]+\\.[0-9]+\\.[0-9]+)", I), "lighttpd:lighttpd", Family.WEB),
        Sig("vsftpd", "vsftpd", Regex("vsFTPd ([0-9]+\\.[0-9]+\\.[0-9]+)", I), "vsftpd_project:vsftpd", Family.SERVICES),
        Sig("proftpd", "ProFTPD", Regex("ProFTPD ([0-9]+\\.[0-9]+\\.[0-9]+[a-z]?)", I), "proftpd:proftpd", Family.SERVICES),
        Sig("filezilla", "FileZilla Server", Regex("FileZilla Server(?: version)? ([0-9]+\\.[0-9]+\\.[0-9]+)", I), "filezilla-project:filezilla_server", Family.SERVICES),
        Sig("exim", "Exim", Regex("Exim ([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", I), "exim:exim", Family.SERVICES),
        Sig("mariadb", "MariaDB", Regex("([0-9]+\\.[0-9]+\\.[0-9]+)-MariaDB", I), "mariadb:mariadb", Family.DATABASES),
        Sig("mysql", "MySQL", Regex("^MySQL ([0-9]+\\.[0-9]+\\.[0-9]+)(?!.*MariaDB)", I), "oracle:mysql", Family.DATABASES),
        Sig("php", "PHP", Regex("PHP/([0-9]+\\.[0-9]+\\.[0-9]+)"), "php:php", Family.WEB),
        Sig("openssl", "OpenSSL", Regex("OpenSSL/([0-9]+\\.[0-9]+\\.[0-9]+[a-z]?)"), "openssl:openssl", Family.TLS),
        Sig("miniupnpd", "MiniUPnPd", Regex("MiniUPnPd/([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", I), "miniupnp_project:miniupnpd", Family.IOT),
        Sig("squid", "Squid", Regex("squid/([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", I), "squid-cache:squid", Family.WEB),
        Sig("jetty", "Eclipse Jetty", Regex("Jetty\\(([0-9]+\\.[0-9]+\\.[0-9]+)"), "eclipse:jetty", Family.WEB),
        Sig("tomcat", "Apache Tomcat", Regex("Apache Tomcat/([0-9]+\\.[0-9]+\\.[0-9]+)"), "apache:tomcat", Family.WEB),
        Sig("werkzeug", "Werkzeug", Regex("Werkzeug/([0-9]+\\.[0-9]+\\.[0-9]+)"), "palletsprojects:werkzeug", Family.WEB),
        Sig("rompager", "RomPager", Regex("RomPager/([0-9]+\\.[0-9]+)"), "allegrosoft:rompager", Family.IOT),
        Sig("goahead", "GoAhead", Regex("GoAhead(?:-Webs|-http)?/([0-9]+\\.[0-9]+\\.[0-9]+)"), "embedthis:goahead", Family.IOT),
        Sig("elasticsearch", "Elasticsearch", Regex("Elasticsearch ([0-9]+\\.[0-9]+\\.[0-9]+)"), "elastic:elasticsearch", Family.DATABASES),
        Sig("memcached", "memcached", Regex("memcached ([0-9]+\\.[0-9]+\\.[0-9]+)", I), "memcached:memcached", Family.DATABASES),
        Sig("redis", "Redis", Regex("redis_version:([0-9]+\\.[0-9]+\\.[0-9]+)", I), "redis:redis", Family.DATABASES),
        Sig("routeros", "MikroTik RouterOS", Regex("MikroTik(?: RouterOS)? v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", I), "mikrotik:routeros", Family.IOT),
        Sig("docker", "Docker Engine", Regex("Docker ([0-9]+\\.[0-9]+\\.[0-9]+)"), null, Family.CONTAINERS),
    )

    private val DISTRO = Regex(
        "ubuntu|debian|deb[0-9]+u|raspbian|\\bel[6-9]\\b|\\.el[6-9]|red ?hat|centos|fedora|freebsd|alpine|suse|amzn",
        I,
    )

    /** All products named in a banner (an HTTP banner can name Apache, OpenSSL and PHP at once). */
    fun detect(banner: String?): List<Product> {
        if (banner.isNullOrBlank()) return emptyList()
        val distro = DISTRO.containsMatchIn(banner)
        return SIGS.mapNotNull { s ->
            s.regex.find(banner)?.let { m -> Product(s.id, s.name, m.groupValues[1], s.key, distro, s.family) }
        }.distinctBy { it.id }
    }

    /** NVD cpeName for an exact-version query. OpenSSH keeps its portable release (p1) in the update field. */
    fun cpeName(p: Product, part: String = "a"): String? {
        val key = p.key ?: return null
        var ver = p.version
        var update = "*"
        if (p.id == "openssh") Regex("^([0-9.]+)(p[0-9]+)$").find(ver)?.let { ver = it.groupValues[1]; update = it.groupValues[2] }
        return "cpe:2.3:$part:$key:$ver:$update:*:*:*:*:*:*"
    }

    /** Display name for a vendor:product key. */
    fun nameOf(key: String): String? = SIGS.firstOrNull { it.key == key }?.name

    fun familyOf(key: String): Family = SIGS.firstOrNull { it.key == key }?.family ?: Family.SOFTWARE

    /** All vendor:product keys the app can recognise, for a full rules update. */
    val keys: List<String> get() = SIGS.mapNotNull { it.key }
}
