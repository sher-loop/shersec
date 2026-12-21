package com.infrascan.web

import com.infrascan.data.DeviceList
import com.infrascan.data.ExportFormat
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.net.DeviceType
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.OpenPort
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.work.LiveScan
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** The LAN web panel end to end: real sockets on 127.0.0.2, a fake app behind it. */
class WebPanelTest {
    private val ip: InetAddress = InetAddress.getByName("127.0.0.2")
    private var clock = 1_000_000_000L
    private val backend = FakeBackend()
    // Few iterations keep the tests fast; the app uses PasswordHash.ITERATIONS.
    private val auth = WebAuth(PasswordHash.create(PASSWORD, iterations = 1_000)) { clock }
    private lateinit var server: HttpServer
    private val hostHeader get() = "127.0.0.2:${server.localPort}"

    @Before fun up() {
        val api = WebApi(backend, auth, { name -> ASSETS[name] }, { setOf(hostHeader) })
        server = HttpServer(ip, 0, api::handle).start()
    }

    @After fun down() { server.stop() }

    // ---------------------------------------------------------------- client

    private class Resp(val status: Int, val headers: Map<String, String>, val bytes: ByteArray) {
        val text get() = String(bytes, Charsets.UTF_8)
        fun json() = JSONObject(text)
        fun header(k: String) = headers[k.lowercase()]
        val cookie get() = header("set-cookie")?.substringBefore(';')
    }

    private fun send(
        method: String,
        path: String,
        host: String? = hostHeader,
        cookie: String? = null,
        body: String? = null,
        csrf: Boolean = method == "POST",
        extra: Map<String, String> = emptyMap(),
    ): Resp = Socket().use { s ->
        s.soTimeout = 5_000
        s.connect(InetSocketAddress(ip, server.localPort), 2_000)
        val payload = body?.toByteArray() ?: ByteArray(0)
        val head = buildString {
            append("$method $path HTTP/1.1\r\n")
            host?.let { append("Host: $it\r\n") }
            cookie?.let { append("Cookie: $it\r\n") }
            if (csrf) append("X-SherSec: 1\r\n")
            if (body != null) append("Content-Type: application/json\r\n")
            extra.forEach { (k, v) -> append("$k: $v\r\n") }
            if (body != null || method == "POST") append("Content-Length: ${payload.size}\r\n")
            append("Connection: close\r\n\r\n")
        }
        s.getOutputStream().apply { write(head.toByteArray(Charsets.ISO_8859_1)); write(payload); flush() }
        parse(s.getInputStream().readBytes())
    }

    private fun parse(all: ByteArray): Resp {
        val raw = String(all, Charsets.ISO_8859_1)
        val split = raw.indexOf("\r\n\r\n")
        val lines = raw.substring(0, split).split("\r\n")
        val status = lines.first().split(' ')[1].toInt()
        val headers = lines.drop(1).associate { it.substringBefore(':').trim().lowercase() to it.substringAfter(':').trim() }
        return Resp(status, headers, all.copyOfRange(split + 4, all.size))
    }

    private fun loginBody(password: String) = JSONObject().put("password", password).toString()

    private fun login(password: String = PASSWORD): String {
        val r = send("POST", "/api/login", body = loginBody(password))
        assertEquals(r.text, 200, r.status)
        return r.cookie!!
    }

    /** Reads one keep-alive response head and skips its body; returns the head. */
    private fun readResponse(inp: InputStream): String {
        val buf = ByteArrayOutputStream()
        while (!buf.toString(Charsets.ISO_8859_1.name()).contains("\r\n\r\n")) {
            val b = inp.read()
            if (b < 0) throw IOException("closed")
            buf.write(b)
        }
        val head = buf.toString(Charsets.ISO_8859_1.name())
        val len = Regex("Content-Length: (\\d+)").find(head)!!.groupValues[1].toInt()
        repeat(len) { inp.read() }
        return head
    }

    // ---------------------------------------------------------------- tests

    @Test fun pageIsPublicAndHardened() {
        val r = send("GET", "/")
        assertEquals(200, r.status)
        assertTrue(r.header("content-type")!!.startsWith("text/html"))
        assertTrue("CSP", r.header("content-security-policy")!!.contains("script-src 'self'"))
        assertEquals("DENY", r.header("x-frame-options"))
        assertEquals("nosniff", r.header("x-content-type-options"))
        assertEquals("no-referrer", r.header("referrer-policy"))
        assertEquals(200, send("GET", "/app.js").status)
        assertEquals("text/javascript; charset=utf-8", send("GET", "/app.js").header("content-type"))
        assertEquals(404, send("GET", "/../app.js").status)
        assertEquals(404, send("GET", "/secret.txt").status)
        assertEquals(405, send("POST", "/", csrf = true).status)
    }

    @Test fun foreignHostNamesAreRefused() {
        // DNS rebinding: a page on evil.example resolving to the phone must not reach the API.
        assertEquals(421, send("GET", "/api/ping", host = "evil.example:${server.localPort}").status)
        assertEquals(421, send("GET", "/", host = "evil.example").status)
        assertEquals(421, send("GET", "/api/ping", host = null).status)
        assertEquals(200, send("GET", "/api/ping").status)
    }

    @Test fun apiNeedsLoginAndPostsNeedTheCustomHeader() {
        assertEquals(401, send("GET", "/api/state").status)
        assertEquals(401, send("GET", "/api/scans").status)
        assertEquals(401, send("GET", "/api/scans/latest/export?format=pdf").status)
        assertEquals(401, send("GET", "/api/scans/latest/devices?format=csv").status)
        assertFalse(send("GET", "/api/ping").json().getBoolean("authed"))
        // A cross-site form cannot add custom headers, so a POST without one is refused.
        assertEquals(403, send("POST", "/api/login", body = loginBody(PASSWORD), csrf = false).status)
        val c = login()
        assertEquals(403, send("POST", "/api/scan", cookie = c, body = """{"template":"basic"}""", csrf = false).status)
        assertEquals(null, backend.started)
    }

    @Test fun loginSessionAndLogout() {
        val bad = send("POST", "/api/login", body = loginBody("not-the-password"))
        assertEquals(401, bad.status)
        assertEquals("Wrong password", bad.json().getString("error"))
        assertEquals(4, bad.json().getInt("attemptsLeft"))
        // Passwords are exact: no trimming, no case folding.
        assertEquals(401, send("POST", "/api/login", body = loginBody("$PASSWORD ")).status)
        assertEquals(401, send("POST", "/api/login", body = loginBody(PASSWORD.uppercase())).status)

        val ok = send("POST", "/api/login", body = loginBody(PASSWORD))
        assertEquals(200, ok.status)
        val setCookie = ok.header("set-cookie")!!
        assertTrue(setCookie, setCookie.startsWith("shersec="))
        assertTrue(setCookie, "HttpOnly" in setCookie && "SameSite=Strict" in setCookie)
        val c = ok.cookie!!

        assertTrue(send("GET", "/api/ping", cookie = c).json().getBoolean("authed"))
        val st = send("GET", "/api/state", cookie = c)
        assertEquals(200, st.status)
        assertEquals("no-store", st.header("cache-control"))
        assertEquals("192.168.50.0/24", st.json().getJSONObject("network").getString("cidr"))
        assertEquals(1, st.json().getInt("scanCount"))

        val meta = send("GET", "/api/meta", cookie = c).json()
        assertEquals(Palettes.APP.size, meta.getJSONArray("palettes").length())
        assertTrue(meta.getJSONObject("types").getJSONObject("PHONE").getString("icon").startsWith("M"))
        assertTrue(meta.getJSONObject("icons").has("compare"))
        assertTrue((0 until meta.getJSONArray("templates").length()).any { meta.getJSONArray("templates").getJSONObject(it).getString("id") == "basic" })

        assertEquals(200, send("POST", "/api/logout", cookie = c).status)
        assertEquals(401, send("GET", "/api/state", cookie = c).status)
        assertEquals(401, send("GET", "/api/state", cookie = "shersec=forged").status)
    }

    @Test fun sessionsExpireAndANewPasswordLogsEveryoneOut() {
        val c = login()
        clock += WebAuth.SESSION_MS - 1_000
        assertEquals(200, send("GET", "/api/state", cookie = c).status) // using it slides the expiry
        clock += WebAuth.SESSION_MS - 1_000
        assertEquals(200, send("GET", "/api/state", cookie = c).status)
        clock += WebAuth.SESSION_MS + 1
        assertEquals(401, send("GET", "/api/state", cookie = c).status)

        val c2 = login()
        auth.setPassword(PasswordHash.create("second-password", iterations = 1_000))
        assertEquals(401, send("GET", "/api/state", cookie = c2).status)
        assertEquals(401, send("POST", "/api/login", body = loginBody(PASSWORD)).status)
        val c3 = login("second-password")
        auth.logoutAll()
        assertEquals(401, send("GET", "/api/state", cookie = c3).status)
    }

    @Test fun wrongPasswordsLockTheAddressThenBackOff() {
        repeat(4) { i ->
            val r = send("POST", "/api/login", body = loginBody("wrong-$i"))
            assertEquals(401, r.status)
        }
        val locked = send("POST", "/api/login", body = loginBody("wrong-5"))
        assertEquals(429, locked.status)
        assertEquals(30, locked.json().getInt("retryIn"))
        // Even the right password waits out the lock.
        assertEquals(429, send("POST", "/api/login", body = loginBody(PASSWORD)).status)
        clock += 31_000
        val again = send("POST", "/api/login", body = loginBody("wrong-6"))
        assertEquals(429, again.status)
        assertEquals("lock doubles", 60, again.json().getInt("retryIn"))
        clock += 61_000
        login()
    }

    @Test fun manyWrongPasswordsBlockLoginsUntilAllowedAgain() {
        val a = WebAuth(PasswordHash.create("right-password", iterations = 1_000)) { clock }
        val token = (a.login("10.8.8.8", "right-password") as WebAuth.Result.Ok).token
        var last: WebAuth.Result? = null
        for (n in 0 until WebAuth.MAX_FAILURES) last = a.login("10.0.${n / 250}.${n % 250}", "wrong")
        assertEquals(WebAuth.Result.Blocked, last)
        assertTrue(a.blocked)
        assertEquals(WebAuth.Result.Blocked, a.login("10.9.9.9", "right-password"))
        a.unblock()
        assertFalse(a.blocked)
        assertTrue("an unblock keeps sessions", a.check(token))
        assertTrue(a.login("10.9.9.9", "right-password") is WebAuth.Result.Ok)
        a.setPassword(PasswordHash.create("new-password", iterations = 1_000))
        assertFalse("a new password logs everyone out", a.check(token))
        assertTrue(a.login("10.9.9.9", "new-password") is WebAuth.Result.Ok)
    }

    @Test fun noPasswordMeansNoLogin() {
        val a = WebAuth(null) { clock }
        assertFalse(a.hasPassword)
        assertEquals(WebAuth.Result.NoPassword, a.login("10.0.0.1", ""))
        assertEquals(WebAuth.Result.NoPassword, a.login("10.0.0.1", "anything"))
    }

    @Test fun passwordHashIsStandardPbkdf2() {
        val salt = "sher-salt-0123".toByteArray()
        for ((pw, iter, len) in listOf(Triple("password", 1, 32), Triple("baker-street-221b", 4096, 32), Triple("ünïcödé pass", 1_000, 64))) {
            val jdk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(pw.toCharArray(), salt, iter, len * 8)).encoded
            assertArrayEquals("$pw/$iter/$len", jdk, PasswordHash.derive(pw, salt, iter, len))
        }
        val h = PasswordHash.create("correct horse", iterations = 2_000)
        assertTrue(h.matches("correct horse"))
        assertFalse(h.matches("correct horse "))
        assertFalse(h.matches("Correct horse"))
        assertFalse(h.matches(""))
        val back = PasswordHash.decode(h.encode())!!
        assertTrue(back.matches("correct horse"))
        assertEquals(2_000, back.iterations)
        assertFalse("the encoded form holds no password", "correct" in h.encode())
        assertNotEquals("random salt", h.encode(), PasswordHash.create("correct horse", iterations = 2_000).encode())
        for (bad in listOf(null, "", "garbage", "pbkdf2-sha256:0:0011223344556677:00112233445566778899aabbccddeeff",
            "pbkdf2-sha256:1000:zz11223344556677:00112233445566778899aabbccddeeff", "md5:1000:0011223344556677:00112233445566778899aabbccddeeff")) {
            assertNull(bad, PasswordHash.decode(bad))
        }
        assertNotNull(PasswordHash.problem("short"))
        assertNotNull(PasswordHash.problem("       "))
        assertNotNull(PasswordHash.problem("x".repeat(PasswordHash.MAX_LENGTH + 1)))
        assertNull(PasswordHash.problem("long enough"))
    }

    @Test fun scanRange() {
        val c = login()
        val q = { s: String -> send("GET", "/api/range?q=" + java.net.URLEncoder.encode(s, "UTF-8"), cookie = c).json() }
        val ok = q("10.0.0.0 to 10.0.1.254")
        assertTrue(ok.getBoolean("ok")); assertEquals(511, ok.getInt("count")); assertEquals("10.0.0.0-10.0.1.254", ok.getString("text"))
        assertEquals("10.0.0.1 – 10.0.1.254", q("10.0.0.0/23").getString("span"))
        val pub = q("8.8.8.0/24")
        assertFalse(pub.getBoolean("ok")); assertTrue(pub.getString("error"), pub.getString("error").startsWith("8.8.8.1 is not a local address"))
        assertEquals(401, send("GET", "/api/range?q=10.0.0.1").status)

        val refused = send("POST", "/api/scan", cookie = c, body = """{"template":"basic","range":"8.8.8.0/24"}""")
        assertEquals(400, refused.status); assertTrue(refused.text.contains("not a local address"))
        assertEquals(400, send("POST", "/api/scan", cookie = c, body = """{"template":"basic","range":42}""").status)
        assertEquals(null, backend.started)
        assertEquals(200, send("POST", "/api/scan", cookie = c, body = """{"template":"basic","range":" 10.0.0.0 - 10.0.1.254 "}""").status)
        assertEquals("basic", backend.started); assertEquals("10.0.0.0-10.0.1.254", backend.startedRange)
        assertEquals(200, send("POST", "/api/scan", cookie = c, body = """{"template":"basic","range":null}""").status)
        assertEquals("null is the whole network", null, backend.startedRange)
        assertEquals(200, send("POST", "/api/scan", cookie = c, body = """{"template":"basic","range":"  "}""").status)
        assertEquals(null, backend.startedRange)
        val net = send("GET", "/api/state", cookie = c).json().getJSONObject("network")
        assertEquals("192.168.50.0/24", net.getString("scanned")); assertEquals(254, net.getInt("scannedCount"))
    }

    @Test fun scanListAndDetailCarryTimesNamesAndEvidence() {
        val c = login()
        val list = JSONArray(send("GET", "/api/scans", cookie = c).text)
        assertEquals(1, list.length())
        val s = list.getJSONObject(0)
        assertEquals(backend.rec.startedAt, s.getLong("startedAt"))
        assertEquals(backend.rec.startedAt + 95_000, s.getLong("finishedAt"))
        assertEquals("Basic network scan", s.getString("policyName"))
        assertEquals(1, s.getJSONObject("counts").getInt("HIGH"))

        for (id in listOf("latest", backend.rec.id.toString(), "live")) {
            val d = send("GET", "/api/scans/$id", cookie = c)
            assertEquals(id, 200, d.status)
            val hosts = d.json().getJSONArray("hostList")
            assertEquals(3, hosts.length())
            val phone = (0 until hosts.length()).map { hosts.getJSONObject(it) }.first { it.getString("ip") == "192.168.50.23" }
            assertEquals("Lab phone", phone.getString("title")) // the user's label wins over the hostname
            assertEquals("PHONE", phone.getString("group"))
            val issue = d.json().getJSONArray("issues").getJSONObject(0)
            assertEquals("Server: lighttpd/1.4.20", issue.getJSONArray("items").getJSONObject(0).getString("evidence"))
            assertEquals("Gateway", issue.getJSONArray("items").getJSONObject(0).getString("name"))
        }
        assertEquals(404, send("GET", "/api/scans/12345", cookie = c).status)
        assertEquals(404, send("GET", "/api/scans/nope", cookie = c).status)
    }

    @Test fun exportsDownloadAsFilesUnderAStrictPolicy() {
        val c = login()
        val pdf = send("GET", "/api/scans/latest/export?format=pdf", cookie = c)
        assertEquals(200, pdf.status)
        assertEquals("application/pdf", pdf.header("content-type"))
        assertTrue(pdf.header("content-disposition")!!.matches(Regex("""attachment; filename="shersec_\d{8}_\d{6}\.pdf"""")))
        assertTrue(pdf.header("content-security-policy")!!.startsWith("default-src 'none'"))
        assertEquals(ExportFormat.PDF, backend.exported)

        val html = send("GET", "/api/scans/${backend.rec.id}/export?format=html&inline=1", cookie = c)
        assertTrue(html.header("content-disposition")!!.startsWith("inline;"))
        assertEquals("text/html; charset=utf-8", html.header("content-type"))
        // CSV never opens inline, whatever the query says.
        assertTrue(send("GET", "/api/scans/latest/export?format=csv&inline=1", cookie = c).header("content-disposition")!!.startsWith("attachment;"))
        assertEquals(400, send("GET", "/api/scans/latest/export?format=exe", cookie = c).status)
    }

    @Test fun deviceListDownloadsWithIpHostnameAndMac() {
        val c = login()
        val csv = send("GET", "/api/scans/latest/devices?format=csv", cookie = c)
        assertEquals(200, csv.status)
        assertEquals("text/csv; charset=utf-8", csv.header("content-type"))
        assertTrue(csv.header("content-disposition")!!.matches(Regex("""attachment; filename="shersec_devices_\d{8}_\d{6}\.csv"""")))
        assertTrue(csv.header("content-security-policy")!!.startsWith("default-src 'none'"))
        assertTrue("BOM so Excel reads UTF-8", csv.text.startsWith("\uFEFF"))
        val lines = csv.text.removePrefix("\uFEFF").trim().lines()
        assertEquals(DeviceList.COLUMNS.joinToString(","), lines[0])
        assertEquals("header + one row per device", 4, lines.size)
        assertTrue("sorted by IP", lines[1].startsWith("\"192.168.50.1\","))
        val gw = lines.first { it.startsWith("\"192.168.50.1\",") }
        for (v in listOf("00:1A:2B:3C:4D:5E", "Acme Routers", "Router / Gateway", "80", "80/http (lighttpd 1.4.20)", "Gateway", "yes", "High", "1")) {
            assertTrue("$v in $gw", "\"$v\"" in gw)
        }
        val phone = lines.first { it.startsWith("\"192.168.50.23\",") }
        assertTrue(phone, phone.startsWith("\"192.168.50.23\",\"pixel-7\",\"Lab phone\","))

        val txt = send("GET", "/api/scans/${backend.rec.id}/devices?format=txt", cookie = c)
        assertEquals("text/plain; charset=utf-8", txt.header("content-type"))
        val rows = txt.text.lines()
        val head = rows.first { it.startsWith("#") }
        assertTrue(head, listOf("IP", "NAME", "MAC", "VENDOR", "TYPE", "OS", "OPEN PORTS", "RISK").all { it in head })
        val gwRow = rows.first { "00:1A:2B:3C:4D:5E" in it }
        assertEquals("columns line up", head.indexOf("MAC"), gwRow.indexOf("00:1A:2B:3C:4D:5E"))
        assertTrue(txt.text, rows.any { it.startsWith("Devices") && it.trim().endsWith("3") })

        val json = JSONObject(send("GET", "/api/scans/live/devices?format=json", cookie = c).text)
        val devs = json.getJSONArray("devices")
        assertEquals(3, devs.length())
        val p = (0 until devs.length()).map { devs.getJSONObject(it) }.first { it.getString("ip") == "192.168.50.23" }
        assertEquals("pixel-7", p.getString("hostname"))
        assertEquals("Lab phone", p.getString("label"))
        assertEquals("Basic network scan", json.getJSONObject("scan").getString("policy"))

        assertEquals(400, send("GET", "/api/scans/latest/devices?format=xlsx", cookie = c).status)
        assertEquals(404, send("GET", "/api/scans/999/devices?format=csv", cookie = c).status)
    }

    @Test fun csvCellsCannotRunAsFormulas() {
        // Hostnames and banners come from the network: a device named "=HYPERLINK(...)" must stay text in Excel.
        assertEquals("\"'=HYPERLINK(\"\"http://x\"\")\"", DeviceList.cell("=HYPERLINK(\"http://x\")"))
        assertEquals("\"'+1\"", DeviceList.cell("+1"))
        assertEquals("\"'-2+3\"", DeviceList.cell("-2+3"))
        assertEquals("\"'@SUM(A1)\"", DeviceList.cell("@SUM(A1)"))
        assertEquals("\"router.lan\"", DeviceList.cell("router.lan"))
        assertEquals("\"a b\"", DeviceList.cell("a\nb"))
        assertEquals("\"\"", DeviceList.cell(null))
        val evil = backend.rec.copy(hosts = listOf(Host("192.168.50.66", hostname = "=cmd|' /C calc'!A0", type = DeviceType.UNKNOWN)))
        val row = DeviceList.csv(evil, emptyMap()).lines()[1]
        assertTrue(row, row.startsWith("\"192.168.50.66\",\"'=cmd|' /C calc'!A0\","))
    }

    @Test fun startAndStopScansFromTheBrowser() {
        val c = login()
        assertEquals(400, send("POST", "/api/scan", cookie = c, body = """{"template":"rm -rf"}""").status)
        assertEquals(null, backend.started)
        assertEquals(200, send("POST", "/api/scan", cookie = c, body = """{"template":"basic"}""").status)
        assertEquals("basic", backend.started)
        backend.startError = "A scan is already running"
        val busy = send("POST", "/api/scan", cookie = c, body = """{"template":"x-kev"}""")
        assertEquals(409, busy.status)
        assertEquals("A scan is already running", busy.json().getString("error"))
        assertEquals(200, send("POST", "/api/scan/stop", cookie = c).status)
        assertTrue(backend.stopped)
    }

    /** The status, or -1 when the server refused so early that the OS reset the connection. */
    private fun statusOrReset(block: () -> Resp): Int = try { block().status } catch (_: IOException) { -1 }

    @Test fun malformedRequestsAreRejected() {
        assertEquals(501, send("POST", "/api/login", extra = mapOf("Transfer-Encoding" to "chunked")).status)
        val bigHead = statusOrReset { send("GET", "/", extra = mapOf("X-Pad" to "a".repeat(HttpServer.MAX_HEAD + 10))) }
        assertTrue("got $bigHead", bigHead == 431 || bigHead == -1)
        // Refused on the declared length alone, before any body is read.
        assertEquals(413, send("PUT", "/api/login", csrf = false, extra = mapOf("Content-Length" to "${HttpServer.MAX_BODY + 1}")).status)
        assertEquals(400, send("GET", "/api/ping", extra = mapOf("Content-Length" to "lots")).status)
        // A body that is not JSON is just a wrong password.
        assertEquals(401, send("POST", "/api/login", body = "not json").status)
        // Nothing above took the server down.
        assertEquals(200, send("GET", "/api/ping").status)
    }

    @Test fun keepAliveServesSeveralRequestsOnOneSocket() {
        Socket().use { s ->
            s.soTimeout = 5_000
            s.connect(InetSocketAddress(ip, server.localPort), 2_000)
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            repeat(3) {
                out.write("GET /api/ping HTTP/1.1\r\nHost: $hostHeader\r\n\r\n".toByteArray())
                out.flush()
                val head = readResponse(inp)
                assertTrue(head, head.startsWith("HTTP/1.1 200"))
                assertTrue(head, head.contains("Connection: keep-alive"))
            }
        }
    }

    /** The "I pressed Stop but it still works" bug: a browser's open keep-alive connection must die with the server. */
    @Test fun stoppingClosesConnectionsThatAreStillOpen() {
        val req = "GET /api/ping HTTP/1.1\r\nHost: $hostHeader\r\n\r\n".toByteArray()
        Socket().use { s ->
            s.soTimeout = 5_000
            s.connect(InetSocketAddress(ip, server.localPort), 2_000)
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(req); out.flush()
            assertTrue(readResponse(inp).startsWith("HTTP/1.1 200"))
            assertTrue(server.running)
            assertEquals(1, server.connections)

            server.stop()
            assertFalse(server.running)
            assertEquals(0, server.connections)
            val answered = try {
                out.write(req); out.flush()
                readResponse(inp).startsWith("HTTP/1.1")
            } catch (_: IOException) {
                false
            }
            assertFalse("a request on the old connection was still answered after stop()", answered)
        }
        assertEquals("no new connections either", -1, statusOrReset { send("GET", "/api/ping") })
    }

    @Test fun panelPausesOnOtherNetworks() {
        val home = NetworkSnapshot("HomeWiFi", "02:00:00:00:00:01", "192.168.1.20", 24, "192.168.1.1", emptyList(), -50, 300, 5180, "WPA2", true)
        assertTrue("new address, other access point", WebPanel.sameNetwork(home, home.copy(localIp = "192.168.1.77", bssid = "02:00:00:00:00:02")))
        assertFalse(WebPanel.sameNetwork(home, home.copy(ssid = "CafeWiFi")))
        // Wi-Fi name hidden (no location permission): subnet and gateway decide.
        assertTrue(WebPanel.sameNetwork(home, home.copy(ssid = null)))
        assertFalse(WebPanel.sameNetwork(home, home.copy(ssid = null, localIp = "10.0.0.5", gateway = "10.0.0.1")))
        // The phone's own hotspot matches itself, whatever subnet Android picks this time.
        val hotspot = home.copy(ssid = null, bssid = null, mode = "Wi-Fi hotspot", localIp = "10.94.12.1", gateway = "10.94.12.1")
        assertTrue(WebPanel.sameNetwork(hotspot, hotspot.copy(localIp = "10.71.3.1", gateway = "10.71.3.1")))
        assertFalse(WebPanel.sameNetwork(hotspot, home))
        assertFalse(WebPanel.sameNetwork(home, hotspot))
    }

    @Test fun shippedPageFollowsTheContentSecurityPolicy() {
        val dir = File("src/main/assets/web")
        val index = File(dir, "index.html").readText()
        val js = File(dir, "app.js").readText()
        // Every script is a file (script-src 'self' blocks inline code) and the page loads nothing from elsewhere.
        Regex("<script([^>]*)>").findAll(index).forEach { assertTrue(it.value, "src=\"/" in it.groupValues[1]) }
        assertFalse("inline handlers", Regex("""\son[a-z]+\s*=""").containsMatchIn(index))
        assertFalse(Regex("""(src|href)="(https?:)?//""").containsMatchIn(index))
        // Device names and banners come from the network: never parsed as HTML.
        for (bad in listOf("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function")) {
            assertFalse(bad, bad in js)
        }
        assertTrue("posts carry the CSRF header", "'X-SherSec'" in js)
        assertTrue("password field", Regex("""<input[^>]+id="pw"[^>]+type="password"""").containsMatchIn(index))
        assertFalse("no PIN left in the page", Regex("""\bPIN\b""").containsMatchIn(index + js))
        for (name in listOf("index.html", "app.js", "app.css", "favicon.svg")) assertTrue(name, File(dir, name).length() > 100)
    }

    // ---------------------------------------------------------------- fake app

    private class FakeBackend : WebBackend {
        override val appName = "SherSec"
        override val appVersion = "1.3.1-test"
        val net = NetworkSnapshot(
            "TestNet", "02:00:00:00:00:01", "192.168.50.10", 24, "192.168.50.1", listOf("192.168.50.1"),
            -52, 433, 5180, "WPA2", true,
        )
        private val gateway = Host(
            "192.168.50.1", mac = "00:1A:2B:3C:4D:5E", vendor = "Acme Routers", type = DeviceType.ROUTER, isGateway = true,
            openPorts = listOf(OpenPort(80, "http", banner = "Server: lighttpd/1.4.20", product = "lighttpd 1.4.20")),
            findings = listOf(
                Finding(
                    Severity.HIGH, "Outdated lighttpd", "lighttpd 1.4.20 has known flaws.", port = 80, pluginId = "SS-TEST-1",
                    family = "WEB", cvss = 7.5, priority = 7.9, solution = "Update the router firmware.",
                    evidence = "Server: lighttpd/1.4.20",
                ),
            ),
        )
        private val phone = Host("192.168.50.23", hostname = "pixel-7", type = DeviceType.PHONE)
        private val self = Host("192.168.50.10", type = DeviceType.SELF, isSelf = true)
        val rec = ScanRecord(1_700_000_000_000L, 1_700_000_000_000L, 95_000L, net, listOf(gateway, phone, self), policy = "basic")
        var started: String? = null
        var startedRange: String? = null
        var startError: String? = null
        var stopped = false
        var exported: ExportFormat? = null

        override fun network() = net
        override fun live() = LiveScan(id = rec.id, finishedAt = rec.finishedAt, saved = true, templateId = "basic")
        override fun records() = listOf(rec)
        override fun record(id: Long) = rec.takeIf { it.id == id }
        override fun labels(net: NetworkSnapshot?) = mapOf(phone.key to "Lab phone", gateway.key to "Gateway")
        override fun known(networkKey: String) = setOf(gateway.key)
        override fun palette(): Palette = Palettes.BAKER
        override fun startScan(templateId: String, range: String?): String? = startError ?: run { started = templateId; startedRange = range; null }
        override fun stopScan() { stopped = true }
        override fun export(r: ScanRecord, f: ExportFormat): ByteArray { exported = f; return "report:${f.name}".toByteArray() }
    }

    companion object {
        private const val PASSWORD = "baker-street-221b"
        private val ASSETS: Map<String, ByteArray> = listOf("index.html", "app.js", "app.css", "favicon.svg")
            .associateWith { File("src/main/assets/web/$it").readBytes() }
    }
}
