package com.infrascan.net

import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.json.JSONObject

/**
 * Firewalls, routers, switches and access points: who made them, what they are and which firmware they run, read from
 * what they already show (SNMP, UPnP, web page titles and headers, TLS certificates, banners, Ubiquiti discovery, the
 * MAC's maker). [collect] adds a few read-only lookups for devices that look like network gear. Nothing logs in.
 */
object Gear {
    data class Identity(
        /** Signature key, used by the advisories ("fortinet", "sophos", ...). */
        val key: String,
        val vendor: String,
        val product: String,
        /** null = management software running on another device (a UniFi or Omada controller): it keeps its own type. */
        val kind: DeviceType?,
        val model: String?,
        val os: String?,
        val firmware: String?,
        /** What identified it: "SNMP", "web page", "TLS certificate", "banner", "UPnP", "Ubiquiti discovery", "MAC maker". */
        val source: String,
        /** Only the MAC's maker said so. */
        val weak: Boolean = false,
    ) {
        val name: String get() = if (product.startsWith(vendor)) product else "$vendor $product"
        /** "FortiOS 7.2.5", or the bare version when the system has no name of its own. */
        val firmwareLabel: String? get() = firmware?.let { f -> os?.let { "$it $f" } ?: f }
    }

    private class Rule(val re: Regex, val kind: DeviceType?, val product: String? = null, val os: String? = null)

    private class Sig(
        val key: String,
        val vendor: String,
        val product: String,
        val kind: DeviceType?,
        val text: Regex,
        val enterprises: Set<Int> = emptySet(),
        /** Makers whose MAC prefix is only used on network gear. */
        val oui: Regex? = null,
        val os: String? = null,
        val rules: List<Rule> = emptyList(),
        val firmware: List<Regex> = emptyList(),
        val model: Regex? = null,
    )

    private fun re(p: String) = Regex(p, RegexOption.IGNORE_CASE)

    private val FW = DeviceType.FIREWALL
    private val SW = DeviceType.SWITCH
    private val AP = DeviceType.ACCESS_POINT
    private val RT = DeviceType.ROUTER

    /** Most specific first: the first signature whose text matches wins. */
    private val SIGS: List<Sig> = listOf(
        Sig("cisco-asa", "Cisco", "ASA firewall", FW,
            re("cisco adaptive security|\\bcisco asa\\b|\\+cscoe\\+|\\bwebvpn\\b|ssl vpn service|firepower"), os = "Cisco ASA",
            firmware = listOf(re("(?:adaptive security appliance|\\basa)[^0-9]{0,40}version ([0-9]+\\.[0-9]+\\([0-9.]+\\)[0-9]*)"),
                re("firepower threat defense[^0-9]{0,20}(?:version )?([0-9]+\\.[0-9]+\\.[0-9]+)")),
            model = re("\\b(ASA ?55[0-9]{2}(?:-X)?|FPR-?[0-9]{4}|Firepower [0-9]{4})\\b")),
        Sig("cisco-iosxe", "Cisco", "IOS XE router", RT, re("ios[ -]?xe|^/webui"), os = "Cisco IOS XE",
            rules = listOf(
                Rule(re("\\b9800\\b|wireless controller|\\bewc\\b"), AP, "wireless controller"),
                Rule(re("catalyst|switch|\\bc9[0-9]{3}|\\bc3[86][0-9]{2}|cat9k"), SW, "Catalyst switch"),
            ),
            firmware = listOf(re("version ([0-9]+\\.[0-9]+\\.[0-9]+[a-z]?)")),
            model = re("\\b(C9[0-9]{3}[A-Z]?(?:-[0-9A-Z]+)*|C3[86][0-9]{2}[A-Z]?(?:-[0-9A-Z]+)*|ISR ?[0-9]{4}|ASR ?[0-9]{3,4}|C8[0-9]{3}[A-Z]?(?:-[0-9A-Z]+)*)\\b")),
        Sig("meraki", "Cisco", "Meraki access point", AP, re("meraki"), setOf(29671), re("cisco meraki"),
            rules = listOf(
                Rule(re("\\bmx[0-9]{2,3}|\\bz[0-9]\\b"), FW, "Meraki MX firewall"),
                Rule(re("\\bms[0-9]{3}"), SW, "Meraki switch"),
            ),
            model = re("\\b(MX[0-9]{2,3}[A-Z]*|MS[0-9]{3}[A-Z0-9-]*|MR[0-9]{2}[A-Z]*|CW[0-9]{4}[A-Z]*)\\b")),
        Sig("cisco-wifi", "Cisco", "wireless access point", AP,
            re("aironet|cisco (?:wireless|controller)|\\bair-c?ap[0-9]|mobility express"), setOf(14179),
            model = re("\\b(AIR-C?AP[0-9]{4}[A-Z0-9-]*|C9[12][0-9]{2}AXI?[A-Z0-9-]*)\\b")),
        Sig("cisco-sb", "Cisco", "Small Business switch", SW,
            re("cisco small business|\\bcisco (?:sg|sf|cbs|rv|wap|cbw)[0-9]{3}"),
            rules = listOf(Rule(re("\\brv[0-9]{3}"), RT, "RV router"), Rule(re("\\b(?:wap|cbw)[0-9]{3}"), AP, "access point")),
            model = re("\\b((?:SG|SF|CBS|RV|WAP|CBW)[0-9]{3}[A-Z0-9-]*)\\b")),
        Sig("cisco-ios", "Cisco", "IOS router", RT,
            re("cisco ios|cisco-ios|ios-self-signed|level[_ ]15|cisco internetwork operating system|nx-os|catalyst"), setOf(9),
            os = "Cisco IOS",
            rules = listOf(Rule(re("catalyst|switch|\\bws-c|\\bc[1-6][0-9]{3}[a-z]?\\b|\\bc[1-6][0-9]{3}[a-z]?-|nexus|nx-os|\\bie-?[0-9]{4}"), SW, "Catalyst switch")),
            firmware = listOf(re("version ([0-9]+\\.[0-9]+\\([0-9a-z.]+\\)[a-z0-9]*)"), re("version ([0-9]+\\.[0-9]+\\.[0-9]+[a-z]?)")),
            model = re("\\b(C[1-6][0-9]{3}[A-Z]?(?:-[0-9A-Z+]+)*|WS-C[0-9A-Z+-]+|N[0-9]K(?:-[0-9A-Z]+)*|ISR ?[0-9]{4}|IE-?[0-9]{4}[A-Z0-9-]*)\\b")),
        Sig("fortinet", "Fortinet", "FortiGate", FW,
            re("fortinet|fortigate|fortios|fortiwifi|fortiap|fortiswitch|\\bxxxxxxxx-xxxxx\\b|^/remote/login"), setOf(12356), re("fortinet"),
            os = "FortiOS",
            rules = listOf(
                Rule(re("fortiap|\\bfap-?[0-9]"), AP, "FortiAP", ""),
                Rule(re("fortiswitch|\\bfs-?[0-9]{3}[a-z]"), SW, "FortiSwitch", ""),
            ),
            firmware = listOf(re("^v?([0-9]+\\.[0-9]+\\.[0-9]+),\\s*build"), re("fortios v?([0-9]+\\.[0-9]+\\.[0-9]+)")),
            model = re("\\b(Forti(?:Gate|WiFi)[- ]?[0-9]+[A-Z]?|FortiAP[- ]?[0-9A-Z]+|FortiSwitch[- ]?[0-9A-Z]+|FGT[0-9]+[A-Z]?|FWF[0-9]+[A-Z]?)")),
        Sig("paloalto", "Palo Alto Networks", "firewall", FW, re("palo ?alto|pan-os|globalprotect|^/global-protect/"), setOf(25461),
            re("palo alto"), os = "PAN-OS",
            firmware = listOf(re("^([0-9]+\\.[0-9]+\\.[0-9]+(?:-h[0-9]+)?)$"), re("pan-os ([0-9]+\\.[0-9]+\\.[0-9]+(?:-h[0-9]+)?)")),
            model = re("\\b(PA-[0-9]{3,4}[A-Z]?|VM-[0-9]{2,3})\\b")),
        Sig("sonicwall", "SonicWall", "firewall", FW, re("sonicwall|sonicos|^/sslvpnlogin\\.html"), setOf(8741), re("sonicwall"),
            os = "SonicOS",
            rules = listOf(Rule(re("sonicwave|sonicpoint"), AP, "SonicWave access point", ""), Rule(re("sonicwall switch|\\bsws[0-9]{2}"), SW, "switch", "")),
            firmware = listOf(re("sonicos (?:enhanced |standard )?([0-9]+\\.[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:-[0-9a-z]+)?)")),
            model = re("\\b(TZ ?[0-9]{2,3}[A-Z]*|NSA ?[0-9]{3,4}[A-Z]*|NSsp ?[0-9]+|SOHO ?[0-9A-Z]*)\\b")),
        Sig("sophos", "Sophos", "Firewall", FW,
            re("\\bsophos\\b|cyberoam|\\bsfos\\b|/webconsole/webpages/|/userportal/webpages/"), setOf(2604, 21067), re("sophos"),
            os = "SFOS",
            rules = listOf(
                Rule(re("sophos utm|astaro|webadmin - "), FW, "UTM", "Sophos UTM"),
                Rule(re("\\bapx ?[0-9]{3}|sophos ap\\b"), AP, "access point", ""),
                Rule(re("sophos switch|\\bcs[0-9]{3}\\b"), SW, "switch", ""),
            ),
            firmware = listOf(re("\\bsfos[ _]?v?([0-9]+\\.[0-9]+\\.[0-9]+)")),
            model = re("\\b(XGS ?[0-9]{2,4}[A-Z]?|XG ?[0-9]{2,3}[A-Z]?|SG ?[0-9]{3}[A-Z]?|APX ?[0-9]{3})\\b")),
        Sig("watchguard", "WatchGuard", "Firebox", FW, re("watchguard|fireware|firebox"), setOf(3097), re("watchguard tech"),
            os = "Fireware",
            rules = listOf(Rule(re("watchguard ap|\\bap ?[0-9]{3}\\b"), AP, "access point", "")),
            firmware = listOf(re("fireware (?:xtm )?(?:os )?v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:_u[0-9]+)?)")),
            model = re("\\b(T[0-9]{2,3}(?:-W)?|M[0-9]{3,4}|Firebox ?[A-Z][A-Z0-9]+)\\b")),
        Sig("checkpoint", "Check Point", "gateway", FW, re("check ?point|gaia portal|^/sslvpn/login"), setOf(2620),
            re("check point software"), os = "Gaia",
            firmware = listOf(re("\\b(R[0-9]{2}(?:\\.[0-9]{1,2})?)\\b")),
            model = re("\\b(Quantum (?:Spark )?[0-9]{3,5}|[0-9]{4,5} (?:Appliance|Security Gateway))\\b")),
        Sig("juniper", "Juniper", "router", RT, re("juniper|junos|j-web|\\bjweb\\b|netscreen|screenos"), setOf(2636, 3224),
            re("juniper networks"), os = "Junos OS",
            rules = listOf(
                Rule(re("\\bsrx|netscreen|screenos|\\bssg ?[0-9]"), FW, "SRX firewall"),
                Rule(re("\\bex ?[0-9]{4}|\\bqfx"), SW, "EX switch"),
                Rule(re("juniper mist|\\bmist ap"), AP, "Mist access point", ""),
            ),
            firmware = listOf(re("junos (?:os )?(?:software )?(?:release )?\\[?([0-9]+\\.[0-9]+[a-z][0-9]+(?:[.-]s?[0-9]+)*)")),
            model = re("\\b(SRX ?[0-9]{3,4}[A-Z0-9-]*|EX ?[0-9]{4}[A-Z0-9-]*|QFX ?[0-9]+[A-Z0-9-]*|MX ?[0-9]{2,4}|SSG ?[0-9]+)\\b")),
        Sig("mikrotik", "MikroTik", "router", RT, re("mikrotik|routeros|rosssh|routerboard|webfig"), setOf(14988), re("routerboard"),
            os = "RouterOS",
            rules = listOf(
                Rule(re("\\b(?:crs|css)[0-9]{3}"), SW, "switch"),
                Rule(re("rbcap|rbwap|\\b(?:cap|wap)(?: ?a[cx]| lite| lte)\\b"), AP, "access point"),
            ),
            firmware = listOf(re("routeros v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"), re("mikrotik v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"),
                re("^([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)(?: \\(\\w+\\))?$")),
            model = re("\\b(RB[0-9]{3,4}[A-Za-z0-9+-]*|CCR[0-9]{4}[A-Za-z0-9+-]*|CRS[0-9]{3}[A-Za-z0-9+-]*|CSS[0-9]{3}[A-Za-z0-9+-]*|hAP(?: ?(?:ac|ax|lite|mini)[0-9²]*)?|hEX(?: ?S| ?lite)?)")),
        Sig("ubiquiti", "Ubiquiti", "UniFi access point", AP,
            re("ubiquiti|\\bunifi\\b|\\bubnt\\b|edgeos|edgerouter|edgeswitch|\\bairos\\b|airmax|\\buap-|\\busw-|\\bu6-|\\bu7-"),
            setOf(41112), re("ubiquiti"),
            rules = listOf(
                Rule(re("\\buvc|\\bg[3-6][ -](?:bullet|dome|flex|pro|instant|turret)|unifi protect|camera"), DeviceType.CAMERA, "UniFi Protect camera"),
                Rule(re("unifi network|unifi controller|cloud ?key|\\buck"), null, "UniFi Network controller"),
                Rule(re("\\b(?:udm|udr|uxg|ucg|usg)\\b|\\b(?:udm|uxg|ucg)-|dream (?:machine|router)|cloud gateway|security gateway"), RT, "UniFi gateway"),
                Rule(re("edgerouter|\\ber-?[0-9x]|edgeos"), RT, "EdgeRouter", "EdgeOS"),
                Rule(re("\\busw|\\bus-?[0-9]{1,2}|edgeswitch|\\bes-[0-9]|unifi switch"), SW, "UniFi switch"),
                Rule(re("\\buap|\\bu6|\\bu7|\\bual|nanohd|flexhd|\\bac-?(?:pro|lite|lr|mesh|hd|shd)|unifi ap"), AP, "UniFi access point", "UniFi"),
                Rule(re("airos|airmax|nanostation|nanobeam|litebeam|powerbeam|\\bloco ?m|\\bbullet ?m|\\brocket ?m"), AP, "airMAX radio", "airOS"),
                Rule(re("unifi os"), null, "UniFi OS console"),
            ),
            firmware = listOf(re("\\.v([0-9]+\\.[0-9]+\\.[0-9]+)"), re("^v?([0-9]+\\.[0-9]+\\.[0-9]+)")),
            model = re("\\b(U[0-9A-Z]{1,4}(?:-[A-Za-z0-9]+)+|UAP(?:-[A-Za-z0-9]+)*|USW(?:-[A-Za-z0-9]+)*|UDM(?:-[A-Za-z0-9]+)*|ER-[0-9X][A-Za-z0-9-]*|NBE-[0-9A-Z-]+|LBE-[0-9A-Z-]+)\\b")),
        Sig("tplink", "TP-Link", "router", RT,
            re("tp-?link|\\bomada\\b|\\beap[0-9]{3}|\\btl-(?:sg|sf|wr|wa|er|r)[0-9]|\\barcher [a-z]*[0-9]|\\bdeco (?:m|x|s|e|p|w|be)[0-9]|jetstream"),
            setOf(11863),
            rules = listOf(
                Rule(re("tapo c|\\bnc[0-9]{3}|camera"), DeviceType.CAMERA, "camera"),
                Rule(re("tapo|kasa|\\bhs[0-9]{3}|\\bkp[0-9]{3}|smart plug|smart bulb"), DeviceType.IOT, "smart device"),
                Rule(re("omada (?:software )?controller|\\boc[0-9]{3}\\b|omada sdn"), null, "Omada controller"),
                Rule(re("\\beap[0-9]|\\bcpe[0-9]|\\bwbs[0-9]|\\btl-wa[0-9]|access point"), AP, "access point"),
                Rule(re("tl-sg|tl-sf|\\bsg[0-9]{4}|\\bsx[0-9]{4}|jetstream|\\bt[0-9]{4}g|switch"), SW, "switch"),
                Rule(re("\\ber[0-9]{3,4}|tl-er|tl-r[0-9]|safestream"), RT, "VPN router"),
            ),
            model = re("\\b(EAP[0-9]{3}[A-Za-z0-9-]*|Archer [A-Za-z]*[0-9]+[A-Za-z0-9]*|TL-[A-Z]{2,3}[0-9]+[A-Za-z0-9-]*|SG[0-9]{4}[A-Za-z0-9-]*|ER[0-9]{3,4}[A-Za-z0-9-]*|Deco [A-Za-z0-9]+|OC[0-9]{3})")),
        Sig("netgear", "Netgear", "router", RT, re("netgear|prosafe|nighthawk|\\borbi\\b"), setOf(4526),
            rules = listOf(
                Rule(re("arlo|camera"), DeviceType.CAMERA, "camera"),
                Rule(re("readynas"), DeviceType.NAS, "ReadyNAS"),
                Rule(re("\\b(?:wac|wax|wndap)[0-9]{3}|access point"), AP, "access point"),
                Rule(re("\\b(?:gs|gsm|ms|xs|jgs|jfs|fs)[0-9]{3}|prosafe.*switch|smart switch|managed switch|\\bswitch"), SW, "switch"),
            ),
            model = re("\\b((?:GS|GSM|MS|XS|JGS|FS|WAC|WAX|WNDAP|RAX|RBR|RBS|WNR|WNDR|EX|R)[0-9]{3,4}[A-Za-z0-9-]*)\\b")),
        Sig("dlink", "D-Link", "router", RT, re("d-link|\\bdlink\\b|\\b(?:dir|dap|dgs|des|dxs|dfl|dwr|dsl|dhp)-[0-9]{3,4}"), setOf(171),
            rules = listOf(
                Rule(re("\\bdcs-|camera|\\bdnr-"), DeviceType.CAMERA, "camera"),
                Rule(re("\\bdns-[0-9]{3}"), DeviceType.NAS, "NAS"),
                Rule(re("\\bdap-"), AP, "access point"),
                Rule(re("\\b(?:dgs|des|dxs)-"), SW, "switch"),
                Rule(re("\\bdfl-"), FW, "firewall"),
            ),
            model = re("\\b((?:DIR|DAP|DGS|DES|DXS|DFL|DWR|DSL|DHP)-[0-9]{3,4}[A-Za-z0-9+-]*)\\b")),
        Sig("zyxel", "Zyxel", "router", RT, re("zyxel|zywall|\\busg ?flex"), setOf(890), re("zyxel"),
            rules = listOf(
                Rule(re("zywall|\\busg|\\batp ?[0-9]{3}|\\bvpn ?[0-9]{2,4}\\b"), FW, "firewall", "ZLD"),
                Rule(re("\\b(?:nwa|wac|wax)[0-9]"), AP, "access point"),
                Rule(re("\\b(?:gs|xgs|xs|es|mgs)[0-9]{3,4}|switch"), SW, "switch"),
                Rule(re("\\bnas[0-9]{3}"), DeviceType.NAS, "NAS"),
            ),
            firmware = listOf(re("\\bv?([0-9]\\.[0-9]{2}\\([a-z0-9]{4}\\.[0-9]+\\)(?:c0)?)")),
            model = re("\\b(USG ?FLEX ?[0-9]{2,3}[A-Z]?|ATP ?[0-9]{3}|VPN ?[0-9]{2,4}|ZyWALL ?[A-Za-z0-9]+|NWA[0-9]{3,4}[A-Za-z0-9-]*|WA[CX][0-9]{3,4}[A-Za-z0-9-]*|X?GS[0-9]{4}[A-Za-z0-9-]*)\\b")),
        Sig("aruba", "Aruba", "access point", AP,
            re("\\baruba\\b|arubaos|procurve|officeconnect|instant on|\\b(?:hp|hpe)\\b[^\\n]{0,40}\\bswitch\\b"), setOf(14823),
            rules = listOf(
                Rule(re("switch|procurve|officeconnect|arubaos-cx|aruba ?cx|\\b(?:2530|2540|2920|2930|3810|5400|6000|6100|6200|6300|6400|8320|8360)[a-z]?\\b|\\bj[0-9]{4}a\\b|\\bjl[0-9]{3}a\\b"), SW, "switch"),
                Rule(re("mobility controller|wireless controller"), AP, "wireless controller"),
            ),
            firmware = listOf(re("revision ([a-z]{2}\\.[0-9]+\\.[0-9]+\\.[0-9]+)"), re("arubaos[^,]*version ([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)")),
            model = re("\\b(J[0-9]{4}A|JL[0-9]{3}A|[0-9]{4}[A-Z]?-[0-9]+G[A-Za-z0-9+-]*|I?AP-[0-9]{3}[A-Z]*)\\b")),
        Sig("ruckus", "Ruckus", "access point", AP, re("ruckus|zonedirector|smartzone"), setOf(25053), re("ruckus"),
            rules = listOf(Rule(re("\\bicx ?[0-9]"), SW, "ICX switch"), Rule(re("zonedirector|smartzone"), AP, "wireless controller")),
            model = re("\\b([RTH][0-9]{3}|ZF[0-9]{4}|ICX ?[0-9]{4}[A-Za-z0-9-]*|ZD ?[0-9]{4})\\b")),
        Sig("cambium", "Cambium", "access point", AP, re("cambium|cnpilot|\\bepmp\\b"), setOf(17713), re("cambium")),
        Sig("aerohive", "Aerohive", "access point", AP, re("aerohive|hiveos|hivemanager"), setOf(26928)),
        Sig("extreme", "Extreme Networks", "switch", SW, re("extreme ?networks|extremexos|\\bexos\\b|\\bvoss\\b|extremeware"), setOf(1916),
            re("extreme networks")),
        Sig("arista", "Arista", "switch", SW, re("arista networks|\\barista\\b"), setOf(30065), re("arista")),
        Sig("allied", "Allied Telesis", "switch", SW, re("allied ?telesis|alliedware"), setOf(207), re("allied telesis")),
        Sig("h3c", "H3C", "switch", SW, re("\\bh3c\\b|comware"), setOf(25506), re("h3c")),
        Sig("ruijie", "Ruijie", "switch", SW, re("ruijie|reyee"), setOf(4881), re("ruijie"),
            rules = listOf(Rule(re("\\brap[0-9]|access point"), AP, "access point"), Rule(re("\\brg-?eg|router|gateway"), RT, "router"))),
        Sig("huawei", "Huawei", "router", RT,
            re("huawei versatile routing platform|\\bvrp \\(r\\)|huawei[^\\n]{0,40}(?:switch|router|firewall|access point|\\busg)|cloudengine|airengine|echolife"),
            setOf(2011),
            rules = listOf(
                Rule(re("\\busg ?[0-9]|eudemon|hisecengine|firewall"), FW, "firewall"),
                Rule(re("\\bap ?[0-9]{4}|airengine|access point"), AP, "access point"),
                Rule(re("\\bs[0-9]{4}|cloudengine|switch"), SW, "switch"),
            )),
        Sig("draytek", "DrayTek", "Vigor router", RT, re("draytek|\\bvigor ?[0-9]|vigorap|vigorswitch"), oui = re("draytek"),
            rules = listOf(Rule(re("vigorap"), AP, "VigorAP access point"), Rule(re("vigorswitch"), SW, "VigorSwitch"))),
        Sig("pfsense", "Netgate", "pfSense firewall", FW, re("pfsense"), os = "pfSense"),
        Sig("opnsense", "OPNsense", "firewall", FW, re("opnsense"), os = "OPNsense"),
        Sig("barracuda", "Barracuda", "firewall", FW, re("barracuda"), oui = re("barracuda")),
        Sig("citrix", "Citrix", "NetScaler Gateway", FW, re("citrix gateway|netscaler|citrix adc|^/vpn/index\\.html|^/logon/logonpoint/"), setOf(5951)),
        Sig("ivanti", "Ivanti", "Connect Secure", FW, re("ivanti|pulse secure|pulse connect secure|^/dana-na/|dana-cached"), setOf(12532)),
        Sig("asus", "ASUS", "router", RT, re("asuswrt|\\b(?:rt|gt|tuf)-(?:ac|ax|be|n)[0-9]+[a-z0-9]*|zenwifi")),
        Sig("linksys", "Linksys", "router", RT, re("linksys|\\bvelop\\b"), setOf(3955), re("cisco-linksys")),
        Sig("avm", "AVM", "FRITZ!Box", RT, re("fritz!box|fritzbox|fritz!os"), os = "FRITZ!OS",
            firmware = listOf(re("fritz!os:? ?([0-9]{2}\\.[0-9]{2})"))),
        Sig("openwrt", "OpenWrt", "router", RT, re("openwrt|\\bluci\\b"), os = "OpenWrt",
            firmware = listOf(re("openwrt ([0-9]{2}\\.[0-9]{2}(?:\\.[0-9]+)?)"))),
        Sig("grandstream", "Grandstream", "GWN access point", AP, re("\\bgwn ?7[0-9]{3}"),
            rules = listOf(Rule(re("gwn ?78"), SW, "GWN switch"), Rule(re("gwn ?70"), RT, "GWN router"))),
        Sig("engenius", "EnGenius", "access point", AP, re("engenius"), oui = re("engenius")),
        Sig("mist", "Juniper Mist", "access point", AP, re("juniper mist"), oui = re("mist systems")),
        Sig("tenda", "Tenda", "router", RT, re("\\btenda\\b|mercusys")),
    )

    private val WEB_KEYS = setOf("title", "server", "realm", "landing", "location")
    private val TLS_KEYS = setOf("subject", "issuer", "org", "issuerOrg")

    /** Text the device shows about itself, with where it came from. */
    private fun sources(h: Host): List<Pair<String, String>> {
        val f = h.facts
        val out = ArrayList<Pair<String, String>>()
        (f["snmp.descr"] ?: h.extra["sysDescr"])?.let { out += "SNMP" to it }
        listOf("ubnt.model", "ubnt.platform", "ubnt.firmware").forEach { k -> f[k]?.let { out += "Ubiquiti discovery" to it } }
        listOf("Manufacturer", "Model", "UPnP type", "UPnP server").forEach { k -> h.extra[k]?.let { out += "UPnP" to it } }
        for ((k, v) in f) {
            val parts = k.split('.')
            if (parts.size != 3) continue
            when {
                parts[0] == "gear" && parts[2] == "portal" -> out += "web page" to v
                parts[0] == "http" && parts[2] in WEB_KEYS -> out += "web page" to v
                parts[0] == "tls" && parts[2] in TLS_KEYS -> out += "TLS certificate" to v
            }
        }
        h.openPorts.forEach { p -> p.banner?.let { out += "banner" to it } }
        return out
    }

    /** Who made it and what it is, or null for anything that is not network gear. */
    fun identify(h: Host): Identity? {
        if (h.isSelf) return null
        val src = sources(h)
        var sig: Sig? = null
        var source = ""
        var weak = false
        search@ for (s in SIGS) for ((label, text) in src) if (s.text.containsMatchIn(text)) {
            sig = s; source = label; break@search
        }
        if (sig == null) {
            val e = Snmp.enterprise(h.facts["snmp.objectId"])
            if (e != null) { sig = SIGS.firstOrNull { e in it.enterprises }; source = "SNMP" }
        }
        if (sig == null) {
            // The gateway's maker "from BSSID" is the Wi-Fi access point's, not necessarily the gateway's own.
            val v = h.vendor?.takeUnless { it.endsWith("(from BSSID)") } ?: return null
            sig = SIGS.firstOrNull { it.oui?.containsMatchIn(v) == true } ?: return null
            source = "MAC maker"; weak = true
        }
        val s: Sig = sig ?: return null
        val own = listOfNotNull(h.facts["ubnt.model"], h.facts["ubnt.platform"], h.extra["Model"])
        val texts = own + src.map { it.second }
        // Smart Install (4786) is a Catalyst switch feature: a Cisco IOS box with it open is a switch.
        val rule = s.rules.firstOrNull { r -> texts.any { r.re.containsMatchIn(it) } }
            ?: s.rules.firstOrNull { s.key == "cisco-ios" && it.kind == SW && 4786 in h.seenPorts }
        val kind = if (rule != null) rule.kind else s.kind
        val model = s.model?.let { m -> texts.firstNotNullOfOrNull { t -> m.find(t)?.groupValues?.get(1)?.trim() } }
            ?: h.facts["ubnt.model"] ?: h.extra["Model"]?.takeIf { source == "UPnP" }
        val fwTexts = listOfNotNull(h.facts["snmp.firmware"], h.facts["ubnt.firmware"], h.facts["ubnt.version"]) + texts
        val firmware = (if (kind == null) controllerVersion(h) else null)
            ?: s.firmware.firstNotNullOfOrNull { r -> fwTexts.firstNotNullOfOrNull { t -> r.find(t)?.groupValues?.get(1) } }
        val os = (rule?.os ?: s.os)?.ifEmpty { null }
        return Identity(s.key, s.vendor, rule?.product ?: s.product, kind, model?.take(40), os, firmware?.take(40), source, weak)
    }

    private fun controllerVersion(h: Host): String? =
        h.facts.entries.firstOrNull { (k, _) -> (k.startsWith("unifi.") || k.startsWith("omada.")) && k.endsWith(".version") }?.value

    /** The kind from clues that name no maker: UPnP device type, SNMP description, layers and switching ports. */
    fun kindHint(h: Host): DeviceType? {
        if (h.extra["UPnP type"]?.contains("WLANAccessPoint", true) == true) return AP
        val descr = (h.facts["snmp.descr"] ?: h.extra["sysDescr"]).orEmpty()
        if (re("\\b(?:access point|wireless ap)\\b").containsMatchIn(descr)) return AP
        if (re("\\bfirewall\\b").containsMatchIn(descr)) return FW
        val layers = h.facts["snmp.services"]?.toIntOrNull()
        val bridge = h.facts["snmp.bridgePorts"]?.toIntOrNull() ?: 0
        if (re("\\bswitch\\b").containsMatchIn(descr) || (bridge >= 8 && layers != null && layers and 2 != 0)) return SW
        if (4786 in h.seenPorts) return SW // Cisco Smart Install
        return null
    }

    /** Ports only network gear listens on: Smart Install, Winbox, RouterOS API, FortiManager, Check Point, VPN portals. */
    private val GEAR_ONLY_PORTS = setOf(264, 541, 830, 1723, 4343, 4444, 4786, 8043, 8291, 8728, 8729, 8843, 8880, 10443, 18264)
    private val MGMT_PORTS = setOf(22, 23, 80, 443, 8080, 8443)

    /** Worth a few extra questions: the gateway, SNMP talkers, known makers and boxes that only offer management ports. */
    fun suspect(h: Host): Boolean {
        if (h.isSelf) return false
        if (h.isGateway || h.extra["SNMP"] != null || identify(h) != null || kindHint(h) != null) return true
        val p = h.seenPorts
        if (p.any { it in GEAR_ONLY_PORTS }) return true
        return h.type in setOf(DeviceType.UNKNOWN, DeviceType.ROUTER, DeviceType.IOT) && p.any { it in MGMT_PORTS }
    }

    private class Portal(val name: String, val path: String, val match: Regex)

    /** VPN and admin portals, by maker. A GET of the login page only. */
    private val PORTALS: Map<String, List<Portal>> = mapOf(
        "fortinet" to listOf(Portal("FortiGate SSL-VPN", "/remote/login", re("fortinet|fgt_lang|sslvpn|ftnt"))),
        "paloalto" to listOf(Portal("GlobalProtect portal", "/global-protect/login.esp", re("globalprotect"))),
        "cisco-asa" to listOf(Portal("Cisco ASA WebVPN", "/+CSCOE+/logon.html", re("webvpn|cscoe|ssl vpn service"))),
        "sophos" to listOf(
            Portal("Sophos user portal", "/userportal/webpages/myaccount/login.jsp", re("sophos|cyberoam|userportal")),
            Portal("Sophos webadmin", "/webconsole/webpages/login.jsp", re("sophos|cyberoam|webconsole")),
        ),
        "sonicwall" to listOf(Portal("SonicWall SSL-VPN", "/sslvpnLogin.html", re("sonicwall|sslvpn"))),
        "citrix" to listOf(Portal("NetScaler Gateway", "/vpn/index.html", re("citrix|netscaler"))),
        "ivanti" to listOf(Portal("Ivanti Connect Secure", "/dana-na/auth/url_default/welcome.cgi", re("ivanti|pulse|dana-na"))),
        "checkpoint" to listOf(Portal("Check Point Mobile Access", "/sslvpn/Login/Login", re("check ?point|sslvpn"))),
    )

    /** The portal names a page or path belongs to, for the advisories. */
    fun portalOf(path: String?): String? = path?.let { p -> PORTALS.values.flatten().firstOrNull { p.startsWith(it.path, true) }?.name }

    private fun isTlsPort(h: Host, p: OpenPort) = ServiceChecks.isTls(p) || h.facts.containsKey("tls.${p.port}.proto") ||
        h.facts.containsKey("tls.${p.port}.subject")

    /** Extra read-only lookups for a device that looks like network gear. */
    suspend fun collect(h: Host, timeoutMs: Int = 1500): Map<String, String> = coroutineScope {
        if (!suspect(h)) return@coroutineScope emptyMap<String, String>()
        val ip = h.ip
        val jobs = ArrayList<Deferred<Map<String, String>>>()
        fun go(block: () -> Map<String, String>) {
            jobs += async(NET) { runCatching(block).getOrDefault(emptyMap()) }
        }
        if (h.extra["SNMP"] != null) go { Snmp.facts(ip) }
        // The engine's sweep may have asked already; what it heard is passed on, since the checks' facts replace the host's.
        val heard = h.facts.filterKeys { it.startsWith("ubnt.") }
        if (heard.isNotEmpty()) go { heard } else go { Ubnt.query(ip)?.facts().orEmpty() }
        val id = identify(h)
        val tlsPorts = h.openPorts.filter { isTlsPort(h, it) }.map { it.port }
        // Only the portals of the maker it looks like; a gateway nobody recognised gets all of them on its first HTTPS ports.
        val portals = when {
            id != null -> PORTALS[id.key].orEmpty()
            h.isGateway -> PORTALS.values.flatten()
            else -> emptyList()
        }
        if (portals.isNotEmpty()) tlsPorts.take(if (id != null) 4 else 2).forEach { port -> go { portal(ip, port, portals, h.facts, timeoutMs) } }
        // UniFi Network and Omada controllers tell their version without a login.
        if (8443 in tlsPorts && (id?.key == "ubiquiti" || h.facts["http.8443.title"]?.contains("UniFi", true) == true)) go { unifi(ip, 8443, timeoutMs) }
        tlsPorts.filter { p -> h.facts["http.$p.title"]?.contains("Omada", true) == true }.forEach { p -> go { omada(ip, p, timeoutMs) } }
        val out = LinkedHashMap<String, String>()
        jobs.awaitAll().forEach { out.putAll(it) }
        out
    }

    private fun portal(ip: String, port: Int, list: List<Portal>, facts: Map<String, String>, timeoutMs: Int): Map<String, String> {
        val landing = facts["http.$port.landing"]
        fun found(p: Portal) = mapOf("gear.$port.portal" to p.name, "gear.$port.path" to p.path)
        list.firstOrNull { landing?.startsWith(it.path, true) == true }?.let { return found(it) }
        var misses = 0
        for (p in list) {
            val r = Checks.request(ip, port, true, "GET", p.path, timeoutMs, 32768)
            if (r == null) { if (++misses >= 2) break; continue }
            if (r.status == 200 && (p.match.containsMatchIn(r.body) || r.headers.any { p.match.containsMatchIn(it.second) })) return found(p)
        }
        return emptyMap()
    }

    private fun unifi(ip: String, port: Int, timeoutMs: Int): Map<String, String> {
        val r = Checks.request(ip, port, true, "GET", "/status", timeoutMs, 8192) ?: return emptyMap()
        if (r.status != 200) return emptyMap()
        val v = runCatching { JSONObject(r.body).optJSONObject("meta")?.optString("server_version") }.getOrNull()
        return if (v.isNullOrBlank()) emptyMap() else mapOf("unifi.$port.version" to v.take(24))
    }

    private fun omada(ip: String, port: Int, timeoutMs: Int): Map<String, String> {
        val r = Checks.request(ip, port, true, "GET", "/api/info", timeoutMs, 8192) ?: return emptyMap()
        if (r.status != 200) return emptyMap()
        val v = runCatching { JSONObject(r.body).optJSONObject("result")?.optString("controllerVer") }.getOrNull()
        return if (v.isNullOrBlank()) emptyMap() else mapOf("omada.$port.version" to v.take(24))
    }

    /** What the device page shows: the device, its model and firmware. Existing details are kept. */
    fun extras(h: Host, g: Identity): Map<String, String> {
        val out = LinkedHashMap(h.extra)
        out[DEVICE] = "${g.name} (${g.source})"
        g.model?.let { if ("Model" !in out) out["Model"] = it }
        g.firmwareLabel?.let { out[FIRMWARE] = it }
        return out
    }

    const val DEVICE = "Device"
    const val FIRMWARE = "Firmware"
    /** On the gateway: ports the network answered for every address. */
    const val INTERCEPTED = "Answered for every address"
}
