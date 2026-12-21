package com.infrascan.net

object Classifier {
    fun guess(h: Host): DeviceType {
        if (h.isSelf) return DeviceType.SELF
        val gear = Gear.identify(h)
        if (h.isGateway) return when {
            gear?.kind == DeviceType.FIREWALL -> DeviceType.FIREWALL
            gear?.kind == DeviceType.SWITCH && !gear.weak -> DeviceType.SWITCH
            else -> DeviceType.ROUTER
        }
        if (gear != null && !gear.weak && gear.kind != null) return gear.kind
        val p = h.seenPorts
        val text = listOfNotNull(h.vendor, h.hostname, h.extra["Model"], h.extra["Manufacturer"],
            h.extra["UPnP type"], h.extra["mDNS"], h.extra["WS-Discovery"], h.extra["sysDescr"]).joinToString(" ").lowercase()
        fun has(vararg w: String) = w.any { it in text }
        val serverPorts = listOf(22, 3306, 5432, 6379, 27017, 9200, 2375, 8080).count { it in p }
        return when {
            // Macs offer AirPlay (5000, 7000) and printer sharing (631), which would make them TVs or printers below.
            OsGuess.isMacName(h) -> if (serverPorts >= 2) DeviceType.SERVER else DeviceType.COMPUTER
            // 9100 alone is also Prometheus' node exporter on Linux servers: a box with SSH or Remote Desktop is no printer.
            has("printer", "_ipp", "_printer", "epson", "brother", "canon", "lexmark", "kyocera", "ricoh") ||
                (9100 in p && 22 !in p && 3389 !in p) || 515 in p || 631 in p -> DeviceType.PRINTER
            has("camera", "hikvision", "dahua", "axis comm", "reolink", "amcrest", "_rtsp", "ezviz", "imou") ||
                554 in p || 37777 in p -> DeviceType.CAMERA
            has("synology", "qnap", "nas", "western digital", "_afp", "netgear readynas", "truenas") -> DeviceType.NAS
            has("tv", "chromecast", "_googlecast", "roku", "_airplay", "_raop", "mediarenderer", "fire tv", "_amzn",
                "sonos", "bravia", "webos", "tizen", "_androidtvremote") || 8008 in p || 8009 in p -> DeviceType.TV
            gear?.kind != null -> gear.kind
            Gear.kindHint(h) != null -> Gear.kindHint(h)!!
            has("router", "gateway", "tp-link", "netgear", "ubiquiti", "mikrotik", "linksys", "asus", "d-link",
                "huawei", "zte", "internetgatewaydevice", "openwrt", "access point") && (80 in p || 53 in p || 443 in p) -> DeviceType.ROUTER
            has("iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "xiaomi", "redmi", "oppo", "vivo",
                "realme", "_companion-link", "motorola") || 62078 in p ||
                // Windows laptops randomize their Wi-Fi MAC too; phones do not answer NetBIOS.
                (h.vendor == "Private (randomized MAC)" && h.extra["Workgroup"] == null && h.nameSource != "NetBIOS") -> DeviceType.PHONE
            has("espressif", "tuya", "shelly", "sonoff", "_hap", "_homekit", "nest", "ring", "philips lighting",
                "signify", "amazon technologies", "wiz", "broadlink", "particle", "raspberry") || 1883 in p -> DeviceType.IOT
            has("windows", "desktop-", "laptop-", "_workstation", "macbook", "imac", "dell", "lenovo", "hp inc",
                "intel corporate", "micro-star", "gigabyte", "asustek") || 3389 in p || (135 in p && 445 in p) ||
                (h.extra["Workgroup"] != null && 22 !in p) -> DeviceType.COMPUTER
            serverPorts >= 2 -> DeviceType.SERVER
            22 in p -> DeviceType.SERVER
            else -> DeviceType.UNKNOWN
        }
    }
}
