package com.infrascan.net

object Classifier {
    fun guess(h: Host): DeviceType {
        if (h.isSelf) return DeviceType.SELF
        if (h.isGateway) return DeviceType.ROUTER
        val p = h.openPorts.map { it.port }.toSet()
        val text = listOfNotNull(h.vendor, h.hostname, h.extra["Model"], h.extra["Manufacturer"],
            h.extra["UPnP type"], h.extra["mDNS"], h.extra["sysDescr"]).joinToString(" ").lowercase()
        fun has(vararg w: String) = w.any { it in text }
        return when {
            has("printer", "_ipp", "_printer", "epson", "brother", "canon", "lexmark", "kyocera", "ricoh") ||
                9100 in p || 515 in p || 631 in p -> DeviceType.PRINTER
            has("camera", "hikvision", "dahua", "axis comm", "reolink", "amcrest", "_rtsp", "ezviz", "imou") ||
                554 in p || 37777 in p -> DeviceType.CAMERA
            has("synology", "qnap", "nas", "western digital", "_afp", "netgear readynas", "truenas") -> DeviceType.NAS
            has("tv", "chromecast", "_googlecast", "roku", "_airplay", "_raop", "mediarenderer", "fire tv", "_amzn",
                "sonos", "bravia", "webos", "tizen", "_androidtvremote") || 8008 in p || 8009 in p -> DeviceType.TV
            has("router", "gateway", "tp-link", "netgear", "ubiquiti", "mikrotik", "linksys", "asus", "d-link",
                "huawei", "zte", "internetgatewaydevice", "openwrt", "access point") && (80 in p || 53 in p || 443 in p) -> DeviceType.ROUTER
            has("iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "xiaomi", "redmi", "oppo", "vivo",
                "realme", "_companion-link", "motorola") || 62078 in p ||
                h.vendor == "Private (randomized MAC)" -> DeviceType.PHONE
            has("espressif", "tuya", "shelly", "sonoff", "_hap", "_homekit", "nest", "ring", "philips lighting",
                "signify", "amazon technologies", "wiz", "broadlink", "particle", "raspberry") || 1883 in p -> DeviceType.IOT
            has("windows", "desktop-", "laptop-", "_workstation", "macbook", "imac", "dell", "lenovo", "hp inc",
                "intel corporate", "micro-star", "gigabyte", "asustek") || 3389 in p || (135 in p && 445 in p) -> DeviceType.COMPUTER
            listOf(22, 3306, 5432, 6379, 27017, 9200, 2375, 8080).count { it in p } >= 2 -> DeviceType.SERVER
            22 in p -> DeviceType.SERVER
            else -> DeviceType.UNKNOWN
        }
    }
}
