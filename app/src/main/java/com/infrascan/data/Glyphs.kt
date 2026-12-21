package com.infrascan.data

import com.infrascan.net.DeviceType

/**
 * Line icons drawn on a 24x24 grid as SVG path data, stroked at 1.8 with round caps.
 * One source for the app (Compose), the map canvas, PDF/HTML reports and the web panel.
 */
object Glyphs {
    // ---------------------------------------------------------------- devices
    const val PHONE = "M8 2.5h8a1.75 1.75 0 0 1 1.75 1.75v15.5a1.75 1.75 0 0 1-1.75 1.75H8a1.75 1.75 0 0 1-1.75-1.75V4.25A1.75 1.75 0 0 1 8 2.5Z M10.5 18.25h3"
    const val SELF = "$PHONE M12 8.25a2.25 2.25 0 1 1 0 4.5a2.25 2.25 0 1 1 0-4.5Z"
    const val COMPUTER = "M5.5 4.5h13a1 1 0 0 1 1 1v10h-15v-10a1 1 0 0 1 1-1Z M4.5 15.5h15l2 3.5h-19z"
    const val SERVER = "M4.5 3.5h15a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Z " +
        "M4.5 13.5h15a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Z M7.5 7h.01 M7.5 17h.01 M11 7h6 M11 17h6"
    const val ROUTER = "M4.5 13h15a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5v-4A1.5 1.5 0 0 1 4.5 13Z " +
        "M7 16.5h.01 M10.5 16.5h.01 M14 16.5h3 M8 13l-2.5-8 M16 13l2.5-8"
    const val PRINTER = "M7 8.5V3.5h10v5 M7 17H5a1.5 1.5 0 0 1-1.5-1.5V10A1.5 1.5 0 0 1 5 8.5h14a1.5 1.5 0 0 1 1.5 1.5v5.5A1.5 1.5 0 0 1 19 17h-2 M7 13.5h10V21H7z"
    const val TV = "M4 4.5h16a1.5 1.5 0 0 1 1.5 1.5v10a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 16V6A1.5 1.5 0 0 1 4 4.5Z M8 21h8 M12 17.5V21"
    const val CAMERA = "M3 7.5l13-3.2 1.8 6.4-13 3.2z M17.3 8.2l3.7-1.3v5l-2.9 1 M8.5 12.8l.9 4.2H4.5 M4.5 15v5"
    const val IOT = "M7.5 7.5h9v9h-9z M10 3.5v4 M14 3.5v4 M10 16.5v4 M14 16.5v4 M3.5 10h4 M3.5 14h4 M16.5 10h4 M16.5 14h4"
    const val NAS = "M6 2.5h12a1 1 0 0 1 1 1v17a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-17a1 1 0 0 1 1-1Z M8.5 6.5h7 M8.5 10h7 M8.5 13.5h7 M12 18h.01"
    /** A brick wall. */
    const val FIREWALL = "M3.5 5h17v14h-17z M3.5 9.7h17 M3.5 14.3h17 M9 5v4.7 M15 5v4.7 M6.2 9.7v4.6 M12 9.7v4.6 M17.8 9.7v4.6 M9 14.3V19 M15 14.3V19"
    /** A box of ports between two crossing arrows, the usual switch symbol. */
    const val SWITCH = "M3.5 9h17a1.5 1.5 0 0 1 1.5 1.5v3a1.5 1.5 0 0 1-1.5 1.5h-17A1.5 1.5 0 0 1 2 13.5v-3A1.5 1.5 0 0 1 3.5 9Z " +
        "M6 12h.01 M9 12h.01 M12 12h.01 M15 12h3 M7 5h10 M14.5 3l2.5 2-2.5 2 M17 19H7 M9.5 17L7 19l2.5 2"
    /** A ceiling puck sending radio waves. */
    const val ACCESS_POINT = "M4.5 15.5h15a1.5 1.5 0 0 1 1.5 1.5v1.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5V17a1.5 1.5 0 0 1 1.5-1.5Z " +
        "M7 17.75h.01 M9 12.5a4.2 4.2 0 0 1 6 0 M6 9.3a8.5 8.5 0 0 1 12 0 M3.2 6.2a12.5 12.5 0 0 1 17.6 0"
    const val UNKNOWN = "M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18Z M9.6 9.4a2.5 2.5 0 0 1 4.85.85c0 1.65-2.45 2.2-2.45 3.75 M12 17h.01"

    // ---------------------------------------------------------------- interface
    const val MENU = "M4 6.5h16 M4 12h16 M4 17.5h16"
    const val SCAN = "M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18Z M12 7.5a4.5 4.5 0 1 1 0 9a4.5 4.5 0 1 1 0-9Z M12 12l5.5-5.5"
    const val MAP = "M6 4a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M18 4a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M12 16a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M8 6h8 M7 7.8l4 8.4 M17 7.8l-4 8.4"
    const val SHIELD = "M12 2.8l7.5 3v6.2c0 4.5-3.1 7.9-7.5 9.4-4.4-1.5-7.5-4.9-7.5-9.4V5.8z M12 8v4.5 M12 16h.01"
    const val SHIELD_OK = "M12 2.8l7.5 3v6.2c0 4.5-3.1 7.9-7.5 9.4-4.4-1.5-7.5-4.9-7.5-9.4V5.8z M8.5 12l2.5 2.5 4.5-5"
    const val TERMINAL = "M4 4.5h16a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-13a1 1 0 0 1 1-1Z M7 9.5l3 2.5-3 2.5 M12.5 15h4.5"
    const val CLOCK = "M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18Z M12 7v5l3.5 2"
    const val SLIDERS = "M4 6.5h9 M17 6.5h3 M15 4.5v4 M4 12h3 M11 12h9 M9 10v4 M4 17.5h11 M19 17.5h1 M17 15.5v4"
    const val GEAR = "M10.5 5.2L10.7 2.7A9.4 9.4 0 0 1 13.3 2.7L13.5 5.2A7 7 0 0 1 15.8 6.1L17.7 4.5A9.4 9.4 0 0 1 19.5 6.3L17.9 8.2A7 7 0 0 1 18.8 10.5L21.3 10.7A9.4 9.4 0 0 1 21.3 13.3L18.8 13.5A7 7 0 0 1 17.9 15.8L19.5 17.7A9.4 9.4 0 0 1 17.7 19.5L15.8 17.9A7 7 0 0 1 13.5 18.8L13.3 21.3A9.4 9.4 0 0 1 10.7 21.3L10.5 18.8" +
        "A7 7 0 0 1 8.2 17.9L6.3 19.5A9.4 9.4 0 0 1 4.5 17.7L6.1 15.8A7 7 0 0 1 5.2 13.5L2.7 13.3A9.4 9.4 0 0 1 2.7 10.7L5.2 10.5A7 7 0 0 1 6.1 8.2L4.5 6.3A9.4 9.4 0 0 1 6.3 4.5L8.2 6.1A7 7 0 0 1 10.5 5.2Z" +
        " M12 9.1a2.9 2.9 0 1 1 0 5.8a2.9 2.9 0 1 1 0-5.8Z"
    const val LAYERS = "M12 3l9 4.6-9 4.6-9-4.6z M3.2 12.2l8.8 4.5 8.8-4.5 M3.2 16.5l8.8 4.5 8.8-4.5"
    const val GLOBE = "M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18Z M3 12h18 M12 3c2.6 2.7 3.9 5.7 3.9 9s-1.3 6.3-3.9 9c-2.6-2.7-3.9-5.7-3.9-9S9.4 5.7 12 3Z"
    const val LENS = "M10.5 3.5a7 7 0 1 1 0 14a7 7 0 1 1 0-14Z M15.5 15.5l5 5"
    const val PALETTE = "M12 3a9 9 0 0 0 0 18c1.1 0 1.8-.8 1.8-1.7 0-1.4-1.3-1.7-1.3-2.9 0-1 .8-1.7 1.8-1.7h2.3a3.6 3.6 0 0 0 3.6-3.6C20.2 6.6 16.5 3 12 3Z M7.5 11.5h.01 M9.5 7.5h.01 M14.5 7.5h.01"
    const val SHARE = "M18 3.5a2.5 2.5 0 1 1 0 5a2.5 2.5 0 1 1 0-5Z M6 9.5a2.5 2.5 0 1 1 0 5a2.5 2.5 0 1 1 0-5Z M18 15.5a2.5 2.5 0 1 1 0 5a2.5 2.5 0 1 1 0-5Z M8.2 10.9l7.6-4.3 M8.2 13.1l7.6 4.3"
    const val COPY = "M9 8.5h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1Z M5 15.5h-.5a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1V5"
    const val DOWNLOAD = "M12 3.5v12 M7 10.5l5 5 5-5 M4.5 20.5h15"
    const val PLAY = "M7 4.5l12 7.5-12 7.5z"
    const val STOP = "M6.5 6.5h11v11h-11z"
    const val CLOSE = "M6 6l12 12 M18 6L6 18"
    const val FILTER = "M3.5 5h17l-6.5 8v5.5l-4 2V13z"
    const val SORT = "M7 4v16 M3.5 16.5L7 20l3.5-3.5 M17 20V4 M13.5 7.5L17 4l3.5 3.5"
    const val CHECK = "M4.5 12.5l5 5 10-11"
    const val WARN = "M12 3.5l9.5 16.5h-19z M12 9.5v4.5 M12 17h.01"
    const val LOCK = "M6.5 10.5h11a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1Z M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3"
    const val WIFI = "M2.5 9a14 14 0 0 1 19 0 M5.5 12.5a9.5 9.5 0 0 1 13 0 M8.5 16a5 5 0 0 1 7 0 M12 19.5h.01"
    const val TARGET = "M12 4a8 8 0 1 1 0 16a8 8 0 1 1 0-16Z M12 1.5v5 M12 17.5v5 M1.5 12h5 M17.5 12h5"
    const val TRASH = "M4 6.5h16 M9 6.5V4h6v2.5 M6.5 6.5l1 14h9l1-14 M10 10.5v6 M14 10.5v6"
    const val COMPARE = "M4 8h14 M14.5 4.5L18 8l-3.5 3.5 M20 16H6 M9.5 12.5L6 16l3.5 3.5"
    const val DOC = "M6 2.5h8.5l4 4V21H6z M14.5 2.5v4h4 M9 11h6 M9 14.5h6 M9 18h4"
    const val CHEVRON_DOWN = "M6 9l6 6 6-6"
    const val CHEVRON_RIGHT = "M9 6l6 6-6 6"
    const val BACK = "M15 5l-7 7 7 7"
    const val PLUS = "M12 5v14 M5 12h14"

    // ---------------------------------------------------------------- tools
    const val PULSE = "M3 12h4l2-5 3 10 2.5-7 1.5 2H21"
    const val ROUTE = "M5 15a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M19 5a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M5 15V9.5a3 3 0 0 1 3-3h9"
    const val GRID = "M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z"
    const val FLAG = "M5 21V4 M5 4.5h11l-2 3.5 2 3.5H5"
    const val BROWSER = "M3.5 4.5h17a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-17a1 1 0 0 1-1-1v-13a1 1 0 0 1 1-1Z M2.5 9h19 M6 6.8h.01 M8.5 6.8h.01"
    const val SWAP = COMPARE
    const val CARD = "M3.5 5.5h17a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1h-17a1 1 0 0 1-1-1v-11a1 1 0 0 1 1-1Z M8.5 9a2 2 0 1 1 0 4a2 2 0 1 1 0-4Z M5.5 16c.6-1.4 1.7-2 3-2s2.4.6 3 2 M14 10h4.5 M14 13.5h3"
    const val POWER = "M12 3v8 M6.8 6.2a7.5 7.5 0 1 0 10.4 0"
    const val SUBNET = "M4 4h6v6H4z M14 14h6v6h-6z M7 10v4a3 3 0 0 0 3 3h4"
    const val TAG = "M3.5 12l8.5-8.5h8.5v8.5L12 20.5z M16.5 7.5h.01"

    fun device(t: DeviceType): String = when (t) {
        DeviceType.ROUTER -> ROUTER
        DeviceType.FIREWALL -> FIREWALL
        DeviceType.SWITCH -> SWITCH
        DeviceType.ACCESS_POINT -> ACCESS_POINT
        DeviceType.SELF -> SELF
        DeviceType.PHONE -> PHONE
        DeviceType.COMPUTER -> COMPUTER
        DeviceType.SERVER -> SERVER
        DeviceType.PRINTER -> PRINTER
        DeviceType.TV -> TV
        DeviceType.CAMERA -> CAMERA
        DeviceType.IOT -> IOT
        DeviceType.NAS -> NAS
        DeviceType.UNKNOWN -> UNKNOWN
    }

    /** Icon of a scan type, by its template id. */
    fun template(id: String): String = when (id) {
        "all" -> LAYERS
        "discovery" -> SCAN
        "basic" -> TARGET
        "advanced" -> SLIDERS
        "full" -> SHIELD_OK
        "x-kev" -> WARN
        "x-smb" -> COMPUTER
        "x-db" -> SERVER
        "x-iot" -> CAMERA
        "x-tls" -> LOCK
        "x-web" -> BROWSER
        "x-gear" -> FIREWALL
        "x-remote", "x-regresshion" -> TERMINAL
        else -> SCAN
    }

    /** Inline SVG for HTML reports. */
    fun svg(d: String, size: Int = 16, color: String = "currentColor") =
        "<svg width=\"$size\" height=\"$size\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"$color\" stroke-width=\"1.8\" " +
            "stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"$d\"/></svg>"
}
