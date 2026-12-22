//! Map a host's open ports, banners and vendor to a DeviceType enum name that matches the Android
//! app, so the web panel shows the right icon and label. Deliberately simple — the phone's classifier
//! is richer; this is a reasonable best guess from what a connect scan can see.

use crate::model::Host;

/// (label, plural) for a DeviceType name — mirrors DeviceType in the Android app's Models.kt.
pub fn type_meta(name: &str) -> (&'static str, &'static str) {
    match name {
        "ROUTER" => ("Router / Gateway", "Routers"),
        "FIREWALL" => ("Firewall / VPN", "Firewalls"),
        "SWITCH" => ("Switch", "Switches"),
        "ACCESS_POINT" => ("Access point", "Access points"),
        "SELF" => ("This device", "This device"),
        "PHONE" => ("Phone / Tablet", "Phones"),
        "COMPUTER" => ("Computer", "Computers"),
        "SERVER" => ("Server", "Servers"),
        "PRINTER" => ("Printer", "Printers"),
        "TV" => ("TV / Media", "TV & media"),
        "CAMERA" => ("Camera", "Cameras"),
        "IOT" => ("IoT device", "IoT"),
        "NAS" => ("NAS / Storage", "Storage"),
        _ => ("Unidentified", "Other"),
    }
}

/// The filter group for a type (the scanning host counts as a phone, like the app's SELF→PHONE).
pub fn group_of(name: &str) -> &'static str {
    match name {
        "SELF" => "PHONE",
        "ROUTER" => "ROUTER",
        "FIREWALL" => "FIREWALL",
        "SWITCH" => "SWITCH",
        "ACCESS_POINT" => "ACCESS_POINT",
        "PHONE" => "PHONE",
        "COMPUTER" => "COMPUTER",
        "SERVER" => "SERVER",
        "PRINTER" => "PRINTER",
        "TV" => "TV",
        "CAMERA" => "CAMERA",
        "IOT" => "IOT",
        "NAS" => "NAS",
        _ => "UNKNOWN",
    }
}

fn vendor_hint(v: &str) -> Option<&'static str> {
    let v = v.to_ascii_lowercase();
    let has = |needle: &str| v.contains(needle);
    if has("hikvision") || has("dahua") || has("axis communications") || has("uniview") || has("reolink") {
        Some("CAMERA")
    } else if has("synology") || has("qnap") || has("western digital") || has("drobo") {
        Some("NAS")
    } else if has("mikrotik") || has("tp-link") || has("netgear") || has("d-link") || has("zyxel") || has("asustek") || has("draytek") {
        Some("ROUTER")
    } else if has("ubiquiti") || has("aruba") || has("ruckus") || has("cambium") || has("engenius") {
        Some("ACCESS_POINT")
    } else if has("fortinet") || has("palo alto") || has("sonicwall") || has("watchguard") || has("sophos") {
        Some("FIREWALL")
    } else if has("cisco systems") || has("arista") || has("juniper") || has("extreme") {
        Some("SWITCH")
    } else if has("hewlett") || has("brother") || has("canon") || has("epson") || has("lexmark") || has("kyocera") || has("ricoh") {
        Some("PRINTER")
    } else if has("espressif") || has("tuya") || has("sonos") || has("philips") || has("nest") || has("shelly") || has("tasmota") {
        Some("IOT")
    } else if has("lg electronics") || has("vizio") || has("roku") || has("amazon technologies") {
        Some("TV")
    } else if has("apple") || has("samsung electronics") || has("xiaomi") || has("oneplus") || has("google") || has("huawei") {
        Some("PHONE")
    } else {
        None
    }
}

/// Decide the device type. Ports win when they are decisive; otherwise the vendor hints.
pub fn device_type(h: &Host) -> String {
    if h.is_self {
        return "SELF".to_string();
    }
    let ports: std::collections::HashSet<u16> = h.open_ports.iter().map(|p| p.port).collect();
    let has = |p: u16| ports.contains(&p);
    let any = |ps: &[u16]| ps.iter().any(|p| ports.contains(p));

    // Printers announce JetDirect / LPD / IPP.
    if any(&[9100, 515, 631]) && !has(445) {
        return "PRINTER".to_string();
    }
    // Cameras: RTSP, or ONVIF-ish, often with a vendor hint.
    if has(554) || has(8554) {
        return "CAMERA".to_string();
    }
    // Network gear management ports.
    if has(8291) || has(8728) {
        return "ROUTER".to_string(); // MikroTik Winbox / API
    }
    if has(4786) {
        return "SWITCH".to_string(); // Cisco Smart Install
    }
    // NAS: AFP/NFS or Synology/QNAP web ports with SMB.
    if (has(548) || has(2049)) && has(445) {
        return "NAS".to_string();
    }
    // Windows workstation: SMB + RDP / WSD and not clearly a server.
    if has(445) && (has(3389) || has(5357) || has(135)) && !has(80) {
        return "COMPUTER".to_string();
    }
    // Vendor hint, when ports are not decisive.
    if let Some(v) = h.vendor.as_deref().and_then(vendor_hint) {
        // A vendor "ROUTER" that is the gateway stays a router; otherwise trust the hint.
        return v.to_string();
    }
    if h.is_gateway {
        return "ROUTER".to_string();
    }
    // A host serving SSH plus a web/database service looks like a server.
    if has(22) && any(&[80, 443, 3306, 5432, 6379, 8080, 9200]) {
        return "SERVER".to_string();
    }
    if has(445) || has(139) {
        return "COMPUTER".to_string();
    }
    if any(&[8008, 8009, 32400]) {
        return "TV".to_string();
    }
    if has(22) {
        return "SERVER".to_string();
    }
    if any(&[80, 443, 8080, 8443]) {
        return "IOT".to_string();
    }
    "UNKNOWN".to_string()
}
