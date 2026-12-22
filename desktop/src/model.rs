//! Data model shared by the scanner, the report and the web API.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// Weight used for a host's exposure score (mirrors the Android app's hostScore).
    pub fn weight(&self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 0.5,
            Severity::Medium => 2.0,
            Severity::High => 5.0,
            Severity::Critical => 10.0,
        }
    }
}

/// One CVE inside a finding, with its own score and exploit data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CveRef {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kev: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Port {
    pub port: u16,
    #[serde(default)]
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(rename = "pluginId", default)]
    pub plugin_id: String,
    #[serde(default)]
    pub family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    #[serde(default)]
    pub kev: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// false = matched only on a version string that a distro may have back-ported a fix for.
    #[serde(default = "yes")]
    pub confirmed: bool,
    #[serde(rename = "seeAlso", default, skip_serializing_if = "Vec::is_empty")]
    pub see_also: Vec<String>,
    #[serde(rename = "cveDetails", default, skip_serializing_if = "Vec::is_empty")]
    pub cve_details: Vec<CveRef>,
}

fn yes() -> bool {
    true
}

impl Finding {
    /// Stable identity used to group the same issue across hosts.
    pub fn group_key(&self) -> String {
        if self.plugin_id.is_empty() {
            self.title.clone()
        } else {
            self.plugin_id.clone()
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Host {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(rename = "nameSource", skip_serializing_if = "Option::is_none")]
    pub name_source: Option<String>,
    /// Device type as a DeviceType enum name (ROUTER, COMPUTER, PRINTER…) so the web icons match.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "latencyMs", skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(rename = "foundVia", default)]
    pub found_via: String,
    #[serde(rename = "isGateway", default)]
    pub is_gateway: bool,
    #[serde(rename = "isSelf", default)]
    pub is_self: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(rename = "osSource", skip_serializing_if = "Option::is_none")]
    pub os_source: Option<String>,
    #[serde(rename = "openPorts", default)]
    pub open_ports: Vec<Port>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

impl Host {
    pub fn new(ip: &str) -> Host {
        Host {
            ip: ip.to_string(),
            kind: "UNKNOWN".to_string(),
            ..Default::default()
        }
    }

    /// Active findings above INFO decide the worst severity (None = clean).
    pub fn worst(&self) -> Option<Severity> {
        self.findings
            .iter()
            .map(|f| f.severity)
            .filter(|s| *s != Severity::Info)
            .max()
    }

    /// Exposure score: summed severity weights, +5 for a known-exploited (KEV) finding.
    pub fn score(&self) -> f64 {
        self.findings
            .iter()
            .map(|f| f.severity.weight() + if f.kev { 5.0 } else { 0.0 })
            .sum()
    }

    /// Stable key across scans: a real (non-random) MAC, else the IP.
    pub fn key(&self) -> String {
        self.mac.clone().unwrap_or_else(|| self.ip.clone())
    }

    pub fn ip_sort_key(&self) -> u32 {
        let mut n: u32 = 0;
        for part in self.ip.split('.') {
            n = (n << 8) | part.parse::<u32>().unwrap_or(0);
        }
        n
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub subnet: String,
    #[serde(rename = "localIp")]
    pub local_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    pub started: u64,
    pub finished: u64,
    #[serde(rename = "scannedCount")]
    pub scanned_count: usize,
    pub hosts: Vec<Host>,
}
