# Tenable Nessus: Complete Feature List (Basic → Advanced, Free vs Paid)

A reference guide to every major Tenable Nessus feature, grouped from basic to advanced, showing which edition includes each one.

> **Note:** Tenable changes edition boundaries and pricing fairly often. Features marked *Limited* vary by version. Check them against Tenable's current edition comparison page before you buy.

---

## Table of Contents

1. [Editions Overview](#editions-overview)
2. [Feature Count Summary](#feature-count-summary)
3. [Level 1: Basic Features](#level-1-basic-features)
4. [Level 2: Intermediate Features](#level-2-intermediate-features)
5. [Level 3: Advanced Features](#level-3-advanced-features)
6. [Level 4: Expert-Only Features](#level-4-expert-only-features)
7. [Enterprise-Only Features](#enterprise-only-features-not-in-any-nessus-edition)
8. [Which Edition Should You Choose?](#which-edition-should-you-choose)

**Legend:** ✅ Available · ❌ Not available · ⚠️ Limited / Restricted

---

## Editions Overview

| Edition | Cost | Target Users | Key Limitation |
|---|---|---|---|
| **Nessus Essentials** | **Free** | Students, home labs, learning | **16 IPs** max, no compliance audits, no support |
| **Nessus Professional** | **Paid** (~US$4–5k/year per scanner) | Pentesters, consultants, security teams | Unlimited IPs, single user, no web app or cloud scanning |
| **Nessus Expert** | **Paid** (~US$6–7k/year) | Teams covering web apps, cloud and external attack surface | Everything in Pro plus modern attack-surface features |
| *Tenable Vulnerability Management / Security Center* | Enterprise | Large organisations | Separate products, not Nessus editions |

*Prices are approximate. Check tenable.com for current pricing.*

---

## Feature Count Summary

| Level | Total | Essentials (Free) | Professional | Expert |
|---|:-:|:-:|:-:|:-:|
| Level 1: Basic | 13 | 13 | 13 | 13 |
| Level 2: Intermediate | 14 | 10 (2 limited) | 14 | 14 |
| Level 3: Advanced | 13 | 4 (all limited) | 13 | 13 |
| Level 4: Expert-Only | 5 | 0 | 0 | 5 |
| **Total** | **45** | **27** | **40** | **45** |
| Enterprise-only (Tenable VM / SC) | 6 | 0 | 0 | 0 |

- **Grand total:** 45 Nessus features + 6 enterprise-only = **51**
- **Plugins:** 200,000+ individual vulnerability checks (updated daily)
- **Scan templates:** about 20–25, depending on edition
- These counts cover the main features grouped in this guide. Tenable doesn't publish an official total.

---

## Level 1: Basic Features

| # | Feature | Description | Free | Pro | Expert |
|:-:|---|---|:-:|:-:|:-:|
| 1 | **Host Discovery** | Ping and port sweeps to find live hosts | ✅ | ✅ | ✅ |
| 2 | **Port Scanning** | TCP SYN/connect and UDP scans to find open ports | ✅ | ✅ | ✅ |
| 3 | **Service Detection** | Identifies services on each port (HTTP, SSH, SMB, etc.) | ✅ | ✅ | ✅ |
| 4 | **OS Fingerprinting** | Detects operating system and version | ✅ | ✅ | ✅ |
| 5 | **Basic Network Scan Template** | General-purpose vulnerability scan | ✅ | ✅ | ✅ |
| 6 | **Uncredentialed (Remote) Scanning** | Finds vulnerabilities from outside the host | ✅ | ✅ | ✅ |
| 7 | **CVE Detection** | 200k+ plugins mapped to CVEs | ✅ | ✅ | ✅ |
| 8 | **CVSS v2/v3 Scoring** | Severity ratings: Critical / High / Medium / Low / Info | ✅ | ✅ | ✅ |
| 9 | **Automatic Plugin Updates** | Daily feed of new vulnerability checks | ✅ | ✅ | ✅ |
| 10 | **Web UI** | Browser dashboard (`https://localhost:8834`) | ✅ | ✅ | ✅ |
| 11 | **Scan Scheduling** | Runs scans at set times or intervals | ✅ | ✅ | ✅ |
| 12 | **Export Results** | `.nessus`, CSV, HTML | ✅ | ✅ | ✅ |
| 13 | **Remediation Guidance** | "Solution" and "See Also" for each finding | ✅ | ✅ | ✅ |

---

## Level 2: Intermediate Features

| # | Feature | Description | Free | Pro | Expert |
|:-:|---|---|:-:|:-:|:-:|
| 14 | **Credentialed Scanning** | Logs in via SSH / SMB / WinRM / SNMP for deep, accurate patch checks | ✅ | ✅ | ✅ |
| 15 | **Advanced Scan Template** | Full control over every scan setting | ✅ | ✅ | ✅ |
| 16 | **Web Application Tests Template (basic)** | Simple web vulnerability checks inside a network scan | ✅ | ✅ | ✅ |
| 17 | **Malware Scan** | Detects known malware and backdoors on hosts | ✅ | ✅ | ✅ |
| 18 | **Specific Vulnerability Templates** | Ready templates for Log4Shell, ProxyLogon, PrintNightmare, Ripple20, etc. | ✅ | ✅ | ✅ |
| 19 | **Mobile Device Scan** | Through MDM integration | ❌ | ✅ | ✅ |
| 20 | **Plugin Family Selection** | Turn plugin categories on or off | ✅ | ✅ | ✅ |
| 21 | **Unlimited IP Scanning** | No 16-IP cap | ❌ | ✅ | ✅ |
| 22 | **Customisable Reports** | PDF/HTML, by host or vulnerability, executive summaries, your own branding | ⚠️ | ✅ | ✅ |
| 23 | **Live Results** | Checks old scan data against newly released plugins without rescanning | ❌ | ✅ | ✅ |
| 24 | **Vulnerability Priority Rating (VPR)** | Threat-based risk score (exploit activity, not just CVSS) | ⚠️ | ✅ | ✅ |
| 25 | **Grouping and Filtering** | Groups findings, filters by CVE, exploitability, etc. | ✅ | ✅ | ✅ |
| 26 | **Email Notifications** | Sends results when a scan finishes | ✅ | ✅ | ✅ |
| 27 | **Official Technical Support** | Tenable support | ❌ (community only) | ✅ | ✅ |

---

## Level 3: Advanced Features

| # | Feature | Description | Free | Pro | Expert |
|:-:|---|---|:-:|:-:|:-:|
| 28 | **Policy Compliance Auditing** | Checks configs against CIS Benchmarks, DISA STIG, PCI DSS, HIPAA, NIST (`.audit` files) | ❌ | ✅ | ✅ |
| 29 | **SCAP and OVAL Auditing** | Government-standard compliance scans | ❌ | ✅ | ✅ |
| 30 | **Offline Config Audit** | Audits Cisco / Juniper and other device configs from uploaded files | ❌ | ✅ | ✅ |
| 31 | **PCI Quarterly External Scan Template** | External PCI scan (official ASV submission goes through Tenable VM) | ❌ | ✅ | ✅ |
| 32 | **Audit Cloud Infrastructure** | Config checks for AWS, Azure, GCP, Office 365, Salesforce, Rackspace | ❌ | ✅ | ✅ |
| 33 | **Database Auditing** | Credentialed checks on Oracle, MSSQL, MySQL, PostgreSQL, MongoDB | ⚠️ | ✅ | ✅ |
| 34 | **Patch-Management and PAM Integrations** | CyberArk, HashiCorp Vault, BeyondTrust, Thycotic, SCCM, WSUS, etc. | ❌ | ✅ | ✅ |
| 35 | **Custom Plugins (NASL)** | Write and upload your own checks in Nessus Attack Scripting Language | ❌ | ✅ | ✅ |
| 36 | **Plugin Rules and Snooze** | Change a plugin's severity, hide findings or snooze them for a period | ⚠️ | ✅ | ✅ |
| 37 | **Nessus CLI (`nessuscli`)** | Scanner management, offline updates, user management | ⚠️ Basic | ✅ | ✅ |
| 38 | **REST API** | Automate scans and pull results | ⚠️ | ⚠️ | ⚠️ |
| 39 | **Offline (Air-Gapped) Updates** | Plugin updates without internet access | ❌ | ✅ | ✅ |
| 40 | **Link to Tenable VM / Security Center** | Use Nessus as a managed scanner for the enterprise platform | ❌ | ✅ | ✅ |

> **API note:** Since Nessus 7, the Nessus REST API is restricted in every edition. Full scan automation through the API needs Tenable VM or Security Center.

---

## Level 4: Expert-Only Features

| # | Feature | Description | Free | Pro | Expert |
|:-:|---|---|:-:|:-:|:-:|
| 41 | **Web Application Scanning** | Crawls and tests web apps for OWASP Top 10 issues (XSS, SQLi, misconfigurations) | ❌ | ❌ | ✅ |
| 42 | **External Attack Surface Discovery** | Finds internet-facing assets linked to your domains. Quarterly lookup limits apply. | ❌ | ❌ | ✅ |
| 43 | **Infrastructure as Code (IaC) Scanning** | Scans Terraform, CloudFormation and Kubernetes manifests for misconfigurations | ❌ | ❌ | ✅ |
| 44 | **Cloud Pre-Deployment Checks** | Shift-left cloud security | ❌ | ❌ | ✅ |
| 45 | **Expanded Attack-Surface Templates** | Templates for the domain and web discovery features above | ❌ | ❌ | ✅ |

---

## Enterprise-Only Features (not in any Nessus edition)

These are often mistaken for Nessus features. They come with **Tenable Vulnerability Management** (cloud) or **Tenable Security Center** (on-prem):

| # | Feature | Description |
|:-:|---|---|
| E1 | **Nessus Agents** | Lightweight endpoint agents; they need a manager platform |
| E2 | **Multi-User and RBAC** | Multiple users with role-based access |
| E3 | **Asset Inventory and Trending Dashboards** | Historical tracking, SLA metrics |
| E4 | **Ticketing Integrations** | Jira, ServiceNow, etc. |
| E5 | **Distributed Scanner Management** | Manage many scanners at scale |
| E6 | **Full API Automation** | Unrestricted programmatic control |

---

## Which Edition Should You Choose?

| Use Case | Recommended Edition |
|---|---|
| Learning, home lab, ≤ 16 IPs | **Nessus Essentials (Free)** |
| Professional pentesting / VAPT / compliance (CIS, PCI) | **Nessus Professional** |
| Pentesting plus web apps, external attack surface, IaC | **Nessus Expert** |
| Company-wide continuous vulnerability management | **Tenable VM / Security Center** |

### Free vs Paid at a Glance

| Free (Essentials) gives you | Paid (Pro/Expert) adds |
|---|---|
| Network and vulnerability scanning | Unlimited IPs |
| Credentialed scans | Compliance auditing (CIS, STIG, PCI, HIPAA) |
| CVE / CVSS findings | Live Results |
| Basic reports (HTML/CSV) | Custom branded reports |
| Specific-vulnerability templates | Custom NASL plugins, offline updates |
| Up to 16 IPs | Official support |
| | Web app, external attack surface and IaC scanning (Expert only) |

---

*Last updated: December 2026*
