#!/usr/bin/env python3
"""
Builds app/src/main/assets/vulndb.json, the offline CVE baseline shipped inside the APK.

For every product SherSec recognises in service banners it stores the CVEs whose NVD
applicability data covers that product, with the affected version ranges, CVSS, CISA KEV
status and FIRST EPSS score. The app's "Update rules" button refreshes the same data online
(full, unfiltered) for the products actually seen on your networks.

Sources (public, no account needed):
  NVD CVE API 2.0   https://services.nvd.nist.gov/rest/json/cves/2.0
  CISA KEV catalog  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  FIRST EPSS API    https://api.first.org/data/v1/epss

Usage:
  python tools/build_vulndb.py [--cache DIR] [--api-key NVD_KEY] [--out PATH]

Without an NVD API key the API allows 5 requests per 30 seconds, so a build takes a few minutes.
"""
import argparse
import datetime
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "SherSec-vulndb-builder/1.0"

# Must match Products.kt: "part:vendor:product" -> display name.
PRODUCTS = {
    "a:openbsd:openssh": "OpenSSH",
    "a:dropbear_ssh_project:dropbear_ssh": "Dropbear SSH",
    "a:apache:http_server": "Apache httpd",
    "a:f5:nginx": "nginx",
    "a:microsoft:internet_information_services": "Microsoft IIS",
    "a:lighttpd:lighttpd": "lighttpd",
    "a:vsftpd_project:vsftpd": "vsftpd",
    "a:proftpd:proftpd": "ProFTPD",
    "a:filezilla-project:filezilla_server": "FileZilla Server",
    "a:exim:exim": "Exim",
    "a:mariadb:mariadb": "MariaDB",
    "a:oracle:mysql": "MySQL",
    "a:php:php": "PHP",
    "a:openssl:openssl": "OpenSSL",
    "a:miniupnp_project:miniupnpd": "MiniUPnPd",
    "a:squid-cache:squid": "Squid",
    "a:eclipse:jetty": "Eclipse Jetty",
    "a:apache:tomcat": "Apache Tomcat",
    "a:palletsprojects:werkzeug": "Werkzeug",
    "a:allegrosoft:rompager": "RomPager",
    "a:embedthis:goahead": "GoAhead",
    "a:elastic:elasticsearch": "Elasticsearch",
    "a:memcached:memcached": "memcached",
    "a:redis:redis": "Redis",
    "o:mikrotik:routeros": "MikroTik RouterOS",
}

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"


def get(url, headers=None, tries=6):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 500, 502, 503, 504) and i < tries - 1:
                wait = 35 if e.code in (403, 429) else 10 * (i + 1)
                print(f"  HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            if i < tries - 1:
                print(f"  {e}, retrying", file=sys.stderr)
                time.sleep(10 * (i + 1))
                continue
            raise


def nvd_product(vp, cache, api_key):
    """All CVE records whose configurations mention the product (any version)."""
    out = []
    start = 0
    while True:
        fn = os.path.join(cache, f"nvd_{vp.replace(':', '_')}_{start}.json")
        if os.path.exists(fn):
            with open(fn, encoding="utf-8") as f:
                page = json.load(f)
        else:
            q = urllib.parse.urlencode({
                "virtualMatchString": f"cpe:2.3:{vp}",
                "resultsPerPage": 2000,
                "startIndex": start,
            }) + "&noRejected"
            raw = get(f"{NVD}?{q}", {"apiKey": api_key} if api_key else None)
            page = json.loads(raw.decode("utf-8"))
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(page, f)
            time.sleep(0.8 if api_key else 6.5)
        out += [v["cve"] for v in page.get("vulnerabilities", [])]
        start += page.get("resultsPerPage", 0)
        if start >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            return out


def cvss(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        lst = m.get(key) or []
        if not lst:
            continue
        lst = sorted(lst, key=lambda x: 0 if x.get("type") == "Primary" else 1)
        d = lst[0]["cvssData"]
        vec = d.get("vectorString", "")
        if key == "cvssMetricV2" and not vec.startswith("CVSS"):
            vec = "CVSS:2.0/" + vec
        return float(d["baseScore"]), vec
    return None, None


def summary(cve, n=160):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            s = " ".join(d["value"].split())
            return s if len(s) <= n else s[: n - 1].rstrip() + "…"
    return ""


def refs(cve, n=1):
    good, rest = [], []
    for r in cve.get("references", []):
        tags = set(r.get("tags") or [])
        if "Exploit" in tags:
            continue  # advisories and patches only
        (good if tags & {"Vendor Advisory", "Patch", "Release Notes", "Mitigation"} else rest).append(r["url"])
    seen, outl = set(), []
    for u in good + rest:
        if u not in seen:
            seen.add(u)
            outl.append(u)
        if len(outl) == n:
            break
    return outl


def version_of(criteria):
    """cpe:2.3:part:vendor:product:version:update:... -> version string, or None for '*' / '-'."""
    p = criteria.split(":")
    ver, upd = p[5], p[6]
    if ver in ("*", "-", ""):
        return None
    ver = ver.replace("\\", "")
    if upd not in ("*", "-", ""):
        upd = upd.replace("\\", "")
        ver = ver + upd if upd.startswith("p") and upd[1:].isdigit() else f"{ver}-{upd}"
    return ver


def ranges_for(cve, vp):
    """[si, se, ei, ee, eq] tuples for the product. Open-ended 'all versions' entries are skipped."""
    found = []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                c = m["criteria"]
                if not c.startswith(f"cpe:2.3:{vp}:"):
                    continue
                si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                eq = version_of(c)
                if eq and not any((si, se, ei, ee)):
                    r = [None, None, None, None, eq]
                elif any((si, se, ei, ee)):
                    r = [si, se, ei, ee, None]
                else:
                    continue
                if r not in found:
                    found.append(r)
    return found


def trim(lst):
    while lst and lst[-1] is None:
        lst = lst[:-1]
    return lst


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--cache", default=os.path.join(here, ".cache"))
    ap.add_argument("--api-key", default=os.environ.get("NVD_API_KEY"))
    ap.add_argument("--out", default=os.path.join(here, "..", "app", "src", "main", "assets", "vulndb.json"))
    ap.add_argument("--min-cvss", type=float, default=7.0, help="keep network CVEs at or above this score")
    ap.add_argument("--min-epss", type=float, default=0.05, help="also keep CVEs at or above this EPSS")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)

    print("CISA KEV…")
    kev_raw = json.loads(get(KEV).decode("utf-8"))
    kev = {v["cveID"]: [v.get("dateAdded", ""), 1 if v.get("knownRansomwareCampaignUse") == "Known" else 0]
           for v in kev_raw["vulnerabilities"]}
    print(f"  {len(kev)} entries, catalog {kev_raw.get('catalogVersion')}")

    records = {}
    product_ranges = {}
    for vp, name in PRODUCTS.items():
        print(f"NVD {vp}…", flush=True)
        cves = nvd_product(vp, a.cache, a.api_key)
        rs = []
        for c in cves:
            r = ranges_for(c, vp)
            if not r:
                continue
            records[c["id"]] = c
            rs += [[c["id"]] + x for x in r]
        product_ranges[vp] = rs
        print(f"  {len(cves)} CVEs, {len(rs)} ranges")

    print(f"EPSS for {len(records)} CVEs…")
    epss = {}
    ids = sorted(records)
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        q = urllib.parse.urlencode({"cve": ",".join(chunk), "limit": 100})
        d = json.loads(get(f"{EPSS}?{q}").decode("utf-8"))
        for row in d.get("data", []):
            epss[row["cve"]] = round(float(row["epss"]), 5)
        time.sleep(0.3)
    epss_date = d.get("data", [{}])[0].get("date") if ids else None

    keep = set()
    for cid, c in records.items():
        score, vec = cvss(c)
        net = vec is not None and "AV:N" in vec
        if cid in kev or c.get("cisaExploitAdd"):
            keep.add(cid)
        elif score is not None and net and score >= a.min_cvss:
            keep.add(cid)
        elif epss.get(cid, 0) >= a.min_epss:
            keep.add(cid)

    out_cves = {}
    for cid in sorted(keep):  # [cvss, vector, summary, published, [advisory url]]
        c = records[cid]
        score, vec = cvss(c)
        out_cves[cid] = trim([score, (vec or "").replace("CVSS:3.1/", "3.1/").replace("CVSS:3.0/", "3.0/")
                              .replace("CVSS:4.0/", "4.0/").replace("CVSS:2.0/", "2.0/") or None,
                              summary(c), c.get("published", "")[:10], refs(c) or None])
    # Bound ranges stay tuples [cve, si, se, ei, ee]; exact versions (NVD lists each affected
    # release separately) collapse to one space-separated string per CVE.
    products = {}
    for vp, rs in product_ranges.items():
        bound, exact = [], {}
        for r in rs:
            if r[0] not in keep:
                continue
            if r[5] is not None:
                exact.setdefault(r[0], []).append(r[5])
            else:
                bound.append(trim(r[:5]))
        products[vp.split(":", 1)[1]] = {
            "name": PRODUCTS[vp], "part": vp[0], "ranges": bound,
            "exact": {k: " ".join(dict.fromkeys(v)) for k, v in exact.items()},
        }

    db = {
        "format": 1,
        "version": datetime.date.today().isoformat(),
        "built": int(time.time() * 1000),
        "kevVersion": kev_raw.get("catalogVersion"),
        "epssDate": epss_date,
        "filter": f"KEV, or network CVSS>={a.min_cvss}, or EPSS>={a.min_epss}",
        "products": products,
        "cves": out_cves,
        "kev": kev,
        "epss": {k: v for k, v in epss.items() if k in keep},
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"), ensure_ascii=False)
    print(f"Wrote {a.out}: {len(out_cves)} CVEs kept of {len(records)}, "
          f"{sum(len(p['ranges']) for p in products.values())} ranges, "
          f"{sum(len(v.split()) for p in products.values() for v in p['exact'].values())} exact versions, "
          f"{os.path.getsize(a.out) // 1024} KB")


if __name__ == "__main__":
    main()
