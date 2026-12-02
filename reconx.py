#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
reconx.py — passive attack-surface recon + vulnerability-candidate discovery.

Reproduces a Foxrco-style recon report (subdomains, DNS, live HTTP hosts, tech
fingerprints, Shodan-style port observations, interesting URLs, wordlists) and
adds what those reports lack:

  * vuln-candidate tagging — URLs whose parameters look like SQLi / IDOR /
    open-redirect / LFI / SSRF candidates (name + value heuristics)
  * FUZZ templates — parameter values replaced with FUZZ for ffuf/Intruder
  * version-aware CVE matching (higher confidence) plus a clearly-labelled
    "fingerprint match" tier that mirrors the source report's table
  * CNAME + HTTP-fingerprint subdomain-takeover candidate detection
  * machine-readable JSON export next to the HTML report

100% Python standard library. No third-party installs.

Usage:
    python reconx.py example.com
    python reconx.py example.com --out reports --threads 25 --timeout 12
    python reconx.py example.com --quick            # caps everything (fast test)
    python reconx.py example.com --no-screens       # skip screenshots
    python reconx.py example.com --no-probe         # enum + DNS only
    python reconx.py example.com --no-geo --no-blacklist --no-buckets --no-dnsrecords

Enrichment (SpiderFoot-style, all free / no API keys):
    urlscan.io + Robtex PDNS (+ crt.sh/Wayback/HackerTarget/RapidDNS/OTX)
    DNS records (A/AAAA/MX/NS/TXT/SOA/DMARC/DKIM) + AXFR zone-transfer attempt
    RDAP/WHOIS (registrar, expiry + warning) · IP geo/ASN (ip-api batch)
    S3/GCS/Azure/DO bucket finder · DNSBL + abuse.ch URLhaus blacklists
    email / social / analytics-ID extraction + PDF metadata from crawled pages

Outputs (in --out dir, default ./reconx_reports):
    reconx-<domain>-<scanid>.html   single-file report (screenshots embedded)
    reconx-<domain>-<scanid>.json   full machine-readable results
    reconx-<domain>-<scanid>-paths.txt / -params.txt   wordlists
    screenshots/*.png               PNG per live endpoint + gallery in report

Passive/light-touch only (DNS + ordinary GETs of public pages).
NO exploitation is performed. Respect law, scope and authorization.
"""

import argparse
import base64
import concurrent.futures as cf
import datetime
import html as html_mod
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

# ---------------------------------------------------------------------------
# config / http
# ---------------------------------------------------------------------------

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 reconx/1.0")

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


OPENER_NOFOLLOW = urllib.request.build_opener(
    _NoRedirect(), urllib.request.HTTPSHandler(context=SSL_CTX))
OPENER_FOLLOW = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=SSL_CTX))


def http_get(url, timeout=12, opener=None, retries=1):
    """GET. Returns dict(status, headers(lower-key dict), body(bytes), final_url, error)."""
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    op = opener or OPENER_FOLLOW
    last = None
    for attempt in range(retries + 1):
        try:
            with op.open(req, timeout=timeout) as r:
                return {"status": r.status,
                        "headers": {k.lower(): v for k, v in r.headers.items()},
                        "body": r.read(300_000), "final_url": r.geturl(), "error": None}
        except urllib.error.HTTPError as e:
            try:
                body = e.read(300_000)
            except Exception:
                body = b""
            return {"status": e.code,
                    "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                    "body": body, "final_url": url, "error": None}
        except Exception as e:
            last = e
            if attempt < retries:
                time.sleep(min(8, 2 ** attempt))  # exponential backoff: 1s, 2s, 4s...
    return {"status": 0, "headers": {}, "body": b"", "final_url": url,
            "error": str(last)}


def http_post(url, data, timeout=20, retries=1, json_body=False):
    """POST. data: dict (form-encoded, or JSON when json_body=True)."""
    if json_body:
        body = json.dumps(data).encode()
        headers = {"User-Agent": UA, "Content-Type": "application/json",
                   "Accept": "application/json"}
    else:
        body = urllib.parse.urlencode(data).encode()
        headers = {"User-Agent": UA,
                   "Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json"}
    req = urllib.request.Request(url, data=body, headers=headers)
    last = None
    for attempt in range(retries + 1):
        try:
            with OPENER_FOLLOW.open(req, timeout=timeout) as r:
                return {"status": r.status, "body": r.read(500_000), "error": None}
        except urllib.error.HTTPError as e:
            try:
                return {"status": e.code, "body": e.read(500_000), "error": None}
            except Exception:
                return {"status": e.code, "body": b"", "error": None}
        except Exception as e:
            last = e
            if attempt < retries:
                time.sleep(1.5)
    return {"status": 0, "body": b"", "error": str(last)}


def status_label(code):
    labels = {200: "Successful:OK", 201: "Successful:Created", 204: "Successful:No-Content",
              301: "Redirection:Moved-Permanently", 302: "Redirection:Found:Residing",
              303: "Redirection:See-Other", 307: "Redirection:Temporary-Redirect",
              308: "Redirection:Permanent-Redirect", 400: "ClientError:Bad-Request",
              401: "ClientError:Unauthorized", 403: "ClientError:Forbidden",
              404: "ClientError:NotFound", 405: "ClientError:Method-Not-Allowed",
              408: "ClientError:Request-Timeout", 409: "ClientError:Conflict",
              410: "ClientError:Gone", 429: "ClientError:Too-Many-Requests",
              500: "ServerError:Internal", 501: "ServerError:Not-Implemented",
              502: "ServerError:Bad-Gateway", 503: "ServerError:Service-Unavailable",
              504: "ServerError:Gateway-Timeout"}
    if code in labels:
        return labels[code]
    if code in (0, -1):
        return "Not-responding"
    if 200 <= code < 300:
        return "Successful:%d" % code
    if 300 <= code < 400:
        return "Redirection:%d" % code
    if 400 <= code < 500:
        return "ClientError:%d" % code
    if code >= 500:
        return "ServerError:%d" % code
    return "Code:%d" % code


# ---------------------------------------------------------------------------
# 1. passive subdomain enumeration
# ---------------------------------------------------------------------------

def enum_crtsh(domain, timeout=90):
    """crt.sh CT logs — the single richest free source, but a community service
    that chronically times out on %25.domain queries. Strategy: 90s timeout,
    both query forms, 2 JSON attempts each, then the atom feed (usually survives
    when the JSON API is melting), so a slow day never zeroes us out again."""
    out = set()
    for q in ("%%25.%s" % domain, domain):
        for _attempt in range(2):
            r = http_get("https://crt.sh/?q=%s&output=json" % urllib.parse.quote(q),
                         timeout, retries=0)
            if r["status"] == 200 and r["body"]:
                try:
                    data = json.loads(r["body"].decode("utf-8", "replace"))
                    for ent in (data if isinstance(data, list) else []):
                        for name in (ent.get("name_value") or "").split("\n"):
                            name = name.strip().lstrip("*.").lower()
                            if name:
                                out.add(name)
                    if out:
                        return out
                except Exception:
                    pass
        # atom endpoint often survives when the JSON API is melting
        r = http_get("https://crt.sh/?q=%s&output=atom" % urllib.parse.quote(q),
                     timeout, retries=0)
        if r["status"] == 200 and r["body"]:
            for m in re.finditer(r"<title>([^<]+)</title>",
                                 r["body"].decode("utf-8", "replace")):
                for name in m.group(1).replace(",", "\n").split("\n"):
                    name = name.strip().lstrip("*.").lower()
                    if name == domain or name.endswith("." + domain):
                        out.add(name)
            if out:
                return out
    return out


def enum_certspotter(domain, timeout=30):
    """SSLMate CertSpotter v1 issuances — anonymous free tier. Automatic CT
    fallback when crt.sh is down; covers the same CT-log universe."""
    hosts = set()
    r = http_get("https://api.certspotter.com/v1/issuances?domain=%s"
                 "&include_subdomains=true&expand=dns_names" % urllib.parse.quote(domain),
                 timeout)
    if r["status"] == 200 and r["body"]:
        try:
            for cert in json.loads(r["body"]):
                for n in cert.get("dns_names", []):
                    n = str(n).lower().lstrip("*.")
                    if n == domain or n.endswith("." + domain):
                        hosts.add(n)
        except Exception:
            pass
    return hosts


def wayback_cdx(domain, limit=3000, timeout=60):
    """Returns (hosts:set, urls:list)."""
    url = ("https://web.archive.org/cdx/search/cdx?url=%s/*&matchType=domain"
           "&output=json&fl=original&collapse=urlkey&limit=%d&filter=statuscode:200"
           % (urllib.parse.quote(domain), limit))
    hosts, urls = set(), []
    r = http_get(url, timeout=timeout, retries=1)
    if r["status"] == 200 and r["body"]:
        try:
            rows = json.loads(r["body"].decode("utf-8", "replace"))
        except Exception:
            rows = []
        for row in (rows[1:] if isinstance(rows, list) else []):
            if row and row[0]:
                u = row[0]
                urls.append(u)
                hn = urllib.parse.urlparse(u).hostname
                if hn:
                    hosts.add(hn.lower())
    return hosts, urls


def enum_hackertarget(domain):
    out = set()
    r = http_get("https://api.hackertarget.com/hostsearch/?q=" + domain, timeout=30)
    if r["status"] == 200 and r["body"]:
        for line in r["body"].decode("utf-8", "replace").splitlines():
            name = line.split(",")[0].strip().lower()
            if name:
                out.add(name)
    return out


def enum_rapiddns(domain):
    out = set()
    r = http_get("https://rapiddns.io/subdomain/%s?full=1" % domain, timeout=30)
    if r["status"] == 200 and r["body"]:
        txt = r["body"].decode("utf-8", "replace")
        for m in re.finditer(r"<td>([A-Za-z0-9_.-]*\.%s)</td>" % re.escape(domain), txt):
            out.add(m.group(1).lower().lstrip("*."))
    return out


def enum_otx(domain, max_pages=3):
    hosts, urls = set(), []
    base = "https://otx.alienvault.com/api/v1/indicators/domain/%s/" % domain
    r = http_get(base + "passive_dns", timeout=30, retries=1)
    if r["status"] == 200:
        try:
            for e in json.loads(r["body"]).get("passive_dns", []):
                h = (e.get("hostname") or "").lower().lstrip(".*")
                if h:
                    hosts.add(h)
        except Exception:
            pass
    for page in range(1, max_pages + 1):
        r = http_get(base + "url_list?limit=100&page=%d" % page, timeout=30)
        if r["status"] != 200:
            break
        try:
            j = json.loads(r["body"])
        except Exception:
            break
        for e in j.get("url_list", []):
            if e.get("url"):
                urls.append(e["url"])
        if not j.get("has_next"):
            break
    return hosts, urls


def enum_urlscan(domain, timeout=30):
    """urlscan.io free search — subdomains + URL corpus."""
    hosts, urls = set(), []
    r = http_get("https://urlscan.io/api/v1/search/?q=domain%%3A%s&size=1000" % domain, timeout)
    if r["status"] == 200 and r["body"]:
        try:
            for res in json.loads(r["body"]).get("results", []):
                page = res.get("page", {})
                u = page.get("url")
                d = page.get("domain")
                if d:
                    hosts.add(str(d).lower())
                if u:
                    urls.append(u)
                    hn = urllib.parse.urlparse(u).hostname
                    if hn:
                        hosts.add(hn.lower())
        except Exception:
            pass
    return hosts, urls


def enum_robtex(domain, timeout=20):
    """Robtex free PDNS (/pdns/forward) — names sharing DNS records with the target."""
    hosts = set()
    r = http_get("https://freeapi.robtex.com/pdns/forward/" + domain, timeout)
    if r["status"] == 200 and r["body"]:
        for line in r["body"].decode("utf-8", "replace").splitlines():
            try:
                j = json.loads(line)
                for k in ("rrname", "rrdata"):
                    v = str(j.get(k, "")).rstrip(".").lower()
                    if v and j.get("rrtype") in ("A", "CNAME", "NS", "MX", None):
                        hosts.add(v)
            except Exception:
                continue
    return hosts

IP_ATTR_TABLE = [
    ("Cloudflare (HubSpot edge)", ["141.193.213.0/24", "199.60.103.0/24"]),
    ("Cloudflare", ["104.16.0.0/12", "104.21.0.0/16", "104.22.0.0/15",
                    "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
                    "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20",
                    "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22",
                    "198.41.128.0/17", "103.21.244.0/22", "103.22.200.0/22",
                    "103.31.4.0/22"]),
    ("Google Cloud", ["34.64.0.0/10", "34.128.0.0/10", "35.184.0.0/13",
                      "35.192.0.0/12", "104.196.0.0/14", "130.211.0.0/16",
                      "146.148.0.0/17", "23.236.48.0/20"]),
    ("Azure", ["20.0.0.0/8", "40.64.0.0/10", "13.64.0.0/11", "104.40.0.0/13",
               "104.208.0.0/13", "137.116.0.0/15", "4.0.0.0/9",
               "52.224.0.0/11", "52.252.0.0/16"]),
    ("Alibaba Cloud", ["8.128.0.0/10", "8.192.0.0/10"]),
    ("AWS", ["15.197.0.0/16", "3.33.0.0/16", "13.32.0.0/12"]),
]

IP_NETS = [(label, [ipaddress.ip_network(n) for n in nets])
           for label, nets in IP_ATTR_TABLE]


def ip_attr(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    for label, nets in IP_NETS:
        if any(a in n for n in nets):
            return label + " (likely)"
    return "other"


def resolve_one(host):
    try:
        canon, _aliases, ips = socket.gethostbyname_ex(host)
        canonical = canon.rstrip(".") if canon and canon.rstrip(".") != host else ""
        return host, set(ips), canonical
    except Exception:
        return host, set(), ""


def resolve_all(hosts, threads=30):
    dns_map, canon_map = {}, {}
    with cf.ThreadPoolExecutor(threads) as ex:
        for h, ips, canon in ex.map(resolve_one, sorted(hosts)):
            if ips:
                dns_map[h] = ips
            if canon:
                canon_map[h] = canon
    return dns_map, canon_map


# ---------------------------------------------------------------------------
# 3. HTTP probing
# ---------------------------------------------------------------------------

def probe_endpoint(url, timeout):
    r = http_get(url, timeout, opener=OPENER_NOFOLLOW, retries=1)
    return {"url": url, "status": r["status"], "label": status_label(r["status"]),
            "server": r["headers"].get("server", ""),
            "redirect": r["headers"].get("location", ""),
            "headers": r["headers"]}


def probe_hosts(hosts, timeout, threads):
    jobs = [s + "://" + h + "/" for h in sorted(hosts) for s in ("https", "http")]
    endpoints = []
    with cf.ThreadPoolExecutor(threads) as ex:
        for res in ex.map(lambda u: probe_endpoint(u, timeout), jobs):
            endpoints.append(res)
    return endpoints


def fetch_bodies(live_hosts, timeout, threads):
    """One redirect-following GET per live host → tech fingerprints + crawl seeds."""
    bodies = {}

    def fetch(host):
        r = http_get("https://%s/" % host, timeout, opener=OPENER_FOLLOW, retries=0)
        if not r["body"]:
            r = http_get("http://%s/" % host, timeout, opener=OPENER_FOLLOW, retries=0)
        return host, r

    hosts = sorted(live_hosts)[:400]
    with cf.ThreadPoolExecutor(min(threads, 20)) as ex:
        for h, r in ex.map(fetch, hosts):
            if r["body"]:
                bodies[h] = {"status": r["status"], "headers": r["headers"],
                             "body": r["body"].decode("utf-8", "replace")[:100_000],
                             "final_url": r["final_url"]}
    return bodies


# ---------------------------------------------------------------------------
# 4. tech fingerprinting
# ---------------------------------------------------------------------------

def detect_tech(host, endpoint, body, url_hits, dns_map):
    """Return list of dicts {app, version, categories}."""
    hdrs = endpoint["headers"] if endpoint else {}
    server = (hdrs.get("server") or "")
    sl = server.lower()
    xpb = (hdrs.get("x-powered-by") or "")
    via = (hdrs.get("via") or "")
    b = body or ""
    bl = b.lower()
    found = []

    def add(app, version="", cats=""):
        for f in found:
            if f["app"] == app:
                if version and not f["version"]:
                    f["version"] = version
                return
        found.append({"app": app, "version": version, "categories": cats})

    # CDN / cloud layer (headers + IP attribution)
    if "cloudflare" in (xpb + server).lower() or "cf-ray" in hdrs:
        add("Cloudflare", "", "CDN")
    if "google" in via.lower():
        add("Google Cloud", "", "CDN")
        if "google frontend" in sl:
            add("Google App Engine", "", "Web servers")
    for ip in sorted(dns_map.get(host, ())):
        if ip.startswith("141.193.213.") or ip.startswith("199.60.103."):
            add("HubSpot", "", "Marketing platforms")
            add("Cloudflare", "", "CDN")
        elif ip_attr(ip).startswith("Google Cloud"):
            add("Google Cloud", "", "CDN")

    vm = re.search(r"iis[/ ]([\d.]+)", sl)
    if vm:
        add("IIS", vm.group(1), "Web servers")
        add("Windows Server", "", "Operating systems")
    elif "iis" in sl:
        add("IIS", "", "Web servers")
        add("Windows Server", "", "Operating systems")
    if "asp.net" in xpb.lower() or "x-aspnet" in " ".join(hdrs) or re.search(r"\.aspx?\b", bl[:3000]):
        add("Microsoft ASP.NET", "", "Web frameworks")
    if "kestrel" in sl:
        add("Kestrel", "", "Web servers")
    vm = re.search(r"microsoft-httpapi/([\d.]+)", sl)
    if vm:
        add("Microsoft HTTPAPI", vm.group(1), "Web servers")
    elif "microsoft httpapi" in sl:
        add("Microsoft HTTPAPI", "", "Web servers")
    vm = re.search(r"nginx/([\d.]+)", sl)
    if vm:
        add("Nginx", vm.group(1), "Web servers, Reverse proxies")
    elif "nginx" in sl:
        add("Nginx", "", "Web servers, Reverse proxies")
    vm = re.search(r"apache/([\d.]+)", sl)
    if vm:
        add("Apache", vm.group(1), "Web servers")
    elif "apache" in sl:
        add("Apache", "", "Web servers")
    if xpb.lower().startswith("php"):
        vm = re.search(r"([\d]+\.[\d.]+)", xpb)
        add("PHP", vm.group(1) if vm else "", "Programming languages")
    if xpb.lower().startswith("express"):
        add("Express", "", "Web frameworks, Web servers")
        add("Node.js", "", "Programming languages")
    if "jsessionid" in (hdrs.get("set-cookie") or "").lower() or "servlet" in xpb.lower():
        add("Java", "", "Programming languages")

    # body-driven
    if re.search(r"wp-content|wp-includes|wp-json|wp-login|admin-ajax", b, re.I):
        add("WordPress", "", "CMS, Blogs")
        add("PHP", "", "Programming languages")
        add("MySQL", "", "Databases")
        vm = re.search(r"wp-(?:admin|includes)[^\s\"']*ver=([\d.]+)", b)
        if vm:
            add("WordPress", vm.group(1), "CMS, Blogs")
    if "elementor" in bl:
        vm = re.search(r"elementor[^\s\"']*ver=([\d.]+)", b)
        add("Elementor", vm.group(1) if vm else "", "Page builders")
    if "elementor-pro" in bl:
        vm = re.search(r"elementor-pro[^\s\"']*ver=([\d.]+)", b)
        add("Elementor Pro", vm.group(1) if vm else "", "Page builders")
    for needle, app in (("wp-rocket", "WP Rocket"), ("yoast", "Yoast SEO"),
                        ("contact-form-7", "Contact Form 7"), ("elementskit", "ElementsKit"),
                        ("cornerstone", "Cornerstone"), ("genesis", "Genesis Blocks"),
                        ("happy-elementor", "Happy Elementor Addons"),
                        ("master-addons", "Master Addons"),
                        ("ultimate-elementor", "Ultimate Elementor"),
                        ("si-contact-form", "Fast Secure Contact Form"),
                        ("cookie-notice", "Cookie Notice"),
                        ("easy-fancybox", "Easy FancyBox")):
        if needle in bl:
            add(app, "", "WordPress plugins")
    if "x-wpe" in hdrs or "wpengine" in (hdrs.get("x-cache-engine") or "").lower():
        add("WP Engine", "", "PaaS")
    if "fonts.googleapis.com" in b:
        add("Google Font API", "", "Font scripts")
    if "jquery" in bl:
        vm = re.search(r"jquery(?:-migrate)?[-.](?:min\.)?js\?ver=([\d.]+)", b)
        add("jQuery", vm.group(1) if vm else "", "JavaScript libraries")
    if "jquery-migrate" in bl:
        vm = re.search(r"jquery-migrate[^?]*\?ver=([\d.]+)", b)
        add("jQuery Migrate", vm.group(1) if vm else "", "JavaScript libraries")
    if "getbootstrap" in bl or "bootstrap.min" in bl:
        add("Bootstrap", "", "UI frameworks")
    for needle, app in (("font-awesome", "Font Awesome"), ("sweetalert", "SweetAlert2"),
                        ("slick.min", "Slick"), ("swiper", "Swiper Slider"),
                        ("datatables", "DataTables"), ("moment", "Moment.js"),
                        ("select2", "Select2"), ("jquery-ui", "jQuery UI"),
                        ("sparkline", "jQuery Sparklines"), ("owl.carousel", "OWL Carousel"),
                        ("ng-app", "AngularJS")):
        if needle in bl:
            add(app, "", "JavaScript libraries")
    if "/_next/" in b or "__NEXT_DATA__" in b:
        add("Next.js", "", "Web frameworks, Web servers")
        add("React", "", "JavaScript frameworks")
        add("webpack", "", "Miscellaneous")
    if "csrf-param" in bl or "csrf-token" in bl:
        add("Ruby on Rails", "", "Web frameworks")
        add("Ruby", "", "Programming languages")
    if "codeigniter" in bl:
        add("CodeIgniter", "", "Web frameworks")
    if "hs-scripts" in b or "hsstatic" in b or "hubspot" in bl:
        add("HubSpot", "", "Marketing platforms")
    if re.search(r"googletagmanager\.com|GTM-[A-Z0-9]{4,}", b):
        add("Google Tag Manager", "", "Tag managers")

    # corpus hints (assets observed anywhere for this host)
    corpus = (" ".join(url_hits) if url_hits else "").lower()
    if "wp-content" in corpus or "wp-admin" in corpus or "wp-includes" in corpus:
        add("WordPress", "", "CMS, Blogs")
    if "/_next/" in corpus:
        add("Next.js", "", "Web frameworks, Web servers")
    if "node_modules" in corpus:
        add("webpack", "", "Miscellaneous")
    if "wp-content/plugins/contact-form-7" in corpus:
        add("Contact Form 7", "", "WordPress plugins")
    return found


# ---------------------------------------------------------------------------
# 5. CVE matcher (two tiers)
# ---------------------------------------------------------------------------

def ver_lt(a, b):
    try:
        return [int(x) for x in a.split(".")[:4]] < [int(x) for x in b.split(".")[:4]]
    except Exception:
        return False


# Tier A — fires only when a concrete version string was observed
VERSION_RULES = [
    ("nginx", "1.20.1", "high", "CVE-2021-23017",
     "nginx DNS resolver 1-byte overwrite (fixed 1.21.0) — version disclosed in Server header"),
    ("nginx", "1.14.0", "high", "CVE-2019-9511",
     "HTTP/2 Data Dribble DoS (fixed 1.15.6 / 1.16.1)"),
    ("nginx", "1.14.0", "high", "CVE-2019-9516",
     "HTTP/2 0-length headers DoS (fixed 1.15.6 / 1.16.1)"),
    ("jquery", "3.4.1", "medium", "CVE-2020-11022/11023",
     "jQuery < 3.5.0 XSS via untrusted HTML"),
    ("jquery", "1.10.2", "medium", "CVE-2012-6708",
     "very old jQuery line — selector XSS family"),
    ("wordpress", "6.4.3", "medium", "WP-core-outdated",
     "WordPress core below current patch level — verify against wordpress.org/security"),
]

# Tier B — parity with the Foxrco-style fingerprint table (unverified by design)
TECH_CVES = {
    "Cloudflare": [
        ("CVE-2019-10842", "critical", "bootstrap-sass backdoor — matched only because host is behind Cloudflare; noise"),
        ("CVE-2017-7235", "high", "cloudflare-scrape python lib RCE — not a Cloudflare-side issue; noise"),
        ("CVE-2020-15236", "high", "Wiki.js traversal — unrelated to Cloudflare hosting; noise"),
        ("CVE-2021-3761", "high", "OctoRPKI MaxLength — noise"),
        ("CVE-2021-43800", "high", "Wiki.js Windows traversal — noise"),
        ("CVE-2022-4428", "high", "Cloudflare WARP desktop client privesc — client product, not the site"),
        ("CVE-2023-1314", "high", "cloudflared installer escalation — client tool"),
        ("CVE-2023-1412", "high", "WARP client oplock/symlink escalation — client tool"),
        ("CVE-2023-0652", "high", "WARP installer hardlink escalation — client tool"),
        ("CVE-2023-1862", "high", "WARP warp-svc.exe IPC pipe — client tool"),
        ("CVE-2023-2754", "high", "WARP IPv6 DNS bypass — client tool"),
        ("CVE-2023-43805", "high", "Nexkey/Misskey — noise"),
        ("CVE-2023-40180", "high", "silverstripe-graphql — noise"),
        ("CVE-2020-35152", "medium", "WARP unquoted service path — client tool"),
        ("CVE-2022-2147", "medium", "WARP unquoted service path — client tool"),
        ("CVE-2022-2145", "medium", "WARP mount-point escalation — client tool"),
        ("CVE-2022-36083", "medium", "JOSE p2c low iterations — noise"),
        ("CVE-2023-2512", "medium", "workerd FormData overflow — noise"),
        ("CVE-2023-5135", "medium", "Simple Cloudflare Turnstile WP plugin stored XSS — only if that plugin is installed"),
        ("CVE-2023-48230", "medium", "Cap'n Proto KJ HTTP underrun — noise"),
    ],
    "Google Cloud": [
        ("CVE-2018-18006", "critical", "Ricoh myPrint printer-app creds — matched only for 'Google Cloud' label; noise"),
        ("CVE-2019-13171", "critical", "Xerox Google Cloud Print overflow — printer firmware; noise"),
        ("CVE-2022-43549", "critical", "Veeam Backup for GCP auth bypass — product CVE, no evidence host runs Veeam"),
        ("CVE-2018-1197", "high", "BOSH Windows stemcell metadata — noise"),
        ("CVE-2018-12907", "high", "Rclone GCS RESTLESS — noise"),
        ("CVE-2019-20833", "high", "Foxit PhantomPDF cloud creds — noise"),
        ("CVE-2019-20836", "high", "Foxit Reader cloud creds — noise"),
        ("CVE-2020-8903", "high", "GCP guest-oslogin adm-group privesc — guest image CVE"),
        ("CVE-2020-8907", "high", "GCP guest-oslogin docker-group privesc — guest image CVE"),
        ("CVE-2020-8933", "high", "GCP guest-oslogin lxd-group privesc — guest image CVE"),
        ("CVE-2021-42135", "high", "HashiCorp Vault GCP engine — noise"),
        ("CVE-2022-36916", "high", "Jenkins GCS Backup CSRF — noise"),
        ("CVE-2022-36065", "high", "GrowthBook RCE — noise"),
        ("CVE-2023-27587", "high", "ReadtoMyShoe secret leak — noise"),
        ("CVE-2018-16477", "medium", "Active Storage GCS bypass — noise"),
        ("CVE-2019-10379", "medium", "Jenkins GCM plugin creds — noise"),
        ("CVE-2021-22547", "medium", "IoT SDK calloc overflow — noise"),
        ("CVE-2022-29052", "medium", "Jenkins GCE plugin keys — noise"),
        ("CVE-2022-36917", "medium", "Jenkins GCS Backup perms — noise"),
        ("CVE-2022-22302", "medium", "FortiGate cleartext keys — noise"),
    ],
    "Google App Engine": [
        ("CVE-2025-0982", "critical", "App Integration Rhino sandbox escape — platform CVE; tenant usage unverified"),
        ("CVE-2022-49775", "high", "Linux kernel tcp_cdg UAF — managed kernel; noise"),
        ("CVE-2024-35189", "medium", "Fides secrets exposure — noise"),
        ("CVE-2024-40904", "medium", "Linux kernel cdc-wdm — noise"),
        ("CVE-2023-52886", "medium", "Linux kernel hub_port_init — noise"),
        ("CVE-2024-44935", "medium", "Linux kernel sctp — noise"),
        ("CVE-2025-21948", "medium", "Linux kernel HID — noise"),
        ("CVE-2022-49782", "medium", "Linux kernel perf SIGTRAP — noise"),
        ("CVE-2023-53644", "medium", "Linux kernel radio-shark — noise"),
        ("CVE-2021-46915", "medium", "Linux kernel nft_limit — noise"),
        ("CVE-2024-26862", "medium", "Linux kernel packet — noise"),
    ],
    "Google Font API": [
        ("CVE-2021-24638", "critical", "WordPress OMGF plugin <=4.5.3 path traversal — only if OMGF is installed"),
    ],
    "WP Engine": [
        ("CVE-2019-9787", "high", "WordPress < 5.1.1 comment RCE — fingerprint noise; observed ver strings are 6.x/7.x"),
        ("CVE-2023-30777", "high", "ACF <= 6.1.5 reflected XSS — check if ACF is installed at a vulnerable version"),
        ("CVE-2018-11632", "medium", "MULTIDOTS share plugin CSRF — noise"),
        ("CVE-2018-11633", "medium", "MULTIDOTS checkout plugin CSRF — noise"),
        ("CVE-2021-24313", "medium", "WP Prayer — noise"),
        ("CVE-2021-24680", "medium", "WP Travel Engine XSS — noise"),
        ("CVE-2023-24421", "medium", "PHP Compatibility Checker CSRF — noise"),
    ],
    "WordPress": [
        ("CVE-2005-1688", "medium", "ancient path-disclosure issue"),
    ],
    "Nginx": [
        ("CVE-2016-0742", "high", "nginx resolver DNS DoS (<1.8.1/1.9.10) — only if the server really is that old"),
    ],
}


def build_cve_rows(host_techs):
    """host_techs: {host: [ {app, version, categories} ]} → (ver_rows, fp_rows)."""
    ver_rows, fp_rows = [], []
    for host, techs in host_techs.items():
        for t in techs:
            app, ver = t["app"], (t.get("version") or "")
            for tech, limit, sev, cid, desc in VERSION_RULES:
                if app.lower() == tech and ver and ver_lt(ver, limit):
                    ver_rows.append({"severity": sev, "cve": cid, "host": host,
                                     "tech": app, "version": ver,
                                     "summary": desc + " (observed %s < %s)" % (ver, limit)})
            for cid, sev, desc in TECH_CVES.get(app, []):
                fp_rows.append({"severity": sev, "cve": cid, "host": host,
                                "tech": app, "version": ver, "summary": desc,
                                "verified": False})
    return ver_rows, fp_rows


# ---------------------------------------------------------------------------
# 6. Shodan InternetDB (free, no key)
# ---------------------------------------------------------------------------

def _idb_one(ip):
    r = http_get("https://internetdb.shodan.io/" + ip, timeout=10, retries=1)
    if r["status"] == 200 and r["body"]:
        try:
            return ip, json.loads(r["body"])
        except Exception:
            return ip, None
    return ip, None


def pull_internetdb(ips, cap=60, threads=8):
    out = {}
    ordered = list(dict.fromkeys(ips))[:cap]
    with cf.ThreadPoolExecutor(threads) as ex:
        for ip, data in ex.map(_idb_one, ordered):
            if data and (data.get("ports") or data.get("vulns")):
                out[ip] = data
    return out


# ---------------------------------------------------------------------------
# 6b. enrichment (SpiderFoot-style, free / no keys)
# ---------------------------------------------------------------------------

def doh(name, rtype, timeout=10):
    """Cloudflare DNS-over-HTTPS (JSON). Returns list of record data strings."""
    req = urllib.request.Request(
        "https://cloudflare-dns.com/dns-query?name=%s&type=%s" % (urllib.parse.quote(name), rtype),
        headers={"User-Agent": UA, "Accept": "application/dns-json"})
    try:
        with OPENER_FOLLOW.open(req, timeout=timeout) as r:
            j = json.loads(r.read(200_000))
        if int(j.get("Status", 1)) != 0:
            return []
        return [(a.get("data") or "").strip() for a in j.get("Answer", [])]
    except Exception:
        return []


def dns_records(domain):
    rec = {}
    for rt in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME"):
        vals = [d.strip('"') for d in doh(domain, rt) if d.strip()]
        if vals:
            rec[rt] = vals[:12]
    dmarc = [d.strip('"') for d in doh("_dmarc." + domain, "TXT") if d]
    if dmarc:
        rec["DMARC"] = dmarc[:4]
    for sel in ("google", "default", "selector1", "selector2", "k1", "s1", "dkim"):
        vals = [d for d in doh(sel + "._domainkey." + domain, "TXT") if d]
        if vals:
            rec.setdefault("DKIM", []).append("%s._domainkey: %s" % (sel, vals[0][:160]))
    return rec


def axfr_check(domain, ns_names, timeout=8):
    """Raw TCP AXFR zone-transfer attempt against the domain's nameservers."""
    res = []
    for ns in (ns_names or [])[:4]:
        ns = ns.rstrip(".")
        try:
            ip = socket.gethostbyname(ns)
        except Exception:
            continue
        try:
            import struct
            tid = random.randrange(65536)
            qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".") if p) + b"\x00"
            q = struct.pack(">HHHHHH", tid, 0x0000, 1, 0, 0, 0) + qname + struct.pack(">HH", 252, 1)
            s = socket.create_connection((ip, 53), timeout)
            s.settimeout(timeout)
            s.sendall(struct.pack(">H", len(q)) + q)
            hdr = s.recv(2)
            resp = b""
            if len(hdr) == 2:
                ln = struct.unpack(">H", hdr)[0]
                while len(resp) < ln and ln:
                    chunk = s.recv(min(65535, ln - len(resp)))
                    if not chunk:
                        break
                    resp += chunk
            s.close()
            if len(resp) >= 12:
                rcode = resp[3] & 0x0F
                ancount = struct.unpack(">H", resp[6:8])[0]
                if rcode == 0 and ancount > 1:
                    res.append({"ns": ns, "ip": ip, "result": "ZONE TRANSFER — %d records returned" % ancount,
                                "severity": "critical"})
                else:
                    res.append({"ns": ns, "ip": ip,
                                "result": "refused / closed (rcode %d, %d answers)" % (rcode, ancount),
                                "severity": "info"})
            else:
                res.append({"ns": ns, "ip": ip, "result": "no response", "severity": "info"})
        except Exception as e:
            res.append({"ns": ns, "ip": "?", "result": "failed: %s" % str(e)[:60], "severity": "info"})
    return res


def rdap_lookup(domain, timeout=25):
    """WHOIS via RDAP (free, no key): registrar, dates, nameservers, emails."""
    r = http_get("https://rdap.org/domain/" + domain, timeout)
    if r["status"] != 200 or not r["body"]:
        return {}
    try:
        j = json.loads(r["body"])
    except Exception:
        return {}
    out = {"registrar": "", "created": "", "updated": "", "expires": "",
           "statuses": [str(s) for s in (j.get("status") or [])][:8],
           "nameservers": [n.get("ldhName") for n in (j.get("nameservers") or []) if n.get("ldhName")][:8],
           "emails": set()}

    def vcard_emails(ent):
        arr = ent.get("vcardArray") or [None, []]
        for v in arr[1] if len(arr) > 1 else []:
            if v and v[0] == "email" and v[3]:
                out["emails"].add(str(v[3]).lower())

    for e in j.get("events", []):
        act = e.get("eventAction") or ""
        date = (e.get("eventDate") or "")[:10]
        if act == "registration":
            out["created"] = date
        elif act == "last changed":
            out["updated"] = date
        elif act == "expiration":
            out["expires"] = date
    for ent in j.get("entities", []):
        vcard_emails(ent)
        if "registrar" in (ent.get("roles") or []) and not out["registrar"]:
            arr = ent.get("vcardArray") or [None, []]
            for v in arr[1] if len(arr) > 1 else []:
                if v and v[0] == "fn":
                    out["registrar"] = v[3]
    vcard_emails(j)
    if out["expires"]:
        try:
            exp = datetime.datetime.fromisoformat(out["expires"])
            out["expires_in_days"] = (exp - datetime.datetime.now()).days
        except Exception:
            pass
    out["emails"] = sorted(out["emails"])[:8]
    return out


def ip_geo_batch(ips, cap=100):
    """ip-api.com free batch (no key, 15/min): country/ISP/ASN/reverse per IP."""
    ips = list(dict.fromkeys(ips))[:cap]
    if not ips:
        return {}
    req = urllib.request.Request(
        "http://ip-api.com/batch?fields=status,country,city,isp,org,as,asname,reverse,query",
        data=json.dumps([{"query": ip} for ip in ips]).encode(),
        headers={"User-Agent": UA, "Content-Type": "application/json"})
    try:
        with OPENER_FOLLOW.open(req, timeout=30) as r:
            rows = json.loads(r.read(500_000))
        return {row["query"]: row for row in rows if isinstance(row, dict) and row.get("query")}
    except Exception:
        return {}


BUCKET_PATTERNS = ["{n}", "{n}-prod", "{n}-dev", "{n}-test", "{n}-staging", "{n}-stage",
                   "{n}-backup", "{n}-backups", "{n}-assets", "{n}-static", "{n}-data",
                   "{n}-files", "{n}-media", "{n}-uploads", "{n}-storage", "{n}-documents",
                   "{n}-logs", "{n}-web", "{n}-app", "{n}-cdn"]


def bucket_probe(domain, timeout=8):
    """S3 / GCS / Azure blob / DO Spaces finder — only EXISTING buckets reported."""
    short = domain.split(".")[0]
    names = set(pat.format(n=short) for pat in BUCKET_PATTERNS)
    hits = []

    def check(kind, url, exists_codes, open_marker=None):
        r = http_get(url, timeout, opener=OPENER_NOFOLLOW, retries=0)
        if r["status"] in exists_codes:
            listing = bool(open_marker) and open_marker in r["body"].decode("utf-8", "replace")
            return {"kind": kind, "url": url, "status": r["status"],
                    "note": ("bucket EXISTS — PUBLIC LISTING" if listing
                             else "bucket EXISTS (exists, not listable)")}
        return None

    jobs = []
    for b in names:
        jobs.append(("S3", "https://%s.s3.amazonaws.com/" % b, (200, 301, 403), "<ListBucketResult"))
        jobs.append(("GCS", "https://%s.storage.googleapis.com/" % b, (200,), "<ListBucketResult"))  # GCS 403s on missing buckets
        jobs.append(("Azure", "https://%s.blob.core.windows.net/?comp=list" % b, (200, 403, 409), "<EnumerationResults"))
        for region in ("nyc3", "sgp3", "ams3"):
            jobs.append(("DO Spaces", "https://%s.%s.digitaloceanspaces.com/" % (b, region),
                         (200, 403, 301), "<ListBucketResult"))
    with cf.ThreadPoolExecutor(8) as ex:
        for res in ex.map(lambda j: check(*j), jobs):
            if res:
                hits.append(res)
    return hits


DNSBL_ZONES = ["bl.blocklist.de", "dnsbl.dronebl.org", "dnsbl.sorbs.net",
               "bl.spamcop.net", "psbl.surriel.com", "b.barracudacentral.org",
               "zen.spamhaus.org"]


def blacklist_checks(domain, ips, cap=25):
    """DNSBL multi-list via plain DNS + abuse.ch URLhaus domain check."""
    hits, checked = [], 0
    for ip in ips[:cap]:
        rev = ".".join(reversed(ip.split(".")))
        for zone in DNSBL_ZONES:
            checked += 1
            try:
                res = socket.gethostbyname("%s.%s" % (rev, zone))
                if res.startswith("127.") and not res.startswith("127.255.255."):
                    hits.append({"ip": ip, "zone": zone, "code": res})
            except Exception:
                pass
    urlhaus = None
    try:
        r = http_post("https://urlhaus-api.abuse.ch/v1/host/", {"host": domain}, 25)
        if r["status"] == 200 and r["body"]:
            j = json.loads(r["body"])
            if j.get("query_status") == "ok" and j.get("urls"):
                urlhaus = {"query_status": "ok",
                           "url_count": len(j["urls"]),
                           "sample": [u.get("url", "")[:140] for u in j["urls"][:5]]}
    except Exception:
        pass
    return hits, urlhaus, checked


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
SOCIAL_RE = re.compile(
    r"(?:linkedin\.com/(?:company|in)/[A-Za-z0-9_-]{2,60}"
    r"|(?:twitter|x)\.com/@?[A-Za-z0-9_]{2,15}"
    r"|facebook\.com/[\w.-]{2,60}"
    r"|github\.com/[\w.-]+(?:/[\w.-]+)?"
    r"|youtube\.com/(?:c|channel|user)/[\w-]+"
    r"|instagram\.com/[\w.]{2,30})")
ANALYTICS_RE = re.compile(
    r"\b(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{4,10}|AW-\d{9,12})\b")
DOC_EXT2 = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".woff", ".woff2", ".ttf")


def extract_contacts(bodies, doc_urls, docs_cap=8, timeout=15):
    emails, socials, analytics = set(), set(), set()
    for body in bodies.values():
        t = body.get("body", "")
        if not t:
            continue
        for m in EMAIL_RE.finditer(t):
            e = m.group(0).lower()
            if e.split("@")[-1].rstrip(".").split(".")[-1] in DOC_EXT2:
                continue
            if any(x in e for x in ("example.com", "sentry", "wixpress", "wix.com", "@2x", "@3x")):
                continue
            emails.add(e)
        for m in SOCIAL_RE.finditer(t):
            socials.add(m.group(0))
        for m in ANALYTICS_RE.finditer(t):
            analytics.add(m.group(0))
    pdf_meta = []
    for u in [u for u in doc_urls if u.lower().endswith(".pdf")][:docs_cap]:
        r = http_get(u, timeout, opener=OPENER_FOLLOW, retries=0)
        if r["body"]:
            head = r["body"][:40000].decode("latin-1", "replace")

            def _tag(k):
                m = re.search(r"/%s\s*\(([^)]{0,80})\)" % k, head)
                return m.group(1).strip() if m else ""
            meta = {"url": u, "producer": _tag("Producer"), "creator": _tag("Creator"),
                    "author": _tag("Author")}
            if any((meta["producer"], meta["creator"], meta["author"])):
                pdf_meta.append(meta)
    return {"emails": sorted(emails), "socials": sorted(socials),
            "analytics": sorted(analytics), "pdf_meta": pdf_meta}


# ---------------------------------------------------------------------------
# 7. URL corpus / classification / FUZZ / vuln candidates
# ---------------------------------------------------------------------------

DOC_EXT = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".odt", ".docm")


def classify_urls(urls, domain):
    cats = {k: set() for k in ("allpath", "doc", "js", "nodemodule",
                               "otherfile", "param_full", "fuzz")}
    params = set()
    for u in urls:
        if "://" not in u:
            u = "http://" + u
        p = urllib.parse.urlparse(u)
        host = (p.hostname or "").lower()
        if not (host == domain or host.endswith("." + domain)):
            continue
        path = p.path or "/"
        cats["allpath"].add("%s://%s%s" % (p.scheme, p.netloc, path))
        low = path.lower()
        if low.endswith(DOC_EXT):
            cats["doc"].add(u)
        if low.endswith(".js") or "/_next/static/" in low:
            cats["js"].add(u)
        if "/node_modules/" in low:
            cats["nodemodule"].add(u)
        if (re.match(r"^/(robots\.txt|sitemap|wp-sitemap|ads\.txt|app-ads\.txt|atom\.xml|feed\.xml|index\.xml|feeds/|\.well-known/)", low)
                or low.endswith((".json", ".xml", ".txt"))):
            cats["otherfile"].add(u)
        if p.query:
            cats["param_full"].add(u)
            try:
                q = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
            except Exception:
                q = []
            for k, _v in q:
                params.add(k)
            for k, _v in q:  # one FUZZ template per parameter
                parts = ["%s=%s" % (urllib.parse.quote(kk), "FUZZ" if kk == k else urllib.parse.quote(vv))
                         for kk, vv in q]
                cats["fuzz"].add("%s://%s%s?%s" % (p.scheme, p.netloc, path, "&".join(parts)))
            cats["fuzz"].add("%s://%s%s?%s" % (p.scheme, p.netloc, path,
                             "&".join("%s=FUZZ" % urllib.parse.quote(k) for k, _v in q)))
    return cats, sorted(params)


SQLI_NAMES = {"p", "page_id", "id", "cat", "category", "category_id", "item",
              "item_id", "itemid", "product", "product_id", "productid", "news",
              "news_id", "newsid", "post", "post_id", "page", "pageid", "sid",
              "cid", "aid", "pid", "nid", "tid", "eid", "esheet", "newsitemid",
              "article", "story", "sort", "order", "filter", "s", "q", "search",
              "query", "keyword"}
IDOR_NAMES = {"uid", "user_id", "userid", "account_id", "accountid", "acc",
              "acct", "order_id", "orderid", "appointmentid", "appointment_id",
              "apptid", "crno", "cr_no", "crnumber", "patientid", "patient_id",
              "mrn", "caseid", "case_id", "invoiceid", "invoice_id", "docid",
              "doc_id", "documentid", "recordid", "record_id", "empid", "emp_id",
              "employeeid", "memberid", "member_id", "fileid", "file_id",
              "bookingid", "booking_id", "refid", "ref_id", "txn", "txn_id",
              "number"}
REDIRECT_NAMES = {"next", "redirect", "redirect_to", "redirecturi", "return",
                  "return_to", "returnurl", "return_url", "url", "uri", "u",
                  "dest", "destination", "goto", "target", "link", "callback",
                  "continue", "rurl", "forward", "out"}
LFI_NAMES = {"file", "filepath", "path", "template", "include", "inc", "doc",
             "document", "download", "dl", "view", "readfile", "lang",
             "module", "attachment", "media", "source", "show", "display",
             "dir"}
SSRF_NAMES = {"fetch", "proxy", "image", "img", "host", "domain", "feed",
              "webhook"}
CMD_NAMES = {"cmd", "command", "exec", "run"}
ENUM_NAMES = {"ver", "load[]", "rest_route", "rsd", "reauth", "format",
              "prefix", "v", "t", "c", "parent", "w", "y", "hss_channel", "trk"}

VALUE_ID = re.compile(r"^\d{2,}$")
VALUE_ID_TOK = re.compile(r"^[A-Z]{2,8}[-_][A-Z0-9]{4,}$")
VALUE_URL = re.compile(r"^(https?:)?//|^https?%3a|^%2f%2f", re.I)


def classify_param(name, value):
    n = name.lower().strip()
    v = value or ""
    classes, ev = [], []

    def note(s):
        if s not in ev:
            ev.append(s)

    if n in IDOR_NAMES:
        classes.append("IDOR/BOLA")
        note("identifier-style parameter name")
    elif VALUE_ID.match(v) or VALUE_ID_TOK.match(v):
        classes.append("IDOR/BOLA")
        note("identifier/token-style value: %s" % v[:40])
    if n in SQLI_NAMES:
        classes.append("SQLi")
        note("classic injectable parameter name")
    if n in REDIRECT_NAMES or VALUE_URL.match(v):
        classes.append("Open redirect")
        note("redirect-style parameter/value")
    if n in SSRF_NAMES or v.lower().startswith("http"):
        if "SSRF" not in classes:
            classes.append("SSRF")
            note("URL-typed value could be fetched server-side")
    if n in LFI_NAMES:
        classes.append("LFI/Path")
        note("file/path-style parameter name")
    if n in CMD_NAMES:
        classes.append("Command injection")
        note("command-style parameter name")
    if n in ENUM_NAMES:
        classes.append("Info/Enum")
        note("enumeration/verbosity parameter")
    if n in ("s", "q", "search", "query", "keyword") and "SQLi" not in classes:
        classes.append("SQLi(reflected)")
        note("search/reflection parameter")
    return classes, "; ".join(ev)


SUGGESTED = {
    "IDOR/BOLA": "Swap the identifier for one from another user/tenant; compare 200 vs 403/404 and returned data. Capture both responses.",
    "SQLi": "In Burp Repeater flip the value, then try ' OR 1=1-- - and boolean/time-based probes; diff status/length. Non-destructive only.",
    "Open redirect": "Try //evil.com, https:/\\evil.com, %2F%2Fevil.com variants; inspect the 3xx Location header.",
    "LFI/Path": "Try ../ depth variants (URL-encoded) and known files (/etc/passwd, boot.ini); watch for 200s returning file content.",
    "SSRF": "Point at http://127.0.0.1:PORT and cloud metadata 169.254.169.254; observe delays/errors. Written authorization required.",
    "SQLi(reflected)": "Probe with benign markers first (\"><svg/onload=alert(1)>, ' OR 1=1-- -); confirm reflection before deeper tests.",
    "Command injection": "Authorization required. Sleep-based detection only, with explicit written permission.",
    "Info/Enum": "Low value; enumerate only if the surface is in scope.",
}


def build_vuln_candidates(param_full, cap=400):
    seen, out = set(), []
    for u in param_full:
        if "://" not in u:
            u = "http://" + u
        try:
            p = urllib.parse.urlparse(u)
            params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        except Exception:
            continue
        for name, val in params:
            key = (u, name.lower())
            if key in seen:
                continue
            seen.add(key)
            classes, evidence = classify_param(name, val)
            if not classes:
                continue
            conf = "high" if (VALUE_ID.match(val or "") or VALUE_ID_TOK.match(val or "")) else "medium"
            tests = [SUGGESTED[c] for c in classes if c in SUGGESTED]
            out.append({"url": u, "param": name, "value": (val or "")[:80],
                        "classes": classes,
                        "evidence": evidence or "name-based rule",
                        "confidence": conf,
                        "test": " ".join(dict.fromkeys(tests))})
        if len(out) >= cap:
            break
    return out[:cap]


# ---------------------------------------------------------------------------
# 8. takeover fingerprints
# ---------------------------------------------------------------------------

TAKEOVER_SIGS = [
    ("AWS S3", ["NoSuchBucket", "The specified bucket does not exist"]),
    ("GitHub Pages", ["There isn't a GitHub Pages site here"]),
    ("Azure", ["404 Web Site not found"]),
    ("Heroku", ["No such app", "herokucdn.com/error-pages/no-such-app"]),
    ("CloudFront", ["ERROR: The request could not be satisfied"]),
    ("Fastly", ["Fastly error: unknown domain"]),
    ("Shopify", ["Sorry, this shop is currently unavailable"]),
    ("Wix", ["Wix.com Domain Error"]),
    ("Zendesk", ["Help Center Closed"]),
    ("Unbounce", ["The requested URL was not found on this server"]),
    ("Readme.io", ["Project doesnt exist... yet!"]),
    ("Pantheon", ["The gods are wise"]),
    ("Webflow", ["The page you are looking for doesn't exist or has been moved"]),
    ("Freshdesk", ["Sorry, We Couldn't Find That Page"]),
    ("Helpjuice", ["We could not find what you're looking for"]),
    ("Intercom", ["This page is reserved for artistic pigs"]),
    ("Tumblr", ["There's nothing here."]),
]

TAKEOVER_CNAMES = {"s3": "AWS S3", "amazonaws": "AWS S3", "azurewebsites": "Azure",
                   "cloudapp": "Azure", "github.io": "GitHub Pages",
                   "herokuapp": "Heroku", "cloudfront": "CloudFront",
                   "fastly": "Fastly", "myshopify": "Shopify", "wixdns": "Wix",
                   "zendesk": "Zendesk", "unbouncepages": "Unbounce",
                   "readme": "Readme.io", "pantheon": "Pantheon",
                   "freshdesk": "Freshdesk", "helpjuice": "Helpjuice",
                   "webflow": "Webflow", "surge": "Surge.sh"}


def check_takeovers(bodies, canon_map):
    hits = []
    for host, body in bodies.items():
        bl = (body.get("body") or "").lower()
        for prov, sigs in TAKEOVER_SIGS:
            for sig in sigs:
                if sig.lower() in bl:
                    hits.append({"host": host, "provider": prov,
                                 "evidence": "HTTP body fingerprint: %r" % sig,
                                 "kind": "http-fingerprint"})
                    break
    for host, canon in canon_map.items():
        cl = canon.lower()
        for key, prov in TAKEOVER_CNAMES.items():
            if key in cl and host not in [x["host"] for x in hits]:
                hits.append({"host": host, "provider": prov,
                             "evidence": "CNAME -> %s (verify origin is orphaned)" % canon,
                             "kind": "cname-orphan"})
    return hits


# ---------------------------------------------------------------------------
# 8b. wordlists
# ---------------------------------------------------------------------------

def build_wordlists(urls):
    paths, params = set(), set()
    for u in urls:
        if "://" not in u:
            u = "http://" + u
        p = urllib.parse.urlparse(u)
        if p.path and p.path != "/":
            paths.add(p.path)
        for k, _v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            params.add(k)
    return sorted(paths), sorted(params)


# ---------------------------------------------------------------------------
# 8c. screenshots (best-effort, headless Chrome/Edge)
# ---------------------------------------------------------------------------

def take_screenshots(targets, outdir, threads=3, timeout=45):
    """gowitness-style capture.

    targets: list of (url, status, label) for every responding endpoint.
    Returns list of dicts {url, status, label, file, bytes}.
    PNGs land in <outdir>/screenshots/ and are embedded into the HTML report.
    """
    exe = None
    for c in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
              os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(c):
            exe = c
            break
    if not exe:
        print("[reconx] no Chrome/Edge found — screenshots skipped", file=sys.stderr)
        return []
    sdir = os.path.join(outdir, "screenshots")
    os.makedirs(sdir, exist_ok=True)
    browser_ua = UA.split(" reconx/")[0]

    def safe_name(url):
        p = urllib.parse.urlparse(url)
        return re.sub(r"[^A-Za-z0-9._-]", "_", "%s_%s" % (p.scheme, p.netloc)) + ".png"

    def shoot(item):
        url, status, label = item
        path = os.path.join(sdir, safe_name(url))
        try:
            subprocess.run([exe, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                            "--window-size=1280,720", "--virtual-time-budget=10000",
                            "--ignore-certificate-errors", "--no-first-run",
                            "--user-agent=" + browser_ua,
                            "--screenshot=" + path, url],
                           timeout=timeout, capture_output=True)
        except Exception:
            return None
        try:
            if os.path.exists(path) and os.path.getsize(path) > 500:
                return {"url": url, "status": status, "label": label,
                        "file": path, "bytes": os.path.getsize(path)}
        except Exception:
            pass
        return None

    results = []
    with cf.ThreadPoolExecutor(threads) as ex:
        for res in ex.map(shoot, targets):
            if res:
                results.append(res)
    return results


# ---------------------------------------------------------------------------
# 9. report rendering
# ---------------------------------------------------------------------------

CSS = """
:root{
  --bg:#0a0d13; --panel:#10141d; --panel2:#171d28; --fg:#e7eaf1; --dim:#89919f;
  --border:#1c222d; --border2:#2a3341; --soft:var(--panel2);
  --accent:#7d6bff; --accent-soft:rgba(125,107,255,.14);
  --info:#58a6ff; --ok:#41c46b; --warn:#e4c15f;
  --crit:#f2595e; --high:#ff9a4d; --med:#e4c15f; --low:#58a6ff;
  --mono:ui-monospace,"JetBrains Mono","SF Mono",Menlo,Consolas,monospace;
  --sans:Inter,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  --radius:12px;
}
@media (prefers-color-scheme: light){
  :root{ --bg:#f4f5f9; --panel:#ffffff; --panel2:#eef0f6; --fg:#181c25; --dim:#5f6a7d;
         --border:#e3e7ef; --border2:#d3d9e4; --accent:#5a43d6; --accent-soft:rgba(90,67,214,.1);
         --ok:#1a7f37; --crit:#d5323a; --high:#c25e0e; --med:#9a6700; --low:#0a63c9; --info:#0a63c9; }
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{font:14px/1.6 var(--sans); background:var(--bg); color:var(--fg); margin:0}
::selection{background:var(--accent-soft)}
a{color:var(--accent); text-decoration:none}
a:hover{text-decoration:underline}
code{font-family:var(--mono); font-size:11.5px; color:var(--fg); background:var(--panel2); border-radius:6px; padding:1px 5px; overflow-wrap:anywhere}
h3{font-size:13px; font-weight:700; margin:22px 0 8px}
section{scroll-margin-top:20px}

/* sidebar */
.side{position:fixed; top:0; bottom:0; left:0; width:238px; overflow-y:auto; background:var(--panel); border-right:1px solid var(--border); padding:22px 14px; z-index:10}
.side-brand{display:flex; align-items:center; gap:9px; font-weight:800; font-size:13px; letter-spacing:.16em; color:var(--fg)}
.dot{width:10px; height:10px; border-radius:3px; background:linear-gradient(135deg,#7d6bff,#c86bff); box-shadow:0 0 14px rgba(125,107,255,.45)}
.side-sub{font-family:var(--mono); font-size:12px; color:var(--accent); margin:8px 2px 20px; word-break:break-all}
.side nav{display:flex; flex-direction:column; gap:2px}
.side nav a{display:flex; justify-content:space-between; align-items:center; gap:8px; padding:7px 11px; border-radius:9px; color:var(--dim); font-size:12.5px; border:1px solid transparent}
.side nav a:hover{background:var(--panel2); color:var(--fg); border-color:var(--border); text-decoration:none}
.side nav a .n{font-family:var(--mono); font-size:10px; background:var(--panel2); border:1px solid var(--border); border-radius:20px; padding:1px 7px; color:var(--dim)}
.side-foot{margin-top:24px; padding-top:14px; border-top:1px solid var(--border); font-family:var(--mono); font-size:10px; color:var(--dim); line-height:2; word-break:break-all}

/* main column */
.main{margin-left:238px; padding:30px 38px 70px; max-width:1140px}
.head{border:1px solid var(--border); background:linear-gradient(160deg, var(--panel), var(--bg) 75%); border-radius:16px; padding:24px 26px; margin-bottom:26px}
.head .row1{display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap}
.head h1{margin:0; font-size:25px; font-weight:800; letter-spacing:-.02em}
.head h1 .dom{color:var(--accent)}
.pill{font-size:10px; font-weight:700; letter-spacing:.12em; padding:4px 11px; border-radius:20px; border:1px solid var(--border2); color:var(--dim)}
.pill.ok{color:var(--ok); border-color:rgba(65,196,107,.4); background:rgba(65,196,107,.08)}
.head .meta{margin-top:10px; font-family:var(--mono); font-size:11.5px; color:var(--dim); line-height:1.9; overflow-wrap:anywhere}
.head .meta b{color:var(--accent); font-weight:600}

/* section titles */
h2{display:flex; align-items:center; gap:10px; font-size:15px; font-weight:700; margin:42px 0 14px; padding-top:20px; border-top:1px solid var(--border)}
h2::before{content:""; width:3px; height:16px; border-radius:2px; background:var(--accent); flex:0 0 auto}
h2 .count{margin-left:auto; font-family:var(--mono); font-size:10.5px; font-weight:600; color:var(--dim); background:var(--panel); border:1px solid var(--border); border-radius:20px; padding:2px 9px}

/* stat cards */
.stats{display:grid; grid-template-columns:repeat(auto-fill, minmax(150px,1fr)); gap:10px; margin:14px 0 8px}
.stat{background:var(--panel); border:1px solid var(--border); border-radius:var(--radius); padding:14px 16px}
.stat .num{font-size:25px; font-weight:800; letter-spacing:-.02em; line-height:1.15}
.stat .lbl{margin-top:4px; font-size:9.5px; font-weight:700; text-transform:uppercase; letter-spacing:.13em; color:var(--dim)}
.stat.danger{border-color:rgba(242,89,94,.5)} .stat.danger .num{color:var(--crit)}
.stat.warn{border-color:rgba(228,193,95,.45)} .stat.warn .num{color:var(--med)}
.stat.ok{border-color:rgba(65,196,107,.4)} .stat.ok .num{color:var(--ok)}

/* tables */
table{width:100%; border-collapse:collapse; font-size:12.5px; margin-top:10px; background:var(--panel); border:1px solid var(--border); border-radius:var(--radius); overflow:hidden}
th{font-size:9.5px; font-weight:700; text-transform:uppercase; letter-spacing:.12em; color:var(--dim); text-align:left; padding:9px 12px; background:var(--panel2); border-bottom:1px solid var(--border2)}
td{padding:8px 12px; border-bottom:1px solid var(--border); vertical-align:top; text-align:left}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:rgba(125,107,255,.05)}

/* url lists + collapsible host panels */
ul.plain{list-style:none; columns:2; column-gap:26px; font-family:var(--mono); font-size:11.5px; padding:0; margin:8px 0}
ul.plain li{padding:3px 0; word-break:break-all; overflow-wrap:anywhere}
.urls{display:flex; flex-direction:column}
.urls .url-row{font-family:var(--mono); font-size:11px; line-height:1.5; padding:6px 10px; border-bottom:1px dashed var(--border); word-break:break-all; overflow-wrap:anywhere}
.urls .url-row:last-child{border-bottom:none}
.urls .url-row:hover{background:rgba(125,107,255,.05)}
.urls a{color:var(--info)}
details.url-host{background:var(--panel); border:1px solid var(--border); border-radius:var(--radius); margin-bottom:10px; overflow:hidden}
details.url-host>summary{cursor:pointer; list-style:none; padding:10px 14px; font-family:var(--mono); font-size:12px; display:flex; align-items:center; gap:9px; user-select:none}
details.url-host>summary::-webkit-details-marker{display:none}
details.url-host>summary::before{content:"›"; color:var(--accent); font-weight:700; transition:transform .12s}
details.url-host[open]>summary::before{transform:rotate(90deg)}
details.url-host>summary .count{margin-left:auto; font-family:var(--mono); font-size:10px; background:var(--panel2); border:1px solid var(--border); border-radius:20px; padding:1px 8px; color:var(--dim)}
details.url-host>.urls{border-top:1px solid var(--border); padding:4px 4px 8px}

/* badges / callouts */
.badge{display:inline-block; padding:2px 9px; border-radius:20px; font-size:9.5px; font-weight:700; text-transform:uppercase; letter-spacing:.1em}
.badge.critical{background:rgba(242,89,94,.14); color:#ff9296}
.badge.high{background:rgba(255,154,77,.14); color:#ffb072}
.badge.medium{background:rgba(228,193,95,.14); color:#ecd68a}
.badge.low{background:rgba(88,166,255,.14); color:#8ec2ff}
@media (prefers-color-scheme: light){
  .badge.critical{color:#b3222a} .badge.high{color:#a34e00} .badge.medium{color:#7a5b00} .badge.low{color:#084d9e}
  .dot{background:linear-gradient(135deg,#5a43d6,#a24bd8)}
}
.empty{color:var(--dim); font-style:italic; margin:10px 0}
.callout{border:1px solid var(--border2); border-left:3px solid var(--accent); background:var(--panel); border-radius:10px; padding:12px 16px; margin:12px 0; font-size:13px}
.more-note{color:var(--dim); font-size:11.5px; font-style:italic; background:var(--panel); border:1px dashed var(--border2); border-radius:9px; padding:8px 12px; margin-top:8px}
.mono{font-family:var(--mono); font-size:11.5px}

footer{margin-top:56px; padding:18px 2px 0; border-top:1px solid var(--border); color:var(--dim); font-size:11.5px}

@media (max-width:920px){.side{display:none}.main{margin-left:0; padding:18px}}
@media print{.side{display:none}.main{margin:0; padding:0; max-width:none} h2{page-break-after:avoid}}
"""


def esc(s):
    return html_mod.escape("" if s is None else str(s), quote=True)


def render_report(R):
    M, S = R["meta"], R["stats"]
    o = []
    A = o.append
    sections = [("vulncand", "Vulnerability candidates", len(R["vuln_candidates"])),
                ("fuzz", "FUZZ templates", len(R["urls"]["fuzz"])),
                ("cves", "CVE findings", len(R["cve_fingerprint"]) + len(R["cve_version"])),
                ("takeovers", "Takeovers", len(R["takeovers"])),
                ("tech", "Technologies", len(R["tech"])),
                ("subs", "Subdomains", len(R["subdomains"])),
                ("live", "Live hosts", S["live_hosts"]),
                ("dns", "DNS", len(R["dns"])),
                ("dnsrec", "DNS records", sum(len(v) for v in R.get("dns_records", {}).values())),
                ("rdap", "WHOIS", 1 if R.get("rdap") else 0),
                ("buckets", "Buckets", len(R["buckets"])),
                ("blacklists", "Blacklists", len(R.get("blacklist", {}).get("hits", []))),
                ("contacts", "Contacts", len(R.get("contacts", {}).get("emails", []))
                 + len(R.get("contacts", {}).get("socials", []))),
                ("ports", "Ports", len(R["ports"])),
                ("screens", "Screenshots", len(R["screens"])),
                ("interest", "URLs", S["allpath"]),
                ("wordlists", "Wordlists", S["wl_paths"])]
    A('<!doctype html><html lang="en"><head><meta charset="utf-8"/>'
      '<meta name="viewport" content="width=device-width,initial-scale=1"/>')
    A('<title>RECONX — %s</title><style>%s</style></head><body>' % (esc(M["domain"]), CSS))
    A('<aside class="side"><div class="side-brand"><span class="dot"></span>RECONX</div>')
    A('<div class="side-sub">%s</div><nav>' % esc(M["domain"]))
    for a, n, c in sections:
        A('<a href="#%s"><span>%s</span><span class="n">%s</span></a>' % (a, esc(n), esc(c)))
    A("</nav>")
    A('<div class="side-foot">scan %s<br>%s &middot; passive recon</div></aside>'
      % (esc(M["scan_id"]), esc(M["started"][:10])))
    A('<main class="main">')
    A('<header class="head"><div class="row1">'
      '<h1>Attack surface — <span class="dom">%s</span></h1>'
      '<span class="pill ok">COMPLETED</span></div>' % esc(M["domain"]))
    A('<div class="meta">scan <b>%s</b> &nbsp;&middot;&nbsp; started %s &nbsp;&middot;&nbsp; generated %s &nbsp;&middot;&nbsp; sources %s</div></header>'
      % (esc(M["scan_id"]), esc(M["started"]), esc(M["generated"]),
         esc(", ".join("%s=%d" % (k, v) for k, v in sorted(M["sources"].items()) if v))))

    A('<section><h2>Headline numbers</h2><div class="stats">')
    boxes = [("Subdomains", S["subdomains"], ""), ("Resolved hosts", S["resolved"], ""),
             ("HTTP-live hosts", S["live_hosts"], "ok"), ("HTTP endpoints", S["endpoints"], ""),
             ("Unique IPs", S["unique_ips"], ""),
             ("Vuln candidates", S["vuln_candidates"], "danger" if S["vuln_candidates"] else ""),
             ("FUZZ templates", S["fuzz_templates"], ""),
             ("CVE rows (unverified)", S["cve_rows"], ""),
             ("Version-backed CVEs", S["cve_version"], "warn" if S["cve_version"] else ""),
             ("Takeover candidates", S["takeovers"], "danger" if S["takeovers"] else ""),
             ("Emails", S["emails"], ""), ("Social links", S["socials"], ""),
             ("Blacklist hits", S["blacklist_hits"], "danger" if S["blacklist_hits"] else ""),
             ("Buckets found", S["buckets"], "warn" if S["buckets"] else ""),
             ("Unique technologies", S["tech_unique"], ""), ("Tech detections", S["tech_detections"], ""),
             ("InternetDB IPs", S["internetdb_ips"], ""), ("All paths", S["allpath"], ""),
             ("Docs (pdf/docx)", S["docs"], ""), ("JS files", S["js"], ""),
             ("URL params", S["params"], ""), ("Wordlist paths", S["wl_paths"], ""),
             ("Param wordlist", S["wl_params"], "")]
    for lbl, num, cls in boxes:
        A('<div class="stat %s"><div class="num">%s</div><div class="lbl">%s</div></div>' % (cls, esc(num), esc(lbl)))
    A("</div></section>")

    # --- vuln candidates ---
    A('<a id="vulncand"></a><section><h2>Vulnerability candidates <span class="count">%d</span></h2>' % len(R["vuln_candidates"]))
    A('<div class="callout"><b>Heuristic candidates — NOT verified vulnerabilities.</b> '
      'URL + parameter pairs matching known bug-class patterns. Confirm in Burp Repeater before reporting.</div>')
    if R["vuln_candidates"]:
        A('<table><thead><tr><th>Classes</th><th>URL</th><th>Param</th><th>Value</th><th>Conf.</th><th>Suggested manual test</th></tr></thead><tbody>')
        for v in R["vuln_candidates"]:
            joined = " ".join(v["classes"]).lower()
            if "idor" in joined or "command" in joined:
                sev = "high"
            elif any(k in joined for k in ("sqli", "lfi", "ssrf", "redirect")):
                sev = "medium"
            else:
                sev = "low"
            A('<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>'
              % (sev, esc(", ".join(v["classes"])), esc(v["url"]), esc(v["param"]),
                 esc(v["value"]), esc(v["confidence"]), esc(v["test"])))
        A("</tbody></table>")
    else:
        A('<p class="empty">No parameterised URLs discovered in the corpus.</p>')
    A("</section>")

    # --- FUZZ templates ---
    A('<a id="fuzz"></a><section><h2>FUZZ templates <span class="count">%d</span></h2>' % len(R["urls"]["fuzz"]))
    A('<p class="more-note">Every discovered parameter gets a template with its value replaced by <code>FUZZ</code> — feed to ffuf / Burp Intruder.</p>')
    fuzz_groups = defaultdict(list)
    for u in R["urls"]["fuzz"]:
        fuzz_groups[urllib.parse.urlparse(u).hostname or "?"].append(u)
    shown = 0
    for host, items in sorted(fuzz_groups.items()):
        if shown >= 400:
            break
        A('<details class="url-host" open><summary>%s <span class="count">%d</span></summary><div class="urls">' % (esc(host), len(items)))
        for u in items[:400 - shown]:
            A('<div class="url-row"><code>%s</code></div>' % esc(u))
            shown += 1
        A("</div></details>")
    A("</section>")

    # --- CVEs ---
    A('<a id="cves"></a><section><h2>CVE findings <span class="count">%d</span></h2>' % (len(R["cve_fingerprint"]) + len(R["cve_version"])))
    A('<div class="callout"><b>These are NOT verified vulnerabilities.</b> Tier B = technology-fingerprint matches '
      '(same methodology as the original Foxrco report — expect heavy false positives). '
      'Tier A fired only because a concrete version string was observed.</div>')
    if R["cve_version"]:
        A('<h3 style="font-size:14px">Tier A — version-backed (higher confidence)</h3>'
          '<table><thead><tr><th>Severity</th><th>CVE</th><th>Host</th><th>Tech</th><th>Version</th><th>Reason</th></tr></thead><tbody>')
        for r in R["cve_version"][:200]:
            A('<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td>%s <code>%s</code></td><td>%s</td></tr>'
              % (esc(r["severity"]), esc(r["severity"]), esc(r["cve"]), esc(r["host"]),
                 esc(r["tech"]), esc(r["version"]), esc(r["summary"])))
        A("</tbody></table>")
    else:
        A('<p class="empty">No version-backed matches (no versions were disclosed).</p>')
    A('<h3 style="font-size:14px">Tier B — fingerprint-matched (treat as noise)</h3>'
      '<table><thead><tr><th>Severity</th><th>CVE</th><th>Host</th><th>Tech</th><th>Version</th><th>Notes</th></tr></thead><tbody>')
    for r in R["cve_fingerprint"][:800]:
        A('<tr><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td>%s <code>%s</code></td><td>%s</td></tr>'
          % (esc(r["severity"]), esc(r["severity"]), esc(r["cve"]), esc(r["host"]),
             esc(r["tech"]), esc(r["version"]), esc(r["summary"])))
    A("</tbody></table></section>")

    # --- takeovers ---
    A('<a id="takeovers"></a><section><h2>Takeover candidates <span class="count">%d</span></h2>' % len(R["takeovers"]))
    if R["takeovers"]:
        A('<table><thead><tr><th>Host</th><th>Provider</th><th>Kind</th><th>Evidence</th></tr></thead><tbody>')
        for t in R["takeovers"]:
            A("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>"
              % (esc(t["host"]), esc(t["provider"]), esc(t["kind"]), esc(t["evidence"])))
        A("</tbody></table>")
    else:
        A('<p class="empty">No takeover fingerprints matched.</p>')
    A("</section>")

    # --- tech ---
    A('<a id="tech"></a><section><h2>Technologies detected <span class="count">%d</span></h2>' % len(R["tech"]))
    if R["tech"]:
        A('<table><thead><tr><th>Host</th><th>Application</th><th>Version</th><th>Categories</th></tr></thead><tbody>')
        for t in R["tech"]:
            A('<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td><td><span style="color:var(--dim);font-size:12px">%s</span></td></tr>'
              % (esc(t["host"]), esc(t["app"]), esc(t["version"] or "—"), esc(t["categories"])))
        A("</tbody></table>")
    else:
        A('<p class="empty">No data.</p>')
    A("</section>")

    # --- subdomains ---
    A('<a id="subs"></a><section><h2>Subdomains <span class="count">%d</span></h2><ul class="plain">' % len(R["subdomains"]))
    for s in R["subdomains"]:
        A("<li>%s</li>" % esc(s))
    A("</ul></section>")

    # --- live hosts ---
    live_sorted = sorted({e["url"].split("//")[1].split("/")[0]
                          for e in R["endpoints"] if e["status"]})
    A('<a id="live"></a><section><h2>Live HTTP hosts <span class="count">%d</span></h2>' % S["live_hosts"])
    A('<ul class="plain">%s</ul>' % "".join("<li>%s</li>" % esc(h) for h in live_sorted))
    A('<h3 style="font-size:14px">Responding endpoints</h3><div class="urls">')
    for e in R["endpoints"]:
        if e["status"]:
            A('<div class="url-row"><a href="%s" target="_blank" rel="noreferrer">%s</a></div>' % (esc(e["url"]), esc(e["url"])))
    A("</div>")
    A('<h3 style="font-size:14px;margin-top:16px">Status codes</h3><div class="urls">')
    for e in R["endpoints"]:
        A('<div class="url-row"><span class="mono">%s &nbsp; %s &nbsp; %s</span></div>'
          % (esc(e["url"]), esc(e["status"]), esc(e["label"])))
    A("</div></section>")

    # --- DNS ---
    A('<a id="dns"></a><section><h2>DNS resolution <span class="count">%d</span></h2>' % len(R["dns"]))
    A('<table><thead><tr><th>Host</th><th>IPs</th><th>Attribution</th><th>Country / ISP / ASN</th></tr></thead><tbody>')
    for host in sorted(R["dns"]):
        ips = sorted(R["dns"][host])
        attrs = sorted(set(R["ip_attr"].get(ip, "?") for ip in ips))
        geos = []
        for ip in ips:
            g = R.get("ip_geo", {}).get(ip, {})
            if g:
                geos.append("%s / %s / %s" % (g.get("country", "?"),
                                              (g.get("isp") or g.get("org") or "?")[:30],
                                              g.get("as", "?")))
        A("<tr><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td><code>%s</code></td></tr>"
          % (esc(host), esc(", ".join(ips)), esc(", ".join(attrs)),
             esc(" | ".join(dict.fromkeys(geos)) or "—")))
    A("</tbody></table>")
    if R["unresolved"]:
        A('<h3 style="font-size:14px">Unresolved (%d)</h3><ul class="plain">%s</ul>'
          % (len(R["unresolved"]), "".join("<li>%s</li>" % esc(h) for h in R["unresolved"])))
    A("</section>")

    # --- DNS records & zone transfer ---
    A('<a id="dnsrec"></a><section><h2>DNS records &amp; zone transfer</h2>')
    drec = R.get("dns_records", {})
    plain = {k: v for k, v in drec.items() if k != "AXFR"}
    if plain:
        A('<table><thead><tr><th>Type</th><th>Records</th></tr></thead><tbody>')
        for k, vals in sorted(plain.items()):
            A("<tr><td><b>%s</b></td><td><code>%s</code></td></tr>"
              % (esc(k), esc(" &nbsp;|&nbsp; ".join(vals))[:1200]))
        A("</tbody></table>")
    else:
        A('<p class="empty">No records retrieved (DoH unreachable or --no-dnsrecords).</p>')
    axfr = drec.get("AXFR", [])
    if axfr:
        A('<h3 style="font-size:14px">AXFR zone-transfer attempts</h3>'
          '<table><thead><tr><th>NS</th><th>IP</th><th>Result</th></tr></thead><tbody>')
        for a in axfr:
            badge = ' <span class="badge critical">critical</span>' if a.get("severity") == "critical" else ""
            A('<tr><td><code>%s</code></td><td><code>%s</code></td><td>%s%s</td></tr>'
              % (esc(a.get("ns", "?")), esc(a.get("ip", "?")), esc(a.get("result", "")), badge))
        A("</tbody></table>")
    A("</section>")

    # --- WHOIS / RDAP ---
    A('<a id="rdap"></a><section><h2>WHOIS (RDAP)</h2>')
    rd = R.get("rdap", {})
    if rd:
        if isinstance(rd.get("expires_in_days"), int) and rd["expires_in_days"] < 90:
            A('<div class="callout"><b>Domain expires in %d days (%s)</b> — short expiry is a hijack/watch window.</div>'
              % (rd["expires_in_days"], esc(rd.get("expires", ""))))
        A('<table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>')
        for k, lbl in (("registrar", "Registrar"), ("created", "Created"),
                       ("updated", "Updated"), ("expires", "Expires")):
            if rd.get(k):
                A("<tr><td>%s</td><td><code>%s</code></td></tr>" % (lbl, esc(rd[k])))
        if rd.get("emails"):
            A("<tr><td>Registrant/abuse emails</td><td><code>%s</code></td></tr>" % esc(", ".join(rd["emails"])))
        if rd.get("nameservers"):
            A("<tr><td>Nameservers</td><td><code>%s</code></td></tr>" % esc(", ".join(rd["nameservers"])))
        if rd.get("statuses"):
            A("<tr><td>Status</td><td><code>%s</code></td></tr>" % esc(", ".join(rd["statuses"])))
        A("</tbody></table>")
    else:
        A('<p class="empty">RDAP lookup returned nothing (unsupported TLD or blocked).</p>')
    A("</section>")

    # --- Cloud buckets ---
    A('<a id="buckets"></a><section><h2>Cloud buckets <span class="count">%d</span></h2>' % len(R["buckets"]))
    if R["buckets"]:
        A('<div class="callout"><b>%d existing bucket(s) matched name patterns</b> — verify listing/permissions before reporting.</div>' % len(R["buckets"]))
        A('<table><thead><tr><th>Provider</th><th>URL</th><th>Status</th><th>Note</th></tr></thead><tbody>')
        for b in R["buckets"]:
            open_bad = ' <span class="badge critical">open</span>' if "PUBLIC LISTING" in b["note"] else ""
            A("<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s%s</td></tr>"
              % (esc(b["kind"]), esc(b["url"]), b["status"], esc(b["note"]), open_bad))
        A("</tbody></table>")
        A('<p class="more-note">Bucket names are <b>global</b> — generic names may collide with unrelated parties. '
          'Confirm the contents belong to the target before attributing. 403 = exists but listing denied.</p>')
    else:
        A('<p class="empty">No existing buckets matched (S3/GCS/Azure/DO × 20 name patterns).</p>')
    A("</section>")

    # --- Blacklists / reputation ---
    bl = R.get("blacklist", {})
    hits, uh = bl.get("hits", []), bl.get("urlhaus")
    A('<a id="blacklists"></a><section><h2>Blacklists &amp; reputation</h2>')
    if hits:
        A('<div class="callout"><b>%d DNSBL hit(s)</b> — confirm before reporting (dynamic-IP false positives are common).</div>' % len(hits))
        A('<table><thead><tr><th>IP</th><th>Zone</th><th>Code</th></tr></thead><tbody>%s</tbody></table>'
          % "".join('<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td></tr>'
                    % (esc(x["ip"]), esc(x["zone"]), esc(x["code"])) for x in hits))
    elif bl.get("checked"):
        A('<p style="color:var(--ok)">✓ Clean — %d DNSBL lookups across %d zones returned no listings.</p>'
          % (bl["checked"], len(DNSBL_ZONES)))
    if uh:
        A('<div class="callout"><b>abuse.ch URLhaus:</b> domain flagged with %d URL(s). Sample: <code>%s</code></div>'
          % (uh["url_count"], esc(" · ".join(uh["sample"][:2]))))
    if not hits and not uh:
        A('<p class="more-note">URLhaus: no live malware URLs referencing this domain.</p>')
    A("</section>")

    # --- Contacts & identifiers ---
    ct = R.get("contacts", {})
    A('<a id="contacts"></a><section><h2>Contacts &amp; identifiers</h2>')
    if ct.get("emails"):
        A('<h3 style="font-size:14px">Email addresses (%d)</h3><ul class="plain">%s</ul>'
          % (len(ct["emails"]), "".join("<li>%s</li>" % esc(e) for e in ct["emails"])))
    if ct.get("socials"):
        A('<h3 style="font-size:14px">Social / code links (%d)</h3><ul class="plain">%s</ul>'
          % (len(ct["socials"]), "".join("<li>%s</li>" % esc(s) for s in ct["socials"])))
    if ct.get("analytics"):
        A('<h3 style="font-size:14px">Analytics / tag IDs</h3><ul class="plain">%s</ul>'
          % "".join("<li>%s</li>" % esc(a) for a in ct["analytics"]))
    if ct.get("pdf_meta"):
        A('<h3 style="font-size:14px">PDF metadata (first %d docs)</h3><table><thead><tr><th>Document</th><th>Producer</th><th>Creator</th><th>Author</th></tr></thead><tbody>%s</tbody></table>'
          % (len(ct["pdf_meta"]),
             "".join('<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>'
                     % (esc(p["url"][:90]), esc(p["producer"]), esc(p["creator"]), esc(p["author"]))
                     for p in ct["pdf_meta"])))
    if not any((ct.get("emails"), ct.get("socials"), ct.get("analytics"), ct.get("pdf_meta"))):
        A('<p class="empty">Nothing extracted from crawled content.</p>')
    A("</section>")

    # --- ports ---
    A('<a id="ports"></a><section><h2>Open ports &amp; services (Shodan InternetDB, free tier) <span class="count">%d</span></h2>' % len(R["ports"]))
    if R["ports"]:
        A('<p class="more-note">internetdb.shodan.io per-IP observations — may be stale.</p><ul class="plain">')
        for line in R["ports"][:600]:
            A("<li>%s</li>" % esc(line))
        A("</ul>")
    else:
        A('<p class="empty">No data (InternetDB skipped or nothing reported).</p>')
    A("</section>")

    # --- screenshots (gowitness-style gallery, embedded) ---
    A('<a id="screens"></a><section><h2>Screenshots <span class="count">%d</span></h2>' % len(R["screens"]))
    if R["screens"]:
        A('<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px">')
        for s in R["screens"]:
            cap = "%s — %s %s (%d KB)" % (s["url"], s["status"], esc(s["label"]), s["bytes"] // 1024)
            try:
                if os.path.getsize(s["file"]) <= M.get("embed_max_kb", 800) * 1024:
                    with open(s["file"], "rb") as fh:
                        b64 = base64.b64encode(fh.read()).decode("ascii")
                    A('<figure style="margin:0;background:var(--soft);border:1px solid var(--border);border-radius:6px;padding:6px">'
                      '<img alt="%s" src="data:image/png;base64,%s" style="width:100%%;height:auto;border-radius:3px;display:block">'
                      '<figcaption class="mono" style="font-size:10px;color:var(--dim);margin-top:4px;word-break:break-all">%s</figcaption></figure>'
                      % (esc(s["url"]), b64, cap))
                else:
                    A('<figure style="margin:0;background:var(--soft);border:1px solid var(--warn);border-radius:6px;padding:8px">'
                      '<div class="mono" style="font-size:11px">%s</div>'
                      '<figcaption class="mono" style="font-size:10px;color:var(--dim);margin-top:4px">Image too large to embed (%d KB) — saved as <code>%s</code></figcaption></figure>'
                      % (esc(s["url"]), s["bytes"] // 1024, esc(s["file"])))
            except Exception:
                pass
        A("</div>")
        A('<p class="more-note">PNGs are also saved in <code>%s</code>. Oversized captures stay as files (raise --embed-max-kb to embed them).</p>'
          % esc(os.path.join(M.get("args", {}).get("out", "reconx_reports"), "screenshots")))
    else:
        A('<p class="empty">No screenshots captured (browser not found, --no-screens, or no live endpoints).</p>')
    A("</section>")

    # --- interesting urls ---
    A('<a id="interest"></a><section><h2>Interesting URLs (passive corpus)</h2>')
    for key, label in [("allpath", "allpath"), ("doc", "doc"), ("js", "js"),
                       ("nodemodule", "nodemodule"), ("otherfile", "otherfile"),
                       ("param_full", "param-full"), ("paramsuniq", "paramsuniq")]:
        items = R["urls"].get(key, [])
        A('<h3 style="font-size:14px;margin-top:20px">%s <span class="count">%d</span></h3>' % (esc(label), len(items)))
        if not items:
            A('<p class="empty">No data.</p>')
            continue
        if key == "paramsuniq":
            A('<ul class="plain">%s</ul>' % "".join("<li>%s</li>" % esc(i) for i in items[:200]))
            continue
        groups = defaultdict(list)
        for u in items:
            if "://" not in u:
                u = "http://" + u
            groups[urllib.parse.urlparse(u).hostname or "?"].append(u)
        shown, capn = 0, 250
        for host, arr in sorted(groups.items()):
            if shown >= capn:
                break
            A('<details class="url-host" open><summary>%s <span class="count">%d</span></summary><div class="urls">' % (esc(host), len(arr)))
            for u in arr[:capn - shown]:
                A('<div class="url-row"><a href="%s" target="_blank" rel="noreferrer">%s</a></div>' % (esc(u), esc(u)))
                shown += 1
            A("</div></details>")
        if len(items) > shown:
            A('<p class="more-note">…%d more (see JSON export)</p>' % (len(items) - shown))
    A("</section>")

    # --- wordlists ---
    A('<a id="wordlists"></a><section><h2>Generated wordlists <span class="count">%d</span></h2>'
      '<p>Path wordlist: <strong>%d</strong> entries &middot; Parameter wordlist: <strong>%d</strong> entries. Files: <code>%s</code>, <code>%s</code></p>'
      % (len(R["wordlists"]["paths"]), len(R["wordlists"]["paths"]), len(R["wordlists"]["params"]),
         esc(M.get("paths_file", "")), esc(M.get("params_file", ""))))
    A('<h3 style="font-size:14px">Top parameters</h3><ul class="plain">%s</ul>' %
      "".join("<li>%s</li>" % esc(p) for p in R["wordlists"]["params"][:80]))
    A("</section>")

    A('<footer>RECONX passive recon &middot; %s &middot; %s &middot; CVE tier B rows are fingerprint matches, not verified findings &middot; no exploitation performed</footer>'
      % (esc(M["domain"]), esc(M["generated"])))
    A("</main>")
    A("</body></html>")
    return "\n".join(o)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def norm_domain(d):
    d = re.sub(r"^https?://", "", d.strip().lower())
    return d.rstrip("/").split("/")[0]


def valid_host(h, domain):
    h = h.lower().strip().lstrip("*.").strip(".")
    if not h:
        return False
    return bool(re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)*$", h)) and \
        (h == domain or h.endswith("." + domain))


def iso(t):
    return datetime.datetime.utcfromtimestamp(t).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def main():
    ap = argparse.ArgumentParser(
        description="RECONX — passive recon + vuln-candidate discovery (Foxrco-style report)")
    ap.add_argument("domain")
    ap.add_argument("--out", default="reconx_reports")
    ap.add_argument("--threads", type=int, default=25)
    ap.add_argument("--timeout", type=int, default=12)
    ap.add_argument("--quick", action="store_true", help="caps for a fast test run")
    ap.add_argument("--no-probe", action="store_true", help="enum + DNS only")
    ap.add_argument("--no-internetdb", action="store_true", help="skip Shodan InternetDB")
    ap.add_argument("--max-cdx", type=int, default=None)
    ap.add_argument("--max-ipdb", type=int, default=None)
    ap.add_argument("--no-screens", action="store_true", help="skip screenshots (default: capture every live endpoint)")
    ap.add_argument("--max-screens", type=int, default=150, help="max screenshots per scan")
    ap.add_argument("--embed-max-kb", type=int, default=800, help="embed screenshots below this size in the HTML (bigger ones stay as files)")
    ap.add_argument("--no-geo", action="store_true", help="skip ip-api.com geo/ASN batch")
    ap.add_argument("--no-dnsrecords", action="store_true", help="skip DoH records + AXFR")
    ap.add_argument("--no-blacklist", action="store_true", help="skip DNSBL + URLhaus checks")
    ap.add_argument("--no-buckets", action="store_true", help="skip S3/GCS/Azure/DO bucket finder")
    args = ap.parse_args()

    domain = norm_domain(args.domain)
    if not re.match(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", domain):
        print("[reconx] invalid domain: %r" % domain, file=sys.stderr)
        sys.exit(1)

    cap_cdx = args.max_cdx or (300 if args.quick else 3000)
    cap_ipdb = args.max_ipdb or (20 if args.quick else 60)

    def log(m):
        print("[reconx] " + m, file=sys.stderr, flush=True)

    t0 = time.time()
    scan_id = time.strftime("%Y%m%dT%H%M%S") + "-" + "".join(random.choices("abcdefgh0123456789", k=6))

    # ---- 1. passive enum ----
    log("passive subdomain enumeration for %s" % domain)
    subs = {domain}
    src_counts = {}
    try:
        c = enum_crtsh(domain)
    except Exception as e:
        c = set()
        log("  crt.sh failed: %s" % e)
    src_counts["crt.sh"] = len(c)
    log("  crt.sh: %d" % len(c))
    cs_hosts = enum_certspotter(domain)
    src_counts["certspotter"] = len(cs_hosts)
    log("  certspotter: %d" % len(cs_hosts))
    wb_hosts, wb_urls = wayback_cdx(domain, cap_cdx)
    src_counts["wayback"] = len(wb_hosts)
    log("  wayback: %d hosts / %d urls" % (len(wb_hosts), len(wb_urls)))
    h = enum_hackertarget(domain)
    src_counts["hackertarget"] = len(h)
    log("  hackertarget: %d" % len(h))
    r = enum_rapiddns(domain)
    src_counts["rapiddns"] = len(r)
    log("  rapiddns: %d" % len(r))
    o_hosts, o_urls = enum_otx(domain, 1 if args.quick else 3)
    src_counts["otx"] = len(o_hosts)
    log("  otx: %d hosts / %d urls" % (len(o_hosts), len(o_urls)))
    # --- SpiderFoot-style free sources ---
    u_hosts, u_urls = enum_urlscan(domain)
    src_counts["urlscan"] = len(u_hosts)
    log("  urlscan: %d hosts / %d urls" % (len(u_hosts), len(u_urls)))
    rb_hosts = enum_robtex(domain)
    src_counts["robtex"] = len(rb_hosts)
    log("  robtex: %d" % len(rb_hosts))
    all_hosts = {h for h in (subs | c | cs_hosts | wb_hosts | h | o_hosts | u_hosts | rb_hosts) if valid_host(h, domain)}
    all_hosts.add(domain)
    log("total unique hosts: %d" % len(all_hosts))

    # ---- 2. DNS ----
    log("resolving DNS ...")
    dns_map, canon_map = resolve_all(all_hosts, args.threads)
    unresolved = sorted(all_hosts - set(dns_map))
    uniq_ips = sorted({ip for ips in dns_map.values() for ip in ips})
    attr_map = {ip: ip_attr(ip) for ip in uniq_ips}
    log("resolved %d hosts / %d unique IPs" % (len(dns_map), len(uniq_ips)))

    # ---- 3. probe ----
    endpoints, live_hosts, bodies = [], set(), {}
    if not args.no_probe:
        log("HTTP probing %d hosts (http+https) ..." % len(all_hosts))
        endpoints = probe_hosts(all_hosts, args.timeout, args.threads)
        live_hosts = {e["url"].split("//")[1].split("/")[0] for e in endpoints if e["status"]}
        log("  %d hosts responding" % len(live_hosts))
        bodies = fetch_bodies(live_hosts, args.timeout, args.threads)

    # ---- URL corpus ----
    urls = list(dict.fromkeys(wb_urls + o_urls + u_urls))
    for h, body in bodies.items():
        for m in re.finditer(r'(?:src|href)="([^"#]+)"', body["body"]):
            u = urllib.parse.urljoin(body["final_url"], m.group(1))
            if domain in u:
                urls.append(u)
    for h in sorted(live_hosts)[: (8 if args.quick else 40)]:
        for path in ("/robots.txt", "/sitemap.xml"):
            rr = http_get("https://%s%s" % (h, path), 8, opener=OPENER_NOFOLLOW)
            if rr["status"] == 200 and rr["body"]:
                txt = rr["body"].decode("utf-8", "replace")
                urls.append("https://%s%s" % (h, path))
                if path.endswith("sitemap.xml"):
                    urls.extend([loc.strip() for loc in re.findall(r"<loc>([^<]+)</loc>", txt) if domain in loc])
                else:
                    for m in re.finditer(r"^sitemap:\s*(\S+)", txt, re.M | re.I):
                        urls.append(m.group(1))
    urls = list(dict.fromkeys(urls))
    log("URL corpus: %d urls" % len(urls))

    # ---- classify + URL hits index ----
    url_cats, param_list = classify_urls(urls, domain)
    URL_HITS = defaultdict(list)
    for u in urls:
        URL_HITS[urllib.parse.urlparse(u).hostname or ""].append(u)

    # ---- tech ----
    host_techs = {}
    for h in sorted(all_hosts):
        ep = next((e for e in endpoints if h in e["url"] and e["status"]), None)
        body = bodies.get(h, {}).get("body", "")
        tl = detect_tech(h, ep, body, URL_HITS.get(h, []), dns_map)
        if tl:
            host_techs[h] = tl

    # ---- CVEs ----
    ver_rows, fp_rows = build_cve_rows(host_techs)

    # ---- takeovers ----
    log("takeover fingerprint check ...")
    takeover_hits = check_takeovers(bodies, canon_map)

    # ---- InternetDB ----
    ipdb = {}
    if not args.no_internetdb and uniq_ips:
        log("Shodan InternetDB (cap %d IPs) ..." % cap_ipdb)
        ipdb = pull_internetdb(uniq_ips, cap_ipdb)
    ports_rows = []
    for ip, d in sorted(ipdb.items()):
        for pnum in (d.get("ports") or []):
            ports_rows.append("%s - %d/tcp" % (ip, pnum))
        for c in (d.get("vulns") or [])[:8]:
            ports_rows.append("%s - %s (InternetDB vuln flag)" % (ip, c))

    # ---- enrichment (SpiderFoot-style free modules) ----
    log("enrichment: DNS records / AXFR / RDAP / geo / buckets / blacklists / contacts ...")
    dnsrec, axfr = {}, []
    if not args.no_dnsrecords:
        dnsrec = dns_records(domain)
        ns_names = [n.split()[0] if " " in n else n for n in dnsrec.get("NS", [])]
        if ns_names:
            axfr = axfr_check(domain, ns_names)
            log("  AXFR attempts: %d NS checked" % len(axfr))
    rdap_info = rdap_lookup(domain)
    if rdap_info:
        log("  RDAP: registrar=%s expires=%s" % (rdap_info.get("registrar") or "?",
                                                 rdap_info.get("expires") or "?"))
    geo = {} if args.no_geo else ip_geo_batch(uniq_ips, 100)
    if geo:
        log("  ip-api geo: %d IPs enriched" % len(geo))
    if args.no_blacklist:
        bl_hits, urlhaus, bl_checked = [], None, 0
    else:
        bl_hits, urlhaus, bl_checked = blacklist_checks(domain, uniq_ips, 25)
        log("  blacklists: %d lookups, %d hits" % (bl_checked, len(bl_hits)))
    buckets = [] if args.no_buckets else bucket_probe(domain)
    if buckets:
        log("  buckets: %d existing!" % len(buckets))
    contacts = extract_contacts(bodies, url_cats["doc"])
    log("  contacts: %d emails, %d socials, %d analytics IDs" %
        (len(contacts["emails"]), len(contacts["socials"]), len(contacts["analytics"])))

    # ---- wordlists + outputs ----
    wl_paths, wl_params = build_wordlists(urls)
    os.makedirs(args.out, exist_ok=True)
    base = os.path.join(args.out, "reconx-%s-%s" % (domain, scan_id))
    with open(base + "-paths.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(wl_paths))
    with open(base + "-params.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(wl_params))

    # ---- screenshots (gowitness-style: every live endpoint, embedded in report) ----
    screenshots = []
    if not args.no_screens and endpoints:
        targets = [(e["url"], e["status"], e["label"])
                   for e in endpoints if e["status"]][: args.max_screens]
        if targets:
            log("capturing %d screenshots with headless browser ..." % len(targets))
            screenshots = take_screenshots(targets, args.out)
            log("  captured %d PNGs" % len(screenshots))
        else:
            log("no responding endpoints to screenshot")

    vuln_rows = build_vuln_candidates(url_cats["param_full"])
    tech_unique = sorted({t["app"] for tl in host_techs.values() for t in tl})
    stats = {"subdomains": len(all_hosts), "resolved": len(dns_map),
             "live_hosts": len(live_hosts), "endpoints": len(endpoints),
             "unique_ips": len(uniq_ips), "vuln_candidates": len(vuln_rows),
             "fuzz_templates": len(url_cats["fuzz"]), "cve_rows": len(fp_rows),
             "cve_version": len(ver_rows), "takeovers": len(takeover_hits),
             "tech_unique": len(tech_unique),
             "tech_detections": sum(len(t) for t in host_techs.values()),
             "internetdb_ips": len(ipdb), "allpath": len(url_cats["allpath"]),
             "docs": len(url_cats["doc"]), "js": len(url_cats["js"]),
             "params": len(param_list), "wl_paths": len(wl_paths),
             "wl_params": len(wl_params), "emails": len(contacts["emails"]),
             "socials": len(contacts["socials"]), "blacklist_hits": len(bl_hits),
             "buckets": len(buckets)}

    R = {"meta": {"domain": domain, "scan_id": scan_id, "started": iso(t0),
                  "generated": iso(time.time()), "args": vars(args),
                  "sources": src_counts, "paths_file": base + "-paths.txt",
                  "params_file": base + "-params.txt",
                  "embed_max_kb": args.embed_max_kb,
                  "note": "Passive recon only. CVE tier B rows are fingerprint/label matches (NOT verified vulnerabilities); vuln candidates are heuristics to guide manual testing."},
         "stats": stats, "subdomains": sorted(all_hosts), "unresolved": unresolved,
         "dns": {h: sorted(v) for h, v in dns_map.items()}, "ip_attr": attr_map,
         "endpoints": endpoints,
         "tech": [{"host": h, "app": t["app"], "version": t.get("version", ""),
                   "categories": t.get("categories", "")}
                  for h, tl in host_techs.items() for t in tl],
         "cve_version": ver_rows, "cve_fingerprint": fp_rows,
         "takeovers": takeover_hits, "ports": sorted(set(ports_rows)),
         "urls": {k: sorted(v) for k, v in url_cats.items()},
         "vuln_candidates": vuln_rows,
         "wordlists": {"paths": wl_paths, "params": wl_params},
         "screens": screenshots,
         "dns_records": dict(dnsrec, AXFR=axfr), "rdap": rdap_info,
         "ip_geo": geo, "buckets": buckets,
         "blacklist": {"hits": bl_hits, "urlhaus": urlhaus, "checked": bl_checked},
         "contacts": contacts}

    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(R, f, indent=1, ensure_ascii=False, default=str)
    with open(base + ".html", "w", encoding="utf-8") as f:
        f.write(render_report(R))

    log("DONE in %.0fs" % (time.time() - t0))
    log("report  : %s" % (base + ".html"))
    log("json    : %s" % (base + ".json"))
    log("wordlists: %s-paths.txt / %s-params.txt" % (base, base))


if __name__ == "__main__":
    main()
