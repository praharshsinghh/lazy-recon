# RECONX — lazy-recon

Passive attack-surface recon + vulnerability-candidate discovery in a **single Python file**.
Generates a Foxrco-style single-file HTML report (dark console UI, embedded screenshot
gallery) and adds what those reports lack: vuln-candidate tagging, FUZZ templates, and
honest CVE tiers.

**Zero dependencies.** Python 3.8+ standard library only — no pip installs, works on
any machine with Python (built and tested on Windows).

```
python reconx.py ikshealth.com
```

## What it does

| Layer | Details |
|---|---|
| Subdomain enum | crt.sh (multi-attempt + atom fallback), CertSpotter CT backup, Wayback CDX, HackerTarget, RapidDNS, AlienVault OTX, URLScan, Robtex PDNS |
| DNS | Threaded resolution, CNAME capture, cloud/IP attribution, unresolved tracking |
| HTTP probing | http+https per host, true first-response statuses, Server/Location capture |
| Tech fingerprinting | ~40 detectors: WP+version, Elementor/Pro, WP Engine, Cloudflare, GAE, IIS, Kestrel, nginx+version, Rails, Next.js, HubSpot, jQuery versions, … |
| CVE matcher | Tier A: version-backed (fires only on observed versions). Tier B: fingerprint parity with the Foxrco table — every row labelled unverified |
| Ports | Shodan InternetDB (free, per-IP ports + vuln flags, no key) |
| Enrichment | DNS records (A/AAAA/MX/NS/TXT/SOA/CAA/DMARC/DKIM) via DoH, **AXFR zone-transfer attempts** (raw TCP), RDAP/WHOIS + expiry warning, IP geo/ASN (ip-api batch), S3/GCS/Azure/DO bucket finder, DNSBL ×7 + abuse.ch URLhaus, email/social/analytics-ID extraction, PDF metadata |
| Takeovers | 17 HTTP body fingerprints + CNAME orphan detection |
| Vuln candidates | SQLi / IDOR-BOLA / open-redirect / LFI / SSRF / command-injection heuristics on URL params, with evidence + suggested manual test |
| FUZZ templates | One template per parameter + all-params template (`?p=FUZZ`) for ffuf/Burp Intruder |
| Screenshots | Headless Chrome/Edge, every live endpoint by default, base64-embedded gallery in the report |
| Wordlists | Auto-generated path + parameter wordlists (.txt) |

## Usage

```
python reconx.py example.com                  # full scan
python reconx.py example.com --quick          # capped fast run
python reconx.py example.com --no-screens     # skip screenshots
python reconx.py example.com --no-probe       # enum + DNS only
python run.bat ikshealth.com                  # Windows shim, same flags
```

Common flags: `--out DIR --threads N --timeout S --max-cdx N --max-ipdb N --max-screens N
--embed-max-kb N --no-screens --no-probe --no-geo --no-dnsrecords --no-blacklist
--no-buckets --no-internetdb --screens-not-default` (screenshots are ON by default;
use `--no-screens` to skip).

## Outputs (`--out`, default `./reconx_reports`)

| File | Content |
|---|---|
| `reconx-<domain>-<scanid>.html` | Self-contained report (gallery + all sections) |
| `reconx-<domain>-<scanid>.json` | Full machine-readable results |
| `*-paths.txt` / `*-params.txt` | Wordlists |
| `screenshots/*.png` | One PNG per live endpoint |

## Ethics / scope

Passive and light-touch only: DNS, CT logs, public archives, ordinary HTTP GETs of
public pages, and screenshot capture. **No exploitation is performed.** DNSBL/AXFR/
bucket checks are read-only lookups. Only run this against domains you are authorized
to assess.

## Repo hygiene

`reports/` is git-ignored on purpose — scan output contains client engagement data and
must not be published. Add a LICENSE before making this repo public.
