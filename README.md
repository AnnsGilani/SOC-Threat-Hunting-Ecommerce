# E-commerce SOC Investigation — Splunk Threat Hunting Project

Self-directed SOC investigation of a simulated e-commerce web server, using Splunk Enterprise and SPL to detect, correlate, and document real attack behavior mixed into ordinary traffic.

![Dashboard overview](soc_threat_hunting_dashboard_-_e-commerce_web_logs-2026-08-02)
<!-- Full-dashboard screenshot or PDF export goes here -->

## Overview

- **Dataset:** 250,000 events, Apache Combined Log Format
- **Time range:** 14 days (6–19 Jul 2026)
- **Unique client IPs:** ~1,383
- **Tooling:** Splunk Enterprise, SPL
- **Confirmed findings:** 5 distinct attack campaigns identified and validated

The dataset is a synthetic access log built to simulate realistic e-commerce traffic — normal browsing, checkout flows, static assets, health checks — with attack campaigns woven directly into the same timeline. Attacker IPs were **not** placed in a separate address range from legitimate traffic, which meant detection had to come from behavior (request rate, payload content, response-code pattern, target endpoint) rather than a simple IP-block filter.

## Methodology

1. Established a baseline of normal web traffic (volume, status code mix, HTTP methods)
2. Identified the most active client IPs
3. Reviewed requested URIs for malicious patterns
4. Examined HTTP response codes for anomalies
5. Investigated suspicious user agents
6. Correlated timestamps and attack sequences using `timechart`
7. Validated total scope of each finding using `stats` aggregation rather than the raw event list (see note below)
8. Documented evidence and built a dashboard for ongoing monitoring

**A lesson learned along the way:** Splunk's default event list view only shows a capped page of results. Early in this investigation, eyeballing that view understated one campaign's actual duration significantly. Running `stats count, min(_time) as first, max(_time) as last by clientip` instead gave the true window every time — now a standing habit for every finding below.

## Confirmed IOC summary

| Source IP | Attack Type | Severity | Status |
|---|---|---|---|
| `111.115.221.94` | SQL Injection (automated, sqlmap) | High | Detected |
| `59.32.208.15` | Credential Brute Force (`/wp-login.php`) | Critical | Detected — 1 successful login after ~3,200 attempts |
| `167.25.135.250` | Directory Enumeration | High | Detected |
| `188.32.158.82` | Forced Browsing (Feroxbuster) | Medium | Detected |
| `89.159.44.17` | Administrative Portal Attack (Basic-Auth brute force) | Critical | Detected — 1 successful login after ~1,400 attempts |

## Detailed findings

### Finding 1 — SQL injection (`111.115.221.94`)
Automated SQL injection payloads observed in URI parameters, concentrated in a short, high-frequency window.

```spl
index=web_lab clientip="111.115.221.94" | timechart span=5m count by status
```

<!-- screenshot: screenshots/finding-1-sqli-timeline.png -->

### Finding 2 — Credential brute force (`59.32.208.15`)
Sustained POST requests against `/wp-login.php` over ~32 minutes, ~3,200 attempts, resolving in a single successful authentication immediately following the failure burst.

```spl
index=web_lab clientip="59.32.208.15" | timechart span=1m count by status
```

<!-- screenshot: screenshots/finding-2-bruteforce-timeline.png -->

### Findings 3 & 4 — Directory enumeration / forced browsing
Two independent enumeration waves against different endpoints, one identified by its Feroxbuster user-agent string.

```spl
index=web_lab (clientip="167.25.135.250" OR clientip="188.32.158.82") | timechart span=2m count by clientip
```

<!-- screenshot: screenshots/finding-3-4-enum-comparison.png -->

### Finding 5 — Administrative portal attack (`89.159.44.17`)
HTTP Basic-Auth brute force against `/admin/`. Because the target uses Basic-Auth, attempted usernames are recoverable directly from Splunk's `user` field — a stronger IOC than request volume alone.

```spl
index=web_lab clientip="89.159.44.17" | stats count by user | sort -count
```

<!-- screenshot: screenshots/finding-5-admin-usernames.png -->

## Dashboard

A Splunk Classic dashboard (`dashboard/ecommerce_soc_dashboard.xml`) consolidates all five findings alongside baseline traffic panels: a KPI strip, an overall traffic timeline, the confirmed-IOC table, and a dedicated drill-down panel per finding.

## MITRE ATT&CK Mapping

| Finding | Technique |
|---------|-----------|
| SQL Injection | Exploit Public-Facing Application (T1190) |
| Credential Brute Force | Brute Force (T1110) |
| Directory Enumeration | Reconnaissance / Active Scanning (TA0043) |
| Administrative Portal Attack | Brute Force (T1110) |

## Recommendations

- Deploy a Web Application Firewall (WAF)
- Enforce Multi-Factor Authentication on all privileged accounts
- Rate-limit authentication endpoints
- Monitor for repeated 404/403 bursts from a single source
- Detect and block known automated scanning tools by user agent
- Validate and sanitize all user input

## Key takeaways

This investigation reinforced the importance of establishing a baseline before searching for anomalies. Rather than relying solely on individual events, I learned to validate findings using statistical aggregation (`stats`) and timeline analysis (`timechart`) to accurately determine attack scope and duration. Building the dashboard also improved my ability to translate raw log data into actionable security insights.

## Repository contents

```
├── README.md
├── dashboard/
│   └── ecommerce_soc_dashboard.xml
├── screenshots/
└── report/
    └── SOC_Threat_Hunting_Investigation_Report.pdf
```

## Author

Muhammad Anas Gilani — BSCS student, working toward SOC analysis and cloud security engineering.
