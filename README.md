# E-commerce SOC Investigation — Splunk Threat Hunting Project

A self-directed Security Operations Center (SOC) investigation performed using **Splunk Enterprise** and **Search Processing Language (SPL)** to detect, investigate, and document multiple web application attacks hidden within realistic e-commerce traffic.

This project demonstrates a complete SOC investigation workflow, including threat hunting, IOC identification, timeline analysis, dashboard creation, and incident reporting.

---

# Dashboard Overview

![Dashboard Overview](soc_threat_hunting_dashboard_-_e-commerce_web_logs-2026-08-02.pdf)

---

# Project Overview

## Scenario

A simulated e-commerce company reported unusual website slowdowns and suspicious activity affecting its administrative portal. The objective was to analyze Apache web server logs, distinguish legitimate customer traffic from malicious behavior, identify Indicators of Compromise (IOCs), and produce an investigation report suitable for a SOC environment.

---

## Dataset

- **Source:** Synthetic Apache Access Logs
- **Log Format:** Apache Combined Log Format
- **Total Events:** **249,897**
- **Investigation Period:** **6 July – 19 July 2026**
- **Unique Client IPs:** **1,383**
- **Platform:** Splunk Enterprise
- **Language:** SPL (Search Processing Language)

The dataset intentionally mixes legitimate browsing activity with multiple attack campaigns, requiring behavioral analysis rather than simple IP filtering.

---

# Investigation Methodology

The investigation followed a structured SOC workflow:

1. Established a baseline of normal web traffic.
2. Identified high-volume client IPs.
3. Reviewed HTTP request methods and requested URIs.
4. Investigated abnormal HTTP response codes.
5. Correlated suspicious user agents.
6. Built attack timelines using `timechart`.
7. Validated attack scope using `stats`, `top`, and aggregation commands.
8. Documented evidence and produced an interactive Splunk dashboard.

---

# Investigation Metrics

The completed investigation identified five confirmed malicious campaigns.

- **Total Events:** 249,897
- **Unique Client IPs:** 1,383
- **Confirmed Malicious IPs:** 5
- **Malicious Events Investigated:** 13,100

![Investigation Metrics](investigationscreenshots/dashboard-overview.png)

---

# Confirmed Indicators of Compromise (IOCs)

| Source IP | Attack | Severity | Status |
|-----------|---------|----------|--------|
| **111.115.221.94** | SQL Injection | High | Confirmed |
| **59.32.208.15** | Credential Brute Force | Critical | Confirmed |
| **167.25.135.250** | Directory Enumeration | High | Confirmed |
| **188.32.158.82** | Forced Browsing (Feroxbuster) | Medium | Confirmed |
| **89.159.44.17** | Administrative Portal Attack | Critical | Confirmed |

### IOC Summary Dashboard

![IOC Summary](investigationscreenshots/ioc-summary.png)

---

# Detailed Findings

## Finding 1 — SQL Injection

**Source IP:** `111.115.221.94`

The attacker generated automated SQL injection payloads against application parameters, producing repeated HTTP 404/500 responses within a short time window.

Investigation Query

```spl
index=web_lab clientip="111.115.221.94"
| timechart span=5m count by status
```

---

## Finding 2 — Credential Brute Force

**Source IP:** `59.32.208.15`

Thousands of authentication attempts targeted `/wp-login.php`.

The attack eventually resulted in a successful login after approximately **3,200 failed attempts**, indicating compromised credentials.

Investigation Query

```spl
index=web_lab clientip="59.32.208.15"
| timechart span=1m count by status
```

---

## Findings 3 & 4 — Directory Enumeration & Forced Browsing

**Source IPs**

- `167.25.135.250`
- `188.32.158.82`

Large-scale enumeration activity targeted hidden resources and administrative endpoints.

One campaign clearly identified itself through the **Feroxbuster** user agent.

Investigation Query

```spl
index=web_lab (clientip="167.25.135.250" OR clientip="188.32.158.82")
| timechart span=2m count by clientip
```

### Attack Timelines

![Attack Timelines](investigationscreenshots/traffic-timeline.png)

---

## Finding 5 — Administrative Portal Attack

**Source IP:** `89.159.44.17`

An HTTP Basic Authentication brute-force attack targeted the `/admin/` portal.

Because Basic Authentication exposes usernames within requests, attempted usernames were extracted directly from Splunk's parsed `user` field.

Investigation Query

```spl
index=web_lab clientip="89.159.44.17"
| stats count by user
| sort -count
```
![All findings](investigationscreenshots/image 3.png)
### Attempted Usernames

![Attempted Usernames](investigationscreenshots/image 4.png)

---

# Splunk Dashboard

A custom Splunk Classic Dashboard was developed to provide continuous monitoring and visualization of investigation findings.

Dashboard panels include:

- Executive KPI Summary
- Traffic Timeline by HTTP Status
- Top Source IPs
- IOC Summary Table
- SQL Injection Timeline
- Credential Brute Force Timeline
- Directory Enumeration Timeline
- Administrative Portal Attack Timeline
- Attempted Usernames Table

Dashboard configuration:

```
dashboard/
└── ecommerce_soc_dashboard.xml
```

---

# MITRE ATT&CK Mapping

| Finding | MITRE Technique |
|----------|-----------------|
| SQL Injection | T1190 – Exploit Public-Facing Application |
| Credential Brute Force | T1110 – Brute Force |
| Directory Enumeration | TA0043 – Reconnaissance |
| Forced Browsing | T1595 – Active Scanning |
| Administrative Portal Attack | T1110 – Brute Force |

---

# Recommendations

Based on the investigation, the following security improvements are recommended:

- Deploy a Web Application Firewall (WAF)
- Enable Multi-Factor Authentication (MFA)
- Implement authentication rate limiting
- Monitor repeated HTTP 403 and 404 responses
- Detect known scanning tools via User-Agent analysis
- Sanitize and validate all user input
- Monitor administrative endpoints separately
- Generate alerts for abnormal authentication failures

---

# Skills Demonstrated

- Security Monitoring
- Threat Hunting
- Log Analysis
- IOC Identification
- Web Attack Detection
- SPL Query Development
- Timeline Correlation
- Dashboard Development
- Incident Documentation
- MITRE ATT&CK Mapping

---

# Key Takeaways

This project strengthened my understanding of real-world SOC investigations by emphasizing behavioral analysis instead of relying solely on individual log entries.

Key lessons learned include:

- Building traffic baselines before hunting threats
- Using statistical aggregation (`stats`) to validate findings
- Correlating events with `timechart`
- Identifying attacks through HTTP methods, status codes, and URI patterns
- Translating raw log data into actionable security dashboards and incident reports

---

# Repository Structure

```
.
├── README.md
├── SPL_Queries.md
├── SOC Threat Hunting Investigation Report.pdf
├── dashboard/
│   └── ecommerce_soc_dashboard.xml
└── investigationscreenshots/
    ├── dashboard-overview.png
    ├── dashboard-metrics.png
    ├── attack-timelines.png
    ├── ioc-summary.png
    └── attempted-usernames.png
```

---

# Author

**Muhammad Anas Gilani**

Computer Science Student | Aspiring SOC Analyst | Cloud Security Enthusiast

**Technologies**

- Splunk Enterprise
- Search Processing Language (SPL)
- Apache Access Logs
- SOC Investigation
- Threat Hunting
- MITRE ATT&CK
