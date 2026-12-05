# CERBERUS: BFSI Brand Defense & Domain Spoofing Threat Engine

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Domain Security](https://img.shields.io/badge/Security-DMARC%20%7C%20SPF%20%7C%20DKIM-red.svg)]()
[![Compliance](https://img.shields.io/badge/Compliance-RBI%20Digital%20Lending%20%7C%20Google%2FYahoo%202024-purple.svg)]()

> **Automated Threat Intelligence, Recursive SPF Auditing, and Brand Impersonation Defense Engine designed for BFSI, FinTech, and Enterprise Risk Teams.**

---

## 🛡️ Overview

In digital banking and instant credit ecosystems, domain spoofing is the primary attack vector for loan recovery fraud, fake EMI collection links, and account takeover. 

**CERBERUS** is a threat intelligence engine that actively inspects apex domains for:
1. **Recursive SPF Delegation Exposures**: Traces deep `include:` chains, uncovering rogue third-party relays and RFC 7208 10-lookup limit violations.
2. **DMARC Enforcement Posture**: Analyzes `p=none`, `p=quarantine`, and `p=reject` policies against modern sender requirements.
3. **Weaponized Typosquatting & Lookalike Discovery**: Generates BFSI-specific phishing candidate domains (e.g., `-emi`, `-loans`, `-login`, character replacements) and checks live DNS resolution for active threat infrastructure.
4. **BFSI Risk Scoring & Compliance Mapping**: Calculates a deterministic 0–100 Threat Index mapped against the **RBI Cyber Security Framework** and **Google/Yahoo Bulk Sender Requirements**.
5. **Automated Advisory Generation**: Instantly exports executive markdown briefings and structured JSON telemetry for SOC ingest.

---

## 📸 Live Terminal Operations

### CERBERUS Threat Engine & Initialization
![CERBERUS Terminal Launch](https://airtap.ai/files/blob_dV97FMf66mIShVdl4eVNmAQbb4bS/cerberus_terminal_banner.png)

### Threat Intelligence & Compliance Assessment Dashboard
![CERBERUS Threat Matrix](https://airtap.ai/files/blob_PKxKGfZkzk1wyXKPTdx27txtqBCE/cerberus_threat_matrix.png)

---

## 🚀 Key Features

- **Recursive SPF Graphing**: Recursively traverses SPF delegation chains to identify orphaned vendors or untrusted foreign relays.
- **DMARC Strictness Audit**: Flags `p=none` monitoring gaps, missing aggregate reporting (`rua=`), and partial enforcement percentages (`pct`).
- **Active Phishing Probe**: Performs multi-threaded DNS resolution against high-risk lookalike domains to catch active impersonation infrastructure before attacks hit users.
- **Enterprise Reporting**: Outputs visual Rich terminal dashboards, machine-readable JSON telemetry, and executive markdown advisories.

---

## 📊 Live Case Study: FatakPay (`fatakpay.com`)

During live passive validation of consumer lending platforms, **CERBERUS** discovered critical authentication exposures on `fatakpay.com`:
- **Rogue Third-Party SPF Delegation**: Detected `include:eloleather.com` recursively resolving to `spf1.eloleather.com` and `spf2.eloleather.com`, exposing over 150+ untrusted cloud hosting IPs to send valid mail for `@fatakpay.com`.
- **Unenforced DMARC (`p=none`)**: Receiving mail servers cannot quarantine or reject unauthorized borrower communications.
- **Live Typo Resolution**: Detected `fatapay.com` actively resolving to live external infrastructure.
- **Calculated Risk**: `100 / 100 (CRITICAL)`

---

## 🛠️ Installation & Quickstart

### 1. Clone the Repository
```bash
git clone https://github.com/kukrejaagirish/cerberus-threat-engine.git
cd cerberus-threat-engine
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run Assessment
```bash
# Interactive mode
python3 main.py

# CLI Target Assessment
python3 main.py -d fatakpay.com

# Target Assessment with custom export paths
python3 main.py -d targetbank.com --json report.json --md advisory.md
```

---

## 🖥️ Architecture & Module Structure

```
cerberus-threat-engine/
├── cerberus/
│   ├── __init__.py
│   ├── banner.py         # Rich ASCII terminal branding
│   ├── dns_scanner.py    # Recursive SPF tracer & DMARC/MX auditor
│   ├── typosquat.py      # Lookalike generator & live threat resolver
│   ├── scorer.py         # BFSI risk scoring & compliance engine
│   └── reporter.py       # Rich console dashboard & export engine
├── main.py               # CLI entrypoint
├── requirements.txt      # Project dependencies
└── README.md             # Architecture & operational guide
```

---

## 📋 Compliance Standards Reference

| Regulation / Standard | Requirement | CERBERUS Check |
|---|---|---|
| **RBI Master Direction on Digital Lending** | Protection of digital borrowers against fraudulent recovery communication | DMARC `p=reject` & SPF delegation integrity |
| **Google & Yahoo Bulk Sender (Feb 2024)** | Mandatory DMARC policy & aligned authentication for inbox delivery | Evaluates `p=`, `rua=`, and SPF qualifier |
| **RFC 7208** | Maximum 10 DNS lookup mechanisms per SPF evaluation | Automated recursive lookup counter |
| **ISO/IEC 27001:2022 Control A.8.20** | Network and domain security controls | Apex & subdomain spoofing posture |

---

## 👤 Author & Creator

**Mr. Girish Ramesh Kukreja**  
*Cybersecurity Researcher*  
- **LinkedIn**: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)  
- **GitHub**: [@kukrejaagirish](https://github.com/kukrejaagirish)  
- **Email**: [kukrejaagirish@gmail.com](mailto:kukrejaagirish@gmail.com)

---

## ⚖️ License
This project is open-source under the [MIT License](LICENSE).
