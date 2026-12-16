# TRUSTLENS – Smart Website Fraud Detection System

**TRUSTLENS** is an AI-powered website fraud and phishing detection web application built with **HTML/CSS/JavaScript**, **Python Flask**, and **SQLite**. It helps users evaluate suspicious links before clicking by combining lexical heuristics, URL structure analysis, HTTPS/TLS certificate inspection, RDAP/WHOIS domain age lookup, a lexical machine learning risk model, and optional threat intelligence APIs.

---

## Core Capabilities

- **URL Validation & SSRF Protection**: Rejects malformed URLs and unsafe non-web schemes (`javascript:`, `data:`, `file:`) and blocks outbound probes to private/loopback network addresses.
- **Rule-Based Heuristic Analysis**: Inspects raw IP hosts, `@` authority spoofing, Punycode (`xn--`) homographs, excessive subdomains/hyphens/length, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), high-risk file extensions (`.exe`, `.apk`, etc.), phishing keywords, and brand impersonation/typosquatting.
- **HTTPS & TLS Verification**: Checks whether the URL uses HTTPS and inspects live TLS certificates when reachable. **HTTPS alone never classifies a website as safe.**
- **Domain Age Lookup**: Queries public RDAP and optional WHOIS records to detect newly registered domains. Unavailable records are clearly labeled `Unavailable` and never fabricated.
- **Optional Threat Intelligence APIs**: Supports **Google Safe Browsing API v4** and **VirusTotal API v3** when API keys are provided in `.env` (explicitly marked `Unavailable` when unconfigured or offline).
- **AI Lexical Risk Model**: Uses `scikit-learn` Logistic Regression (with a pure-Python fallback) on 14 lexical/entropy URL features to provide a bounded statistical risk signal.
- **Persistent SQLite History & Contact Form**: Saves analyzed URLs in `database/trustlens.db`, lets users view past reports or delete entries, and stores contact form submissions.

---

## Project Structure

```text
Hackathon/
├── run.py                          # Application entry point
├── requirements.txt                # Python dependencies
├── .env.example                    # Optional configuration template
├── README.md                       # Setup and documentation
├── backend/
│   ├── __init__.py
│   ├── config.py                   # Environment & app configuration
│   ├── app.py                      # Flask app factory, web routes, REST API
│   └── analyzer/
│       ├── __init__.py
│       ├── url_validator.py        # Strict URL validation & normalization
│       ├── heuristics.py           # Rule-based patterns, keywords, shorteners, brand spoofing
│       ├── network_checks.py       # SSRF-safe DNS, TLS certificate & redirect checks
│       ├── domain_intel.py         # Real RDAP / WHOIS domain registration age
│       ├── threat_intel.py         # Optional Google Safe Browsing & VirusTotal integration
│       ├── ml_classifier.py        # Lexical ML risk classifier
│       └── engine.py               # Risk score aggregation & transparency rules
├── database/
│   ├── __init__.py
│   └── db.py                       # SQLite schema & CRUD operations
├── frontend/
│   ├── templates/
│   │   ├── base.html
│   │   ├── index.html              # Home scanner, results dashboard & history
│   │   ├── about.html              # Technology & transparency commitments
│   │   └── contact.html            # Working contact form
│   └── static/
│       ├── css/styles.css          # Deep-navy cybersecurity glassmorphism theme
│       └── js/
│           ├── main.js             # Shared navigation, formatting & toasts
│           ├── analyzer.js         # Live scanner, dashboard & history CRUD
│           └── contact.js          # Contact form submission
└── tests/
    └── test_analyzer.py            # Automated unit & Flask API tests
```

---

## Local Setup Instructions

### 1. Prerequisites
- **Python 3.10 or higher** installed (`python --version`).
- `pip` package manager.

### 2. Create a Virtual Environment & Install Dependencies

On **Windows (PowerShell)**:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

On **macOS / Linux**:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Optional Environment Configuration
Copy `.env.example` to `.env` if you want to enable external threat intelligence APIs:
```powershell
Copy-Item .env.example .env
```
Add your optional keys in `.env`:
- `VIRUSTOTAL_API_KEY`
- `GOOGLE_SAFE_BROWSING_API_KEY`

> If you leave these keys blank, TRUSTLENS still runs all local lexical, AI, DNS/TLS, and RDAP checks and transparently labels unconfigured threat feeds as **Unavailable**.

### 4. Run the Application
```powershell
python run.py
```
Open your browser and visit:
**http://127.0.0.1:5000**

### 5. Run Automated Tests
```powershell
pytest
```

---

## Risk Classification Guide

- **GREEN (0–24)** — *No Major Warning Signs Detected*: No significant heuristic, TLS, or threat-feed red flags were observed. Limited automated checks still cannot guarantee absolute safety.
- **YELLOW (25–59)** — *Suspicious Indicators Found*: Patterns such as URL shorteners, unencrypted HTTP, newly registered domains, or suspicious hostname keywords were detected.
- **RED (60–100)** — *High-Risk Indicators Detected*: Strong phishing, brand-spoofing, raw-IP hosting, dangerous download extension, or confirmed threat-feed indicators were detected.
