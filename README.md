# OSINT Profiler — Intelligence Suite v2.1

![CI](https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT/actions/workflows/ci.yml/badge.svg)

A modern desktop **Open Source Intelligence (OSINT)** and digital profiling application built with **Python 3.13 + PyQt6 + QtWebEngine**. Supports **usernames, email addresses, phone numbers, IP addresses, domains, and images**, combining 30+ live collectors, cross-source identity correlation, interactive D3 visualizations, PDF/JSON dossier exports, and a tactile 3D dual-theme GUI (**Obsidian** & **Soft Sage Silk**).

---

## Key Capabilities

### Multi-Target OSINT Collection (30+ Engines)
- **Username Profiling:** Sherlock (400+ sites with HTTP status verification), GitHub, Reddit, X/Twitter (key-free public lookup), Keybase (with signed identity proofs), GitLab, Hacker News, Dev.to, Bluesky, Mastodon (multi-instance), npm, Docker Hub, PyPI (anti-bot aware), Telegram, Discord, Twitch, Pinterest, Snapchat, LinkedIn (optional cookie), Instagram (optional session), Dark Web (Ahmia), Pastebin, and Breach Aggregator.
- **Email Profiling:** Gravatar profile & linked accounts, live disposable-email detection, MX/SPF/DMARC DNS-over-HTTPS posture, Domain RDAP age, IntelX / HIBP breach checks, and paste monitoring.
- **IP Address Profiling:** Shodan InternetDB (**key-free** open ports, CVEs, hostnames, CPEs, and tags), GreyNoise Community reputation (benign RIOT vs. internet scanners), IP RDAP network ownership & abuse contacts, ipinfo.io geolocation/ASN, ip-api VPN/proxy/hosting detection, and optional AbuseIPDB/Shodan.
- **Domain Profiling:** DNS records, WHOIS/RDAP registration & domain age, SSL certificate inspection, HackerTarget subdomain discovery, HTTPS security headers & server technology fingerprinting, and resolved-host exposure.
- **Phone Profiling:** Offline `phonenumbers` E.164 normalization, country/region/timezone/carrier/line-type analysis, plus optional Numverify & IPQS enrichment.

### Cross-Source Identity Synthesis & Honest Verification
- **Automatic Identity Correlation:** Synthesizes findings across all scanned platforms to corroborate **real names**, **locations**, **associated emails**, and **verified cross-linked accounts**.
- **Zero-Guesswork Reporting:** Every module reports an honest status (`FOUND`, `NO HIT`, `SKIPPED`, `AUTH / KEY`, or `ERROR`), and Sherlock results preserve HTTP status codes (`200`, `202`, `403`, `429`) so WAF challenges and rate-limits are never misrepresented as confirmed accounts.

### Image Reconnaissance & Forensics Lab
- **Local Forensics (Offline):** EXIF/GPS metadata extraction, perceptual image hashing, Error Level Analysis (ELA) tamper detection, OCR text extraction, steganography checks, AI-generation detection, and optional DeepFace / GeoCLIP analysis.
- **Reverse Image Search:** SerpAPI (Google Lens), optional Google Cloud Vision, plus one-click Yandex / TinEye / Google Lens browser pivots.

### Modern Desktop Intelligence Suite
- **Dual 3D Themes:** Switch seamlessly between **Obsidian** (default dark) and **Soft Sage Silk** (low-glare warm linen) with consistent theming across all web panels, inline D3 Graph & Timeline modals, and native dialogs.
- **Built-in API & Session Health Diagnostics:** Live-probe all configured services in seconds and update API keys or sessions inline with instant hot-reload.
- **Security & Access Control:** Local SQLite vault with Argon2id password hashing, TOTP 2FA, security-question recovery, role-based access control (Admin / Analyst), and audit logging.
- **Exports & Batch Analysis:** One-click PDF intelligence dossiers, structured JSON exports, interactive D3 Relationship Graphs, Activity Timelines, Batch Target Scanning, and Side-by-Side Profile Comparison.

---

## Download & Run (Standalone — No Python Needed)

Want to run **OSINT Profiler** immediately without installing Python or coding tools?

### Windows (`.exe`)
1. Go to the [**Latest Release**](https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT/releases/latest) page and download **`OSINT_Profiler_v2.1_Windows.zip`**.
2. Right-click the downloaded `.zip` file → **Extract All**.
3. Open the extracted `OSINT_Profiler` folder and double-click **`OSINT_Profiler.exe`**.
   *(If Windows SmartScreen prompts on first run, click **More info → Run anyway**.)*

### Linux (`.tar.gz`)
1. Go to the [**Latest Release**](https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT/releases/latest) page and download **`OSINT_Profiler_v2.1_Linux.tar.gz`**.
2. Extract and launch:
   ```bash
   tar -xzf OSINT_Profiler_v2.1_Linux.tar.gz
   cd OSINT_Profiler
   ./OSINT_Profiler
   ```

4. Create your local **Admin username & password** on the welcome screen and start scanning immediately — **30+ key-free OSINT engines work out of the box**!
   *(Optional: open the in-app **API & Login Health** tab anytime to add optional API keys or refresh sessions.)*

---

## Quick Start (From Source)

### Prerequisites
- **Windows 10/11** (recommended) or Linux/macOS
- **Python 3.11 – 3.13**

### 1. Clone & Install

**Windows (PowerShell):**
```powershell
git clone https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT.git
cd Criminal-Profiling-OSINT

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS (Bash):**
```bash
git clone https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT.git
cd Criminal-Profiling-OSINT

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Launch
```powershell
python main.py
```
On first launch, create your local Admin account via the built-in Setup screen.

### 3. Configure Optional API Keys (In-App GUI)
No manual config file setup is required — **30+ key-free OSINT engines work immediately**. Whenever you want higher rate limits or extra platforms (GitHub 5,000 req/hr, Reddit OAuth, IntelX, ipinfo.io, SerpAPI, LinkedIn `li_at`, or a spare Instagram session), simply open the in-app **API & Login Health** tab and save your keys directly (the app creates and updates `config.ini` automatically; `config.example.ini` is also provided as a reference template).

---

## Building the Standalone Windows `.exe`

```powershell
.\.venv\Scripts\Activate.ps1
pip install pyinstaller
pyinstaller --clean --noconfirm OSINT_Profiler.spec
```
The compiled application will be output to `dist\OSINT_Profiler\OSINT_Profiler.exe`.

---

## Running the Automated Test Suite

```powershell
# Windows one-click
.\run_tests.bat

# Or via pytest directly (500+ unit, contract, hypothesis & GUI smoke tests)
pip install -r requirements-test.txt
pytest -q --no-cov --ignore=tests/test_benchmarks.py
```

---

## Project Structure

```text
OSINT_Profiler/
├── main.py                     # Desktop entry point
├── OSINT_Profiler.spec         # PyInstaller build specification
├── config.example.ini          # Safe configuration template (no secrets)
├── app/                        # SQLAlchemy models, SQLite DB, Argon2id + 2FA auth
├── config/                     # Runtime settings loader & hot-reload
├── core/                       # Multi-threaded scan orchestrator & identity correlator
├── modules/                    # 30+ OSINT scrapers, extended_osint, graph/timeline/PDF/JSON
│   ├── reverse_image/          # EXIF, ELA, OCR, stegano, AI detection, face & geo recon
│   └── sherlock/               # Sherlock service + HTTP verification classifier
├── ui/                         # PyQt6 WebEngine bridge, dialogs & web frontend (HTML/CSS/JS)
├── utils/                      # Input validators, web search & audit logger
├── tests/                      # 500+ automated unit, integration, fuzz & GUI smoke tests
└── test_documents/             # IEEE 829 test plan, test case specs & summary report
```

---

## Ethical Use & Disclaimer

This tool is intended strictly for **authorized digital investigations, academic research, defensive threat intelligence, and educational purposes**. Always comply with applicable laws, platform terms of service, and institutional authorization policies. Never commit `config.ini`, browser session cookies, or service-account JSON credentials to version control.
