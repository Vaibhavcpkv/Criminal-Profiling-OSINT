# 🔍 OSINT Profiler

### Criminal Profiling Using OSINT

**Advanced Open Source Intelligence Gathering Tool**

*B.Tech Final Year Project | Computer Science Engineering*


## 📖 About

**OSINT Profiler** is a comprehensive open-source intelligence gathering tool designed for criminal profiling, cybersecurity research, and digital investigations. Built as a B.Tech final year project at SKIT, this tool automates the collection and analysis of publicly available information from multiple sources.

### 🎯 Purpose

- **Law Enforcement:** Criminal profiling and suspect investigation
- **Cybersecurity:** Threat intelligence and digital forensics
- **Research:** Academic study of OSINT methodologies
- **Due Diligence:** Background verification and risk assessment

> ⚠️ **Disclaimer:** This tool is for educational and lawful purposes only. Users are responsible for complying with applicable laws and regulations.

---

## ✨ Features

### 📱 Enhanced Phone Intelligence
- 📍 **Carrier Detection** - Identify mobile network operators (Airtel, Jio, Vodafone, etc.)
- 🌍 **Location Mapping** - Country, region, and timezone identification
- ✅ **Validation** - Number validity and type detection (Mobile/Landline)
- 💬 **Social Links** - Generate WhatsApp, Telegram, Signal, Viber links

### 🌐 Dark Web Monitoring
- 🔦 **Ahmia Integration** - Search Tor network for related content
- 🕵️ **Intelligence Gathering** - 4+ findings per scan
- 🔒 **Privacy-Focused** - Secure dark web scanning

### 👤 Social Media Profiling
- **🐦 Twitter/X** - Profile data, tweets, followers, account age
- **🤖 Reddit** - Karma, posts, comments, subreddit activity
- **💻 GitHub** - Repositories, contributions, coding activity
- **🔍 Sherlock** - 87+ platform username search

### 📧 Email & Domain Intelligence
- 🔓 **Breach Detection** - Have I Been Pwned (HIBP) integration
- 🌐 **WHOIS Lookup** - Domain registration details
- 📋 **DNS Analysis** - MX, A, TXT records
- 🔒 **Domain Reputation** - Security and trust scoring

### 🎯 Advanced Capabilities
- **📊 Batch Scanning** - Process multiple targets simultaneously
- **🔄 Auto-Discovery** - Find related entities automatically
- **📄 PDF Reports** - Professional investigation reports
- **📈 Timeline Visualization** - Interactive temporal analysis
- **🕸️ Relationship Graphs** - Visual connection mapping
- **💾 JSON Export** - Structured data export
- **📝 Real-time Logging** - Live scan progress tracking

---

## 📥 Download

### Windows Executable (Recommended)

Download the latest standalone executable (no installation required):

**[⬇️ Download OSINT_Profiler.exe (108 MB)](https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT/releases/latest)**

- ✅ No Python installation needed
- ✅ Portable - Run from USB drive
- ✅ Windows 10/11 (64-bit)

### Run from Source

For developers and advanced users:

bash--
git clone https://github.com/Vaibhavcpkv/Criminal-Profiling-OSINT.git
cd Criminal-Profiling-OSINT
pip install -r requirements.txt
python main.py

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


🚀 Quick Start
For .exe Users
1. Download OSINT_Profiler.exe from releases

2. Run the executable (double-click)

3. Enter target identifier (username, email, phone, domain)

4. Click "Start Scan"

5. Generate PDF report or export JSON

For Source Code Users
1. Clone the repository

2. Install dependencies: pip install -r requirements.txt

3. Configure API keys in config.ini (optional but recommended)

4. Run the application: python main.py
   
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Dependencies

# Core Dependencies
PyQt6>=6.6.1          # GUI Framework
SQLAlchemy>=2.0.23    # Database ORM
requests>=2.31.0      # HTTP Client
beautifulsoup4>=4.12.2 # Web Scraping

# OSINT Modules
phonenumbers>=8.13.26 # Phone Analysis
praw>=7.7.1          # Reddit API
tweepy>=4.14.0       # Twitter API
PyGithub>=2.1.1      # GitHub API

# Reporting & Visualization
reportlab>=4.0.7     # PDF Generation
plotly>=5.18.0       # Interactive Graphs
networkx>=3.2.1      # Graph Analysis
pyvis>=0.3.2         # Network Visualization

# See requirements.txt for complete list

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Configuration

1. Copy example config:

bash
cp .env.example config.ini

2. Edit config.ini with your API keys:

[REDDIT_API]
CLIENT_ID = your_reddit_client_id
CLIENT_SECRET = your_reddit_client_secret
USER_AGENT = OSINT-Profiler by u/yourusername

[TWITTER_API]
BEARER_TOKEN = your_twitter_bearer_token

[GITHUB_API]
TOKEN = your_github_token

3. See API Configuration Guide for detailed setup

💡 Note: The tool works without API keys but with limited functionality for Twitter, Reddit, and GitHub.

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

📚 Usage:->>


1. Basic Scan:
   
# Enter target in GUI:
# - Username: elonmusk
# - Email: example@example.com
# - Phone: +919876543210
# - Domain: example.com

2. Batch Scanning
   
a. Click "Batch Scan" tab

b. Enter multiple targets (one per line)

c. Click "Start Batch Scan"

d. Generate unified report


# Export Options:

📄 PDF Report - Professional investigation report

💾 JSON Export - Structured data for analysis

📈 Timeline - Interactive HTML timeline

🕸️ Graph - Visual relationship mapping

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

📊 Project Structure:-->>>


OSINT_Profiler/
├── main.py                     # Application entry point
├── requirements.txt            # Python dependencies
├── config.ini                 # Configuration (not in repo)
├── .gitignore                 # Git ignore rules
│
├── app/                       # Database models
│   ├── models.py             # SQLAlchemy models
│   └── db.py                 # Database setup
│
├── config/                    # Configuration
│   └── settings.py           # Settings loader
│
├── core/                      # Core functionality
│   ├── scanner.py            # Main scanner
│   └── identifier.py         # Input detection
│
├── modules/                   # OSINT modules
│   ├── twitter_scraper.py    # Twitter OSINT
│   ├── reddit_scraper.py     # Reddit OSINT
│   ├── github_scraper.py     # GitHub OSINT
│   ├── phone_osint.py        # Phone intelligence
│   ├── email_osint.py        # Email intelligence
│   ├── dark_web_search.py    # Dark web search
│   └── sherlock_integration.py # Username search
│
├── ui/                        # User interface
│   ├── main_window.py        # Main GUI
│   └── worker.py             # Background tasks
│
├── utils/                     # Utilities
│   ├── pdf_report.py         # PDF generation
│   ├── graph_generator.py    # Graph creation
│   └── timeline.py           # Timeline visualization
│
├── reports/                   # Generated reports
├── exports/                   # JSON exports
└── logs/                      # Application logs

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

🛡️ Known Limitations (v1.0.0):

------------------------------------------------------------------------------------------------
| Issue                                 | Impact                 | Workaround                  |
| ------------------------------------- | ---------------------- | --------------------------- |
| Database resets each .exe session     | No historical data     | Export PDF/JSON for records |
| Reddit may fail if API not configured | Limited Reddit data    | Configure Reddit API keys   |
| Graph generation in .exe              | No graph visualization | Use source code version     |
------------------------------------------------------------------------------------------------
📌 Note: These are design choices for the portable .exe. 
Running from source provides full functionality.

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

🤝 Contributing:-->>


We welcome contributions! Here's how you can help:

🐛 Report Bugs - Open an issue

💡 Suggest Features - Share your ideas

🔧 Submit Pull Requests - Improve the code

📖 Improve Documentation - Help others understand

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

🗺️ Roadmap

# A. v1.1.0 (Planned)
 . Instagram OSINT module

 . LinkedIn profiling

 . Persistent database option

 . Multi-language support

 . Docker containerization

# B. v1.2.0 (Future)
 . Web-based dashboard

 . Real-time monitoring alerts

 . Machine learning threat detection

 . API for external integrations

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

📜 License:-->>>

This project is licensed under the MIT License - see the LICENSE file for details.

⚠️ Legal Notice
This tool is intended for:

✅ Educational purposes

✅ Authorized security research

✅ Lawful investigations with proper authorization

NOT for:

❌ Unauthorized access or hacking

❌ Stalking or harassment

❌ Privacy violations

❌ Any illegal activities

Users are solely responsible for ensuring their use complies with applicable laws.

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

👥 Authors
Project Team - SKIT B.Tech CS 2026

Sanika V. Patil - Team Lead, Research & Project Coordinator 

Vaibhav Gupta - Lead Developer & Testing

Shivender Jyani - Documentation & Analysis

🎓 Academic Supervision
Swami Keshvanand Institute of Technology, Management & Gramothan (SKIT)
Jaipur, Rajasthan, India

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

# 🙏 Acknowledgments

1. Open Source Community - For incredible tools and libraries

2. OSINT Framework - For methodology inspiration

3. Sherlock Project - For username enumeration capabilities

4. Our Professors - For guidance and support

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


⭐ Star this repository if you find it useful!
Made with ❤️ by SKIT CS Students

Empowering ethical OSINT practices through open-source technology.

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Add comprehensive README documentation
