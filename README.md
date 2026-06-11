# 🛡️ CAI-Cybersecurity AI Agent

> A lightweight, open-source framework empowering security professionals to build and deploy AI-powered offensive and defensive security automation.

![Python](https://img.shields.io/badge/Python-3.12-blue) ![Streamlit](https://img.shields.io/badge/Streamlit-1.58-red) ![LangChain](https://img.shields.io/badge/LangChain-Classic-green) ![Groq](https://img.shields.io/badge/Groq-llama--3.3--70b-orange) ![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey)

---

## What is CAI?

CAI is an AI-powered security framework built for security researchers, ethical hackers, IT professionals, and organizations looking to enhance their security posture. It provides specialized AI agents that assist with:

- **Vulnerability Discovery** automated CVE research, port scanning, misconfiguration detection
- **Exploitation Analysis** ethical hacking guidance for authorized engagements
- **Mitigation & Hardening** defensive recommendations aligned with OWASP, NIST, CIS
- **Security Assessment** full reconnaissance pipelines for attack surface mapping

---

## Tech Stack

| Layer | Technology |
|---|---|
| UI | Streamlit 1.58+ |
| AI Orchestration | LangChain Classic |
| LLM | Groq-llama-3.3-70b-versatile |
| Database | SQLite + SQLAlchemy |
| Security Tools | Custom Python modules |

---

## Features

### 🔍 Reconnaissance Mode
- DNS record enumeration (A, MX, NS, TXT, CNAME, AAAA, PTR)
- WHOIS & registration data lookup
- Subdomain enumeration (50+ wordlist entries)
- SSL/TLS certificate analysis & expiry checking
- HTTP security header auditing

### ⚔️ Offensive Security Mode
- CVE lookup via NVD API (National Vulnerability Database)
- Attack surface analysis and risk prioritization
- CVSS scoring for discovered vulnerabilities
- Vulnerability chaining reasoning

### 🛡️ Defensive Security Mode
- HTTP security header auditing against OWASP standards
- Hardened header policy generation (strict / moderate / API)
- SSL misconfiguration detection
- OWASP & NIST-aligned remediation recommendations

### 📊 Dashboard
- Real-time findings overview with severity breakdown (Critical / High / Medium / Low)
- Timeline charts powered by Plotly
- AI-generated executive summaries via Groq

### 🧪 Direct Tool Tester
- Run any of the 8 security tools directly without the AI agent
- Results automatically saved to your session

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/cai.git
cd cai

# 2. Create a virtual environment (recommended)
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
streamlit run app.py
```

---

## Project Structure

```
cai/
├── app.py                  # Main Streamlit application (UI + routing)
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
│
├── agents/
│   ├── __init__.py
│   └── cai_agent.py        # LangChain + Groq agent (3 modes)
│
├── tools/
│   ├── __init__.py
│   └── security_tools.py   # 8 security tool implementations
│
├── db/
│   ├── __init__.py
│   └── database.py         # SQLite data layer (sessions, findings, scans)
│
└── cai_data.db             # Auto-created SQLite database (git-ignored)
```

---

## Getting a Groq API Key

1. Go to [https://console.groq.com](https://console.groq.com)
2. Sign up for a free account
3. Navigate to **API Keys** → **Create API Key**
4. Paste the key (`gsk_...`) into the sidebar of the app

Groq offers a generous free tier — sufficient for daily security research use.

---

## Available Security Tools

| Tool | Description |
|---|---|
| `dns_lookup` | Resolve A, MX, NS, TXT, CNAME, AAAA, PTR records |
| `whois_lookup` | Domain registration & ownership data |
| `ssl_certificate_check` | TLS cert validity, issuer, cipher, expiry, SANs |
| `http_headers_analysis` | Security header audit, CORS check, info disclosure |
| `port_scanner` | Detect open ports across 28 common services |
| `subdomain_enumerator` | Discover hidden subdomains via DNS wordlist |
| `vulnerability_search` | NVD CVE database search with CVSS scoring |
| `security_headers_generator` | Generate hardened header policies (strict/moderate/API) |

---

## Usage Examples

Once the app is running, enter your Groq API key, create a session, and try:

**Reconnaissance**
```
Perform a full DNS lookup on example.com
Enumerate subdomains for tesla.com
Check SSL certificate for github.com
Scan open ports on scanme.nmap.org
```

**Offensive**
```
Search for CVEs in Apache 2.4.49
Look up CVE-2021-44228
Find vulnerabilities in WordPress 5.8
```

**Defensive**
```
Analyze HTTP security headers for example.com
Generate a strict security headers policy for my web app
Check SSL configuration for google.com
```

---

## ⚠️ Security & Ethics

> **AUTHORIZED USE ONLY**
>
> CAI is designed exclusively for authorized security testing, research, and defensive operations. Only use CAI against systems you own or have explicit written permission to test. Unauthorized use against third-party systems is illegal and unethical.
>
> The authors accept no liability for misuse of this tool.

---

## License

MIT License is free for personal and commercial use.
