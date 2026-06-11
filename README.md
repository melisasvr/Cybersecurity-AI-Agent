# 🛡️ CAI — Cybersecurity AI Agent

> A lightweight, open-source framework empowering security professionals to build and deploy AI-powered offensive and defensive automation.

---

## Overview

CAI is the de-facto framework for AI-driven security workflows. Whether you're a security researcher, ethical hacker, IT professional, or organization looking to enhance your security posture, CAI provides the building blocks to create specialized AI agents that assist with:

- **Vulnerability Discovery** — automated CVE research, port scanning, misconfiguration detection
- **Exploitation Analysis** — ethical hacking guidance for authorized engagements
- **Mitigation & Hardening** — defensive recommendations aligned with OWASP, NIST, CIS
- **Security Assessment** — full reconnaissance pipelines for attack surface mapping

---

## Tech Stack

| Layer | Technology |
|---|---|
| UI | Streamlit |
| AI Orchestration | LangChain |
| LLM | Groq (llama3-70b-8192) |
| Database | SQLite + SQLAlchemy |
| Security Tools | Custom Python modules |

---

## Features

### 🔍 Reconnaissance Mode
- DNS record enumeration (A, MX, NS, TXT, CNAME, AAAA)
- WHOIS & registration data lookup
- Subdomain enumeration (50+ wordlist entries)
- SSL/TLS certificate analysis

### ⚔️ Offensive Security Mode
- CVE lookup via NVD API (National Vulnerability Database)
- Attack surface analysis
- Vulnerability chaining reasoning
- Risk prioritization with CVSS scoring

### 🛡️ Defensive Security Mode
- HTTP security header auditing
- Hardened header policy generation (strict / moderate / API)
- SSL misconfiguration detection
- OWASP & NIST-aligned recommendations

### 📊 Dashboard
- Real-time findings overview with severity breakdown
- Timeline charts
- AI-generated executive summaries

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourorg/cai.git
cd cai

# 2. Create virtual environment
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env and add your GROQ_API_KEY

# 5. Run the application
streamlit run app.py
```

---

## Getting a Groq API Key

1. Go to [https://console.groq.com](https://console.groq.com)
2. Sign up for a free account
3. Generate an API key under **API Keys**
4. Paste it into the sidebar or `.env` file

Groq offers a generous free tier — sufficient for daily security research use.

---

## Security & Ethics

> **⚠️ AUTHORIZED USE ONLY**
>
> CAI is designed exclusively for authorized security testing, research, and defensive operations. Using CAI against systems you do not own or have explicit written permission to test is illegal and unethical.
>
> The authors accept no liability for misuse.

---

## Project Structure

```
cai_project/
├── app.py                  # Main Streamlit application
├── requirements.txt
├── .env.example
├── agents/
│   └── cai_agent.py        # LangChain + Groq agent
├── tools/
│   └── security_tools.py   # Security tool implementations
├── db/
│   └── database.py         # SQLite data layer
└── cai_data.db             # Auto-created SQLite database
```

---

## Available Tools

| Tool | Description |
|---|---|
| `dns_lookup` | Resolve DNS records for a domain |
| `whois_lookup` | Domain registration & ownership data |
| `ssl_certificate_check` | TLS cert validity, issuer, ciphers, expiry |
| `http_headers_analysis` | Security header audit & CORS check |
| `port_scanner` | Detect open ports and exposed services |
| `subdomain_enumerator` | Discover hidden subdomains |
| `vulnerability_search` | NVD CVE database search |
| `security_headers_generator` | Generate hardened header policies |

---

## License

MIT License — free for personal and commercial use.
