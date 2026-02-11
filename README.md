# 🔍 Domain Recon — Enumeration Suite

A full-stack domain enumeration tool built with **Flask + Python** (backend) and **HTML/CSS/JS** (frontend). Features a dark terminal-style UI with real-time scan results, **AI-powered report generation**, and an **AI security analyst chatbot**.

---

## 📁 File Structure

```
domain-enum/
│
├── app.py                  # Flask backend — all API routes (scan + AI)
├── config.py               # OpenRouter API key + settings
├── requirements.txt        # Python dependencies
├── run.bat                 # Windows one-click launcher
│
├── templates/
│   └── index.html          # Main HTML template
│
└── static/
    ├── css/
    │   └── style.css       # Terminal-themed stylesheet
    └── js/
        ├── app.js          # Frontend scan logic + renderers
        └── ai.js           # AI chatbot + report generation
```

---

## 🚀 Quick Start (Windows)

### Option 1 — Double click `run.bat`
Just double-click `run.bat`. It will:
1. Check Python is installed
2. Install all packages from `requirements.txt`
3. Start the Flask server on port 5000
4. Automatically open your browser to `http://localhost:5000`

### Option 2 — Manual Setup

```cmd
pip install -r requirements.txt
python app.py
# Open: http://localhost:5000
```

---

## 🔑 API Key Setup

Edit `config.py` and replace the key:

```python
OPENROUTER_API_KEY = "sk-or-v1-your-key-here"
```

Get a free key at https://openrouter.ai

---

## 🛠️ Features

| Module | Description |
|--------|-------------|
| **DNS Enumeration** | A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA + reverse DNS |
| **WHOIS Lookup** | Registrar, creation/expiry dates, contacts, nameservers |
| **Subdomain Brute-force** | Checks 80+ common subdomains using threading |
| **Port Scanner** | Scans 26 common ports with service detection + banner grabbing |
| **HTTP Headers** | Response headers for HTTP & HTTPS including redirect chains |
| **SSL/TLS Inspector** | Certificate details, SAN entries, expiry countdown |
| **GeoIP Lookup** | Country, city, ISP, ASN, coordinates via ip-api.com |
| **AI Report Generator** | Full markdown security report via OpenRouter (streaming) |
| **AI Security Chatbot** | Ask questions about scan results with full context |

---

## 🔌 API Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /api/dns` | DNS record lookup |
| `POST /api/whois` | WHOIS data |
| `POST /api/subdomains` | Subdomain enumeration |
| `POST /api/portscan` | Port scan |
| `POST /api/http_headers` | HTTP header analysis |
| `POST /api/ssl` | SSL certificate info |
| `POST /api/geoip` | GeoIP location |
| `POST /api/chat` | AI chatbot (SSE streaming) |
| `POST /api/report` | AI report generation (SSE streaming) |

---

## ⚙️ Requirements

- Python 3.8+, Windows 7/10/11, Internet connection
- OpenRouter API key (free tier available)

---

## ⚠️ Legal Notice

This tool is intended for **educational purposes** and **authorized testing only**.
Always obtain written permission before scanning domains you do not own.

