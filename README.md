# 🛡️ Cyber Threat Scanner Dashboard

A cybersecurity tool built with Python + Streamlit + the VirusTotal API that scans URLs,
IP addresses, and files for malware/phishing threats — a combined verdict from 70+ antivirus engines.

## Features
- 🔗 URL Scanner — check whether any website is malicious or safe
- 🌐 IP Scanner — check an IP address's reputation, country, and ISP
- 📁 File Scanner — hash a file and check it against VirusTotal's database

## Setup (Running Locally)

### 1. Install Python
Python 3.9+ is required. Check your version:
```bash
python --version
```

### 2. Install dependencies
From the project folder:
```bash
pip install -r requirements.txt
```

### 3. Get a free VirusTotal API key
1. Sign up at https://www.virustotal.com/gui/join-us
2. Go to Profile → API Key and copy it
3. Paste it into the app's sidebar once it's running (never hardcode it into the code)

### 4. Run the app
```bash
streamlit run app.py
```

The app will open automatically at `http://localhost:8501`.

## How It Works (Learning Notes)

1. **Streamlit** — builds a web GUI entirely in Python, no HTML/CSS/JS required
2. **requests library** — makes GET/POST calls to VirusTotal's REST API endpoints
3. **base64 encoding** — VirusTotal requires a unique "ID" for each URL, built by base64 (URL-safe) encoding it
4. **hashlib (SHA-256)** — instead of uploading a file's full contents, we compute its "fingerprint" (hash) and check that — fast and privacy-friendly
5. **JSON parsing** — the API returns JSON; we pull out `last_analysis_stats` and display it in the GUI

## Next Steps (Try These Yourself)

- [ ] Save scan history (using an SQLite database)
- [ ] Add support for scanning multiple URLs at once
- [ ] Add a PDF report export button
- [ ] Add a dark/light theme toggle

## Before Uploading to GitHub

- **Never** hardcode your API key directly in the code
- Add a `.gitignore` file if you later add any secrets file
- Write a good README — you can share this repo link on LinkedIn

---
Built as a learning project for a Python + cybersecurity portfolio.
