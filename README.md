# AI IOC Analyzer – Intelligent Threat Correlation & Investigation Platform (AITCIP)

> **Tagline:** "One IOC. Complete Intelligence."

AITCIP is a professional-grade Cyber Threat Intelligence (CTI) case management and indicator analysis workstation. It automates the investigation workflow of SOC Analysts, aggregating multi-source threat indicators, calculating confidence threat scores, mapping infrastructure correlation graphs, and generating detailed AI threat narratives.

---

## 🚀 Quick Start (Windows)

To launch the complete application (FastAPI Backend + React Frontend):

1. Open a **PowerShell** window at the project root.
2. Run the platform launcher script:
   ```powershell
   .\start_platform.ps1
   ```
3. The launcher will automatically spin up the Backend server and the Frontend dev server in separate console windows.
4. **Access the Web Dashboard:** Open your browser and navigate to:
   - **Dashboard UI:** [http://localhost:5173](http://localhost:5173)
   - **Interactive API Documentation:** [http://localhost:8000/docs](http://localhost:8000/docs)

### 🔑 Default Analyst Credentials
Upon first startup, the database is auto-seeded with a default analyst account:
* **Username:** `admin`
* **Password:** `admin123`

---

## ⚡ Core Capabilities

1. **Smart IOC Refanging & Detection:** Pasting raw, brackets-defanged, or obfuscated indicators (e.g., `hxxps://malicious[.]com/login` or `185[.]xxx[.]xxx[.]xxx`) automatically refangs them and classifies them (IP, Domain, URL, MD5, SHA256, Email, IPv6).
2. **Multi-Source parallel Intelligence:** Parallel queries to multiple services (VirusTotal, AbuseIPDB, AlienVault OTX, URLHaus, GreyNoise, CISA Known Exploited Vulnerabilities, and local history).
3. **Threat Confidence Score:** A speedometer-style dynamic dial visualizing risk with breakdowns of individual indicators (reputation, vendor positive ratios, registration recency, blacklists, active scanning).
4. **AI Explanation Narrative:** A structured markdown narrative describing *why* the indicator is high risk, mapping it to threat campaigns, actors, and playbooks.
5. **Interactive Correlation Graph:** An SVG force-directed spring simulation graph showing the relationships between indicators (IP ➔ Resolves To ➔ Domain ➔ Stages ➔ URL ➔ Downloads ➔ Malware Variant ➔ Attributed Actor ➔ MITRE technique).
6. **Similar Case Correlation:** Uses subnet-level matching and Jaccard token metrics to find matching past threat cases in the SQLite local memory index.
7. **Playbook Chronology Timeline:** A vertical history outlining threat behavior evolution from registration to recent exploits.
8. **Analyst Workspace Notebook:** Allows logging investigation notes, uploading diagnostic evidence (screenshots, PCAP metadata, log files), and logging YARA or Sigma detection rules.
9. **Case PDF Exporter:** Compiles executive summaries, intel tables, playbook checklists, and rule blocks into a publication-style PDF report using ReportLab.

---

## 🛠️ Technology Stack

* **Frontend:** React, Tailwind CSS, Lucide Icons, SVG dynamic animations, HTML5 Clipboard API.
* **Backend:** FastAPI, HTTPX (async client), JWT Token Security, bcrypt hashing, SQLite (local memory database).
* **AI Engine:** Local rule-based narrative engine with configurable support for local Ollama instances (Llama/Qwen) and external API model integrations (Gemini, OpenAI).
* **Document compilation:** ReportLab.

---

## 📁 Repository Structure

```
ai-ioc-analyzer/
├── backend/
│   ├── api/                  # API routers (auth, ioc, dashboard)
│   ├── database/             # SQLAlchemy SQLite session & models
│   ├── services/             # Smart classification, scoring, similarity correlation
│   ├── intelligence/         # parallel HTTPX feeds, OTX pulses, and simulators
│   ├── ai/                   # Narrative generators & Ollama controllers
│   ├── reports/              # ReportLab PDF builders
│   ├── uploads/              # Case attachments (PCAPs, images, logs)
│   ├── main.py               # FastAPI bootstrapper
│   └── .env                  # Credentials configuration
├── frontend/
│   ├── src/
│   │   ├── components/       # ForceGraph, Speedometer, Timeline, Case Notebook
│   │   ├── views/            # Dashboard, ActiveInvestigation workspace, Archive index, Login
│   │   ├── App.jsx           # Tab router, dark mode, clipboard listener
│   │   └── index.css         # Typography, custom scrollbars, and neon glows
│   └── tailwind.config.js    # Cyber theme styles
└── start_platform.ps1        # Concurrent bootstrapper script
```
