# CyberGuard AI

**Autonomous Self-Healing & Formal Verification Security System**

CyberGuard AI is an end-to-end security analysis, automated remediation, and formal verification platform. It combines static application security testing (SAST), dependency and threat-intelligence correlation (OSV + CISA KEV), AI-driven code healing, and mathematical verification (Z3 SMT solver + exploit sandbox) inside an interactive Security Operations Center (SOC) dashboard and FastAPI backend.

---

## Key Features

- **Self-Healer & Formal Verifier:**
  - Pure-Python AST SAST scanner (`backend/scanners/sast_scanner.py`) plus frontend JS/TS/React/HTML scanning (`frontend_scanner.py`) and binary/bytecode reverse-engineering analysis (`binary_rea_scanner.py`).
  - Streaming upload audit (`stream_audit.py`) capable of scanning large archives and `.zip` projects.
  - AI-powered vulnerability remediation (`backend/agents/healer.py`) using Google Gemini or Groq, with an automatic deterministic offline AST rule-patcher fallback (`rule_patcher.py`).
  - Mathematical formal verification via **Z3** (`backend/verifier/formal_verifier.py`), **Hypothesis** property-based testing, isolated exploit sandbox execution, and **SHA-256** verification certificates.
- **OpenAPI / Swagger Auditor:** Automated security auditing of `openapi.json` and `swagger.yaml` API specifications (`openapi_auditor.py`).
- **Dependencies & CISA KEV Radar:** Scans `requirements.txt` and `package.json` against OSV (`osv_scanner.py`) and enriches findings with a local **ChromaDB** vector store seeded with CISA Known Exploited Vulnerabilities (`backend/rag/threat_intel.py`).
- **Live Sentinel:** Continuous target monitoring (`sentinel_monitor.py`) with optional background sweep loops and alert dispatch via Slack/Discord webhooks, Telegram, or SMTP email.
- **Bilingual Executive Reporting & MCP Support:** Generates English and Arabic PDF security reports (`pdf_report.py`) and exposes capabilities over the Model Context Protocol (`mcp_server.py`).

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.10+, FastAPI, Uvicorn, Pydantic, python-dotenv |
| **Frontend Dashboard** | Streamlit, Plotly |
| **AI / LLM Providers** | Google Gemini (`google-genai`), Groq (`groq`) |
| **Threat Intel & RAG** | ChromaDB, OSV API, CISA KEV |
| **Formal Verification & Testing** | Z3 Solver (`z3-solver`), Hypothesis, pytest, httpx |
| **Binary & Spec Analysis** | Capstone, PyYAML |
| **Reporting & Integrations** | ReportLab, arabic-reshaper, python-bidi, MCP (`mcp`) |

---

## Project Structure

```text
CyberGuard_AI/
├── .streamlit/
│   └── config.toml             # Streamlit dark-mode theme & server configuration
├── backend/
│   ├── agents/
│   │   ├── healer.py           # Multi-provider LLM self-healing engine (Gemini/Groq + fallback)
│   │   └── rule_patcher.py     # Deterministic offline AST security patcher
│   ├── assets/fonts/           # Fonts for bilingual EN/AR PDF generation
│   ├── data/                   # Bundled compressed KEV & OSV seed snapshots
│   ├── rag/                    # ChromaDB threat-intelligence RAG & enrichment
│   ├── scanners/               # SAST, Frontend, Binary REA, OpenAPI, OSV, Web, Stream scanners
│   ├── verifier/               # Z3 formal verifier & sandboxed exploit verification
│   ├── main.py                 # FastAPI application entrypoint
│   ├── mcp_server.py           # Model Context Protocol (MCP) server
│   ├── pdf_report.py           # Bilingual (EN/AR) executive PDF report generator
│   ├── sentinel_monitor.py     # Live Sentinel continuous monitoring & alerting
│   └── tools.py                # Shared scanning and path-safety utilities
├── demo_samples/               # Sample vulnerable Python, React, OpenAPI, and .pyc files
├── frontend/
│   ├── app.py                  # Main Streamlit SOC dashboard
│   ├── ai_dashboard.py         # AI remediation & verification dashboard components
│   └── guide_content.py        # Bilingual architecture & defense guide content
├── tests/                      # Automated pytest verification suite & fixtures
├── .env.example                # Environment variable template (copy to .env)
├── .gitignore                  # Git ignore rules protecting secrets & caches
├── auto_launch.py              # Cross-platform launcher (install, test, start API + UI)
├── fix_and_relaunch.bat        # Windows helper to reset processes, upgrade deps, and launch
├── LICENSE                     # MIT License
├── pytest.ini                  # Pytest configuration
├── requirements.txt            # Python package dependencies
└── START_HERE.bat              # Windows one-click launch script
```

---

## Prerequisites & API Key Notice

> [!IMPORTANT]
> **API Key Configuration Required:** Before running CyberGuard AI with LLM-powered remediation and auditing, you must provide your own API key(s) in a `.env` file.
>
> CyberGuard AI supports **Google Gemini** (`GEMINI_API_KEY`) and **Groq** (`GROQ_API_KEY`). Both services offer a free tier, and **you only need one of them**—the Self-Healer automatically uses whichever key is configured and falls back gracefully if one is rate-limited.
>
> - **Google Gemini API Key:** [https://aistudio.google.com/apikey](https://aistudio.google.com/apikey)
> - **Groq API Key:** [https://console.groq.com/keys](https://console.groq.com/keys)
>
> *(If no API key is provided, static scanning, Z3 formal verification, and the offline AST rule-patcher still operate locally.)*

- **Python:** Version **3.10** or higher is required.

---

## Installation & Setup Guide

### 1. Clone the Repository
```bash
git clone https://github.com/arafa-abushaiba/CyberGuard_AI.git
cd CyberGuard_AI
```

### 2. Create a Virtual Environment (Recommended)
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Copy `.env.example` to `.env` and add your API key(s):
```bash
# Windows (PowerShell):
Copy-Item .env.example .env

# macOS / Linux:
cp .env.example .env
```
Open `.env` in a text editor and replace the placeholder with your key:
```env
GEMINI_API_KEY=your_actual_gemini_api_key
# and/or
GROQ_API_KEY=your_actual_groq_api_key
```

### 5. Run the Application

**Option A — Cross-Platform One-Click Launcher:**
```bash
python auto_launch.py
```
*(Use `python auto_launch.py --no-install --no-tests` on subsequent runs to start immediately.)*

**Option B — Windows Batch Launcher:**
Double-click `START_HERE.bat` (or run it from Command Prompt).

**Option C — Manual Startup (Two Terminals):**
```bash
# Terminal 1: Start the FastAPI backend
python -m uvicorn backend.main:app --port 8000

# Terminal 2: Start the Streamlit SOC dashboard
python -m streamlit run frontend/app.py
```
Once running, open:
- **SOC Dashboard:** `http://localhost:8501`
- **FastAPI Interactive Docs:** `http://localhost:8000/docs`

### 6. Run the Test Suite
```bash
pytest -v
```

---

## Acknowledgments / Development Note

This project was developed with AI assistance using **Claude Sonnet**.

---

## Author

- **Arafa M Abushaiba** — [@arafa-abushaiba](https://github.com/arafa-abushaiba)

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
