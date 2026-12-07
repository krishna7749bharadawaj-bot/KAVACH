# KAVACH
### AI-Assisted, Evidence-Driven Security Assessment Platform

**AI Hypothesizes. Evidence Confirms.**

KAVACH transforms raw security assessment findings into actionable security intelligence through evidence-driven analysis, risk prioritization, vulnerability insights, and professional security reporting.

## Project Overview

KAVACH is a security assessment platform designed to process OWASP ZAP scan reports, analyze discovered vulnerabilities, prioritize security risks, and present findings through an interactive dashboard.

It combines automated security scan processing with AI-assisted analysis to help security assessors understand vulnerabilities and their potential impact.

## Key Features

- OWASP ZAP JSON report upload and parsing
- Vulnerability classification and severity analysis
- CWE and OWASP mapping
- Evidence-driven AI security analysis
- Risk prioritization engine
- Security posture overview
- Scan history and comparison
- Security trend visualization
- Security improvement tracking
- Historical risk reduction analytics
- Security assessment insights and recommendations
- Professional HTML security assessment reports
- Complete technical evidence export in JSON
- Single-user authentication with JWT
- Password hashing using Argon2

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Build Tool | Vite |
| Backend | Python, FastAPI |
| Database | SQLite |
| AI Integration | Ollama |
| AI Model | Qwen2.5 1.5B |
| Security Scanner | OWASP ZAP |
| Authentication | JWT |
| Password Hashing | Argon2 |
| Report Processing | JSON, HTML |

## Project Structure

```text
KAVACH/
├── backend/
│   ├── main.py
│   ├── auth.py
│   ├── zap_parser.py
│   ├── risk_engine.py
│   ├── scan_history.py
│   ├── assessment_insights.py
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.jsx
│   ├── package.json
│   └── vite.config.js
│
├── reports/
├── uploads/
├── .gitignore
└── README.md
```

## System Architecture

1. OWASP ZAP performs authorized security scanning.
2. Scan results are exported in JSON format.
3. KAVACH backend validates and parses the uploaded report.
4. The Risk Prioritization Engine evaluates security findings.
5. AI-assisted analysis generates evidence-based security insights.
6. The frontend dashboard displays findings, trends, and recommendations.
7. Professional reports can be exported in HTML and JSON formats.

## Installation and Setup

### Prerequisites

- Python 3.14 or compatible version
- Node.js and npm
- Ollama
- OWASP ZAP
- Git

### Backend Setup
Open a terminal in the KAVACH project root directory, then run:

Open a terminal in the backend directory:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Configure the JWT secret in the same PowerShell session:

```powershell
$env:KAVACH_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start the backend:

```powershell
uvicorn main:app --reload
```

Backend API:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

### Frontend Setup

Open a new terminal in the KAVACH project root directory, then run:
```powershell
cd frontend
npm install
npm run dev
```

Frontend:

`http://localhost:5173`

## AI Integration

KAVACH integrates with Ollama for local AI-assisted security analysis.

The configured model is Qwen2.5 1.5B.
AI-generated observations should be interpreted alongside the original scan evidence. AI analysis does not independently prove that a vulnerability exists.

## Authentication and Security

- Single-user authentication
- JWT-based access tokens
- Argon2 password hashing
- Protected backend API endpoints
- Upload size and JSON validation
- Sensitive local files excluded through Git ignore rules

## Professional Reporting

KAVACH supports professional security assessment report generation, including:

- Executive summary
- Severity distribution
- Vulnerability details
- CWE and OWASP references
- AI-assisted security analysis
- Instance-level evidence
- Scan coverage and metadata
- Assessment limitations
- Companion JSON technical evidence

## Assessment Scope and Limitations

KAVACH is intended for authorized security assessments and controlled testing environments.

Automated scanner findings and AI-generated analysis require human verification. The platform does not guarantee detection of every vulnerability.

## Future Scope

- Advanced security analytics
- Additional AI model integrations
- Extended scan automation
- Enterprise-level customization
- Enhanced reporting and visualization

## Project Identity

**Platform:** KAVACH  
**Version:** 5.0.0  
**Category:** AI-Assisted Cybersecurity  
**Tagline:** AI Hypothesizes. Evidence Confirms.
