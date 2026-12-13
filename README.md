# SentinelMail — AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform

A full-stack Security Operations Center (SOC) web application for analyzing suspicious emails, extracting and scoring URLs and headers, resolving approximate GeoIP origin intelligence, maintaining forensic investigation dossiers, and exporting PDF forensic reports.

## Technology Stack

- **Frontend:** React.js, Vite, Tailwind CSS, Axios, React Router DOM, Lucide React Icons, Recharts
- **Backend:** Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2.0, Python `email` & `ipaddress` libraries, Scikit-learn (`TfidfVectorizer` + `LogisticRegression`), ReportLab (PDF)
- **Database:** MySQL 8.0 (`pymysql` + `cryptography`)
- **Authentication:** JWT (`PyJWT`) + Argon2id password hashing (`argon2-cffi`)

## Project Structure

```
email-threat-intelligence/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI entrypoint & CORS
│   │   ├── config.py                # Environment configuration
│   │   ├── database.py              # SQLAlchemy engine & sessions
│   │   ├── models.py                # MySQL ORM schema
│   │   ├── schemas.py               # Pydantic request/response contracts
│   │   ├── security.py              # Argon2id hashing & JWT dependency
│   │   ├── routers/                 # auth, scans, dashboard, geoip, forensics
│   │   └── services/                # email_parser, threat_detector, ml_classifier, geoip_service, pdf_report
│   ├── ml/
│   │   ├── dataset.py               # Curated 180-sample labeled corpus
│   │   ├── train_model.py           # Stratified train/test + 5-fold CV training script
│   │   ├── model.joblib             # Trained Scikit-learn pipeline
│   │   └── metrics.json             # Held-out & CV evaluation metrics
│   ├── tests/
│   │   └── test_core.py             # Automated unit & API integration tests
│   ├── .env.example
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── api/client.js            # Axios JWT client
    │   ├── context/AuthContext.jsx  # Auth provider
    │   ├── components/              # Layout, ThreatGauge, RiskBadge, GeoWorldMap, GlassCard
    │   └── pages/                   # Dashboard, Scanner, ScanDetail, GeoIntel, Forensics, ForensicDetail, Profile, Auth
    └── package.json
```

## Setup & Running Locally

### 1. MySQL Database Setup
Create a database in MySQL 8.0:
```sql
CREATE DATABASE IF NOT EXISTS email_threat_intel CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```
Update `backend/.env` with your MySQL credentials:
```env
DATABASE_URL=mysql+pymysql://root:YOUR_MYSQL_PASSWORD@127.0.0.1:3306/email_threat_intel?charset=utf8mb4
```

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe ml\train_model.py
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### 3. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

## Running Tests
```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```
