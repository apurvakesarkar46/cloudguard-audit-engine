# CloudGuard Audit — Automated Cloud Security Audit Engine

A defensive, deterministic, full-stack cloud configuration security audit engine built with **FastAPI**, **SQLAlchemy**, **React**, **TypeScript**, and **Vite**.

> **Advisory Notice:** CloudGuard Audit is a security review aid. It does **not** guarantee security, compliance certification, or detection of every misconfiguration. Always verify findings with qualified engineers before making changes.

## Key Capabilities

- **Authenticated Workspace (Login & Registration):** Full-stack authentication with scrypt salted password hashing, HS256 JWT tokens (Bearer header + HttpOnly cookie), server-side token revocation on logout, brute-force rate limiting, password strength policy enforcement, and per-user audit isolation.
- **Safe Snapshot Ingestion (Default Mode):** Upload `.json`, `.yaml`, or `.yml` snapshots up to 5 MB (parsed safely with `yaml.safe_load`, strict schema validation, and resource count limits). No live cloud account or secrets required.
- **18 Deterministic Detection Rules:** Covers Storage (`STOR-001`–`005`), IAM (`IAM-001`–`005`), Network (`NET-001`–`004`), Data (`DATA-001`–`002`), Compute (`COMP-001`), and Logging (`LOG-001`). Missing fields are explicitly recorded as `not_evaluated` — never silently treated as secure.
- **Scan History & Fingerprint Comparison:** Persistent audit history with deterministic `SHA-256(rule_id:provider:resource_id)` fingerprints to compare baseline vs. current scans (`new`, `resolved`, `unchanged`).
- **Actionable Reports:** Download audits as machine-readable **JSON**, formula-safe **CSV**, or XSS-escaped standalone **HTML** executive reports.
- **Read-Only Multi-Cloud Architecture:** Modular provider adapters for AWS, Azure, and Google Cloud. Live connectors are disabled by default and truthfully report their unconfigured status until official SDKs and read-only credentials are configured.

## Quick Start (Windows PowerShell)

### 1. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item ..\.env.example .\.env
uvicorn app.main:app --reload --port 8000
```

API docs available at: `http://127.0.0.1:8000/docs`

### 2. Frontend Setup (new terminal)

```powershell
cd frontend
npm install
npm run dev
```

Open: `http://localhost:5173`

> **Local Demo Credentials (when `DEMO_MODE=true`):**
> - Email: `analyst@cloudguard.dev`
> - Password: `CloudGuard!2026`
>
> Disable `DEMO_MODE=false` and configure a strong `JWT_SECRET_KEY` before any public deployment.

### 3. Docker Compose (Full Stack)

```powershell
docker compose up --build
```

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000/api/health`

## Running Tests & Lint

### Backend

```powershell
cd backend
pytest
ruff check app tests
```

### Frontend

```powershell
cd frontend
npm test
npm run lint
npm run build
```

## Bundled Demo Fixtures (`sample_data/`)

| Fixture | Format | Purpose |
| --- | --- | --- |
| `aws_sample.json` | JSON | Synthetic AWS snapshot triggering all rule families plus a `not_evaluated` resource |
| `aws_hardened_v2.yaml` | YAML | Partially remediated snapshot ideal for Scan Comparison against `aws_sample.json` |
| `azure_sample.json` | JSON | Azure Blob, NSG, Azure SQL, Service Principal, and Monitor snapshot |
| `gcp_sample.json` | JSON | GCS, Firewall, GCE, and Audit Log snapshot |
| `clean_sample.json` | JSON | Hardened baseline producing zero findings |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Detection Rules Catalogue](docs/DETECTION_RULES.md)
- [API Reference](docs/API.md)
- [2-Minute Demo Script](docs/DEMO_SCRIPT.md)

## Pushing to GitHub (PowerShell)

```powershell
git status
git branch -M main
git remote add origin https://github.com/apurvakesarkar46/cloudguard-audit-engine.git
git push -u origin main
```

## License

MIT License — see [LICENSE](LICENSE).
