# CloudGuard Audit – Automated Cloud Security Audit Engine

**A Full-Stack, Multi-Cloud Security Configuration Auditing Platform**

CloudGuard Audit is a defensive and deterministic cloud security auditing engine designed to identify misconfigurations across AWS, Microsoft Azure, and Google Cloud Platform (GCP).

Built with **FastAPI, Python, SQLAlchemy, React, TypeScript, and Vite**, it analyzes cloud configuration snapshots, detects security risks, tracks changes between audits, and generates actionable security reports.

---

## 🚀 Key Features

- **Authentication & User Management:** Secure login and registration, scrypt password hashing, JWT authentication, logout token revocation, and per-user audit isolation.
- **Safe Snapshot Upload:** Supports JSON, YAML, and YML files up to 5 MB with schema validation and safe parsing.
- **18 Deterministic Detection Rules:** Identifies security issues across storage, IAM, networking, databases, compute, and logging.
- **Multi-Cloud Support:** Analyzes AWS, Azure, and GCP configuration snapshots.
- **Audit History & Comparison:** Tracks previous scans and compares findings using SHA-256 fingerprints to identify new, resolved, and unchanged issues.
- **Actionable Security Reports:** Exports audit results in JSON, CSV, and standalone HTML formats.
- **Risk Analysis:** Highlights security misconfigurations and provides remediation guidance.
- **Read-Only Architecture:** Live cloud connectors are disabled by default. The platform supports safe offline snapshot-based auditing.

## 🛠️ Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | SQLAlchemy, SQLite |
| Authentication | JWT, scrypt |
| Data Formats | JSON, YAML |
| Testing | Pytest, Ruff |
| Deployment | Docker, Docker Compose |

## 📂 Project Structure

Explore the source code and project resources:

| Component | Description | Link |
|---|---|---|
| 🎨 Frontend | React dashboard and user interface | [View Frontend](./frontend/) |
| ⚙️ Backend | FastAPI APIs and security audit engine | [View Backend](./backend/) |
| ☁️ Sample Data | AWS, Azure, and GCP demo snapshots | [View Sample Data](./sample_data/) |
| 📚 Documentation | Architecture, security model, API and detection rules | [View Documentation](./docs/) |

### Direct Source Code Links

- [Frontend Source Code](https://github.com/apurvakesarkar46/cloudguard-audit-engine/tree/main/frontend)
- [Backend Source Code](https://github.com/apurvakesarkar46/cloudguard-audit-engine/tree/main/backend)
- [Sample Cloud Snapshots](https://github.com/apurvakesarkar46/cloudguard-audit-engine/tree/main/sample_data)
- [Project Documentation](https://github.com/apurvakesarkar46/cloudguard-audit-engine/tree/main/docs)

## ⚙️ Installation & Setup

### Prerequisites

- Python 3.11+
- Node.js and npm
- Git

### 1. Clone the Repository

```powershell
git clone https://github.com/apurvakesarkar46/cloudguard-audit-engine.git
cd cloudguard-audit-engine
```

### 2. Backend Setup

```powershell
cd backend

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

Copy-Item ..\.env.example .\.env

python -m uvicorn app.main:app --reload --port 8000
```

**Backend API:** http://127.0.0.1:8000

**API Documentation:** http://127.0.0.1:8000/docs

### 3. Frontend Setup

Open a new terminal:

```powershell
cd frontend

npm install
npm run dev
```

**Frontend:** http://localhost:5173

### 4. Docker Setup (Optional)

From the project root:

```powershell
docker compose up --build
```

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000/api/health

## 🔐 Demo Login

When `DEMO_MODE=true`, use the following local demo credentials:

| Field | Value |
|---|---|
| Email | `analyst@cloudguard.dev` |
| Password | `CloudGuard!2026` |

**Security Note:** Disable demo mode and configure a strong, persistent `JWT_SECRET_KEY` before public deployment. Never commit `.env` files or real credentials.

## ☁️ Bundled Demo Snapshots

CloudGuard includes synthetic cloud configuration fixtures for testing without connecting to real cloud accounts.

| Snapshot | Provider | Purpose |
|---|---|---|
| `aws_sample.json` | AWS | Misconfigured AWS resources and security findings |
| `aws_hardened_v2.yaml` | AWS | Partially remediated configuration for scan comparison |
| `azure_sample.json` | Azure | Azure storage, networking, SQL, identity, and monitoring |
| `gcp_sample.json` | GCP | GCP storage, firewall, compute, and audit logging |
| `clean_sample.json` | Generic | Hardened baseline for zero-finding validation |

## 🛡️ Security Detection Coverage

The engine includes 18 deterministic rules across six security categories.

| Category | Rule IDs | Coverage |
|---|---|---|
| Storage | STOR-001 to STOR-005 | Public access, encryption, and storage security |
| IAM | IAM-001 to IAM-005 | Excessive permissions and identity risks |
| Network | NET-001 to NET-004 | Exposed ports and network configuration |
| Data | DATA-001 to DATA-002 | Database security |
| Compute | COMP-001 | Compute instance security |
| Logging | LOG-001 | Audit logging configuration |

Missing configuration fields are explicitly marked as `not_evaluated` instead of being incorrectly treated as secure.

## 🧪 Testing & Code Quality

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

## 📖 Documentation

Explore the technical documentation:

- [System Architecture](./docs/ARCHITECTURE.md)
- [Security Model](./docs/SECURITY_MODEL.md)
- [Detection Rules Catalogue](./docs/DETECTION_RULES.md)
- [API Reference](./docs/API.md)
- [2-Minute Demo Script](./docs/DEMO_SCRIPT.md)

## 🔒 Security & Limitations

- Snapshot ingestion is the default audit mode.
- Uploaded files are parsed as configuration data and are never executed.
- Live cloud integrations are disabled by default.
- CloudGuard does not guarantee complete security or regulatory compliance.
- Audit results depend on the completeness and accuracy of the supplied configuration snapshots.

## 👨‍💻 Author

**Apurva Kesarkar**

- [GitHub Profile](https://github.com/apurvakesarkar46)
- [Linkedln](https://www.linkedin.com/in/apurva-kesarkar-8004a5422/)

## 📄 License

This project is licensed under the **MIT License**. See the [LICENSE](./LICENSE) file for details.

---

**CloudGuard Audit – Detect. Analyze. Secure.**
