# Architecture — CloudGuard Audit

## High-Level Data Flow

```text
User Browser (React + TypeScript + Vite)
   │  HTTPS/HTTP + Bearer JWT & HttpOnly Session Cookie
   ▼
FastAPI Backend (CORS + Security Headers + Auth + Rate Limiter)
   │
   ├── Auth Service (scrypt hashing, HS256 JWT, RevokedToken table)
   ├── Snapshot Parser (extension check, 5 MB limit, JSON / yaml.safe_load)
   ├── Resource Normalizer (AWS / Azure / GCP / generic -> NormalizedResource)
   ├── Audit Engine (RuleRegistry -> AuditRunner -> 18 deterministic rules)
   ├── Persistence (SQLAlchemy -> SQLite default / PostgreSQL compatible)
   ├── Comparison Service (SHA-256 fingerprint diff: new/resolved/unchanged)
   └── Report Exporter (JSON, formula-safe CSV, html.escape HTML report)
```

## Monorepo Layout

- `backend/app/core/`: Settings, secret-redacting structured logging, scrypt + JWT security helpers, brute-force rate limiter.
- `backend/app/engine/`: `severity.py`, `normalizer.py`, `registry.py`, `runner.py`, and modular rule files under `rules/`.
- `backend/app/providers/`: `base.py` contract, `snapshot.py` default adapter, and read-only stubs (`aws_readonly.py`, `azure_readonly.py`, `gcp_readonly.py`).
- `backend/app/models/`: `User`, `RevokedToken`, `AuditRun`, `FindingRecord`, `EvaluationRecord`.
- `backend/app/services/`: Auth, audit orchestration, fixture loader, and report export generators.
- `backend/app/api/`: Route modules (`routes_auth.py`, `routes_meta.py`, `routes_audits.py`) and dependency injection (`deps.py`).
- `frontend/src/`: Vanilla CSS design system, typed API client, `AuthContext`, `LoginPage`, and 7 dashboard views.

## Implementation Status

| Capability | Status |
| --- | --- |
| Snapshot upload (JSON/YAML) & demo fixtures | Implemented & tested |
| 18 deterministic detection rules | Implemented & tested |
| Explicit `not_evaluated` handling | Implemented & tested |
| Login/Register/Logout/Change-Password with validation | Implemented & tested |
| Audit history, filters, comparison, JSON/CSV/HTML reports | Implemented & tested |
| Optional live read-only cloud connectors (AWS/Azure/GCP) | Interface & truthful unavailable status implemented; live SDK collection not yet configured |
| PDF report export | Optional / planned |
