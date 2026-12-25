# API Reference

Interactive OpenAPI documentation is served at `/docs` when the backend is running.

## Authentication (`/api/auth`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/auth/demo-status` | Public | Reports whether local demo credentials are enabled |
| `POST` | `/api/auth/register` | Public | Create user account (strong password policy enforced) |
| `POST` | `/api/auth/login` | Public | Authenticate user (rate-limited; returns JWT + HttpOnly cookie) |
| `POST` | `/api/auth/logout` | Optional | Revoke active JWT `jti` and clear session cookie |
| `GET` | `/api/auth/me` | Required | Return current authenticated user profile |
| `POST` | `/api/auth/change-password` | Required | Update password after verifying current password |

## Metadata & Discovery

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Public | Service health and version check |
| `GET` | `/api/rules` | Required | List all 18 detection rules and required fields |
| `GET` | `/api/providers` | Required | Truthful status & read-only permissions per provider |
| `GET` | `/api/fixtures` | Required | List bundled safe demo fixtures |
| `GET` | `/api/dashboard/metrics` | Required | Real aggregated metrics from persisted user audits |

## Audits & Reports (`/api/audits`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/audits` | Required | Multipart upload of `.json`/`.yaml`/`.yml` snapshot |
| `POST` | `/api/audits/demo` | Required | Run an audit against a bundled demo fixture |
| `GET` | `/api/audits` | Required | Paginated scan history (`page`, `page_size`, `provider`) |
| `GET` | `/api/audits/compare` | Required | Diff findings (`baseline_id`, `current_id`) |
| `GET` | `/api/audits/{audit_id}` | Required | Full audit summary, findings, and evaluation notes |
| `GET` | `/api/audits/{audit_id}/findings` | Required | Filterable findings (`severity`, `category`, `provider`, `search`) |
| `GET` | `/api/audits/{audit_id}/export` | Required | Download report (`format=json\|csv\|html`) |
| `DELETE` | `/api/audits/{audit_id}` | Required | Delete an audit owned by the current user |
