# Security Model — CloudGuard Audit

## Design Principles

1. **Read-Only & Defensive Only:** CloudGuard Audit never creates, modifies, deletes, or remediates cloud resources automatically. It performs no active network probing or offensive scanning.
2. **Untrusted Input Handling:** Uploaded files are strictly checked for extension (`.json`, `.yaml`, `.yml`), UTF-8 decoding, byte size (default 5 MB), resource count (default 1,000), and Pydantic schema validity. YAML is loaded exclusively with `yaml.safe_load`.
3. **No Secret Hardcoding:** All runtime secrets (`JWT_SECRET_KEY`, `DATABASE_URL`, optional demo credentials) are read from environment variables. `.env`, SQLite databases, uploads, and credentials are excluded via `.gitignore`.
4. **Authentication & Isolation:** Passwords are hashed using salted `scrypt` (`N=16384, r=8, p=1`) and verified in constant time (`hmac.compare_digest`). Sessions use HS256 JWT tokens with revocation on logout (`revoked_tokens`). Login endpoints enforce sliding-window rate limiting per IP+email. Users can only view, compare, export, or delete their own audits.
5. **Output Safety:** All user-controlled strings in standalone HTML reports are escaped using `html.escape`. CSV export neutralizes formula injection prefixes (`=`, `+`, `-`, `@`).
6. **Data Minimization:** Raw uploaded snapshot JSON is **not** retained in the database by default (`RETAIN_RAW_SNAPSHOT=false`). Only normalized finding summaries and evidence fields are stored.
7. **Error Safety:** Unhandled exceptions return generic HTTP 500 JSON responses without stack traces or internal filesystem paths. Logs pass through a best-effort secret redaction filter.

## Threat Assumptions & Limitations

- The default in-memory rate limiter is suitable for single-process demos; multi-worker deployments should back rate limiting with Redis.
- `DEMO_MODE=true` seeds a known local evaluation account. Always set `DEMO_MODE=false`, configure a strong random `JWT_SECRET_KEY`, enable `COOKIE_SECURE=true`, and deploy behind TLS before exposing publicly.
- Passing all snapshot checks does **not** certify security or regulatory compliance. Snapshots capture a point-in-time subset of configuration and cannot detect runtime compromise or unmodeled controls.
- Live cloud connectors require least-privilege read-only IAM roles/managed identities and must be explicitly enabled by the operator. Never provide root account keys.
