# CyberShield AI — Security Architecture & Controls

This document distinguishes **implemented security controls** verified in the codebase from **known limitations** and **production-hardening recommendations**. CyberShield AI does not claim external security certifications or production-grade guarantees out of the box.

---

## 1. Implemented Security Controls

### Password Hashing (`bcrypt`)
- Passwords are hashed using `bcrypt.gensalt(rounds=12)` via `hash_password()` and verified with `bcrypt.checkpw()` via `verify_password()` in [`backend/app/services/auth.py`](../backend/app/services/auth.py).
- Plaintext passwords are never stored in `users` or returned by `UserResponse` schemas.
- Failed login attempts record `AUTH_LOGIN_FAILED:<identifier>` in `audit_logs` without logging submitted passwords.

### JWT Session Authentication & Token Revocation
- Successful authentication via `POST /api/auth/login` issues an HMAC-SHA256 (`HS256`) JWT containing `sub`, `username`, `email`, `role`, `full_name`, `jti` (UUID4 token identifier), `iat`, and `exp`.
- Production startup guard: [`backend/app/config.py`](../backend/app/config.py) validates `JWT_SECRET_KEY` when `ENVIRONMENT=production`, raising a `ValueError` if the default development key is unchanged or shorter than 32 characters.
- `get_current_user` decodes the token, verifies expiry, rejects blacklisted `jti` values present in `revoked_tokens` (populated by `POST /api/auth/logout`), and verifies `user.is_active` on every authenticated request.

### Role-Based Access Control (RBAC)
- Every API route outside `/`, `/api/health`, `/api/auth/register`, and `/api/auth/login` enforces JWT authentication.
- Three canonical roles (`admin`, `security_analyst`, `viewer`) are enforced server-side via `RoleChecker` dependencies (`require_admin`, `require_analyst_or_admin`, `require_authenticated_user`), returning HTTP `403` on insufficient privileges.
- Public self-registration (`POST /api/auth/register`) rejects `admin` role requests with HTTP `403`.
- User administration protects against self-lockout by preventing deactivation, role demotion, or deletion of the last active `admin` (`is_last_active_admin`).
- Frontend `AuthContext` clears exposed demo credentials (`LoginPage.tsx` begins with empty inputs and includes no quick-fill passwords in client bundles).

### Input Validation & Query Safety
- Pydantic v2 request models validate IPs (`ipaddress.ip_address`), port ranges (`1..65535`), protocol strings, status enums, query bounds (`hours`, `limit`, `days_back`, `page_size`), and URL/email structure. Core state-changing schemas (auth, user management, detection rules, incidents, threat indicators, Quick Copilot, connectors, user preferences) specify `extra="forbid"` to reject unexpected JSON fields.
- SQLAlchemy parameterized queries (`select`, ORM models) are used across routers and services.
- `GET /api/search` escapes SQL `LIKE` wildcard characters (`\`, `%`, `_`) via `_escape_like()` with explicit `escape="\\"`.

### Audit Logging & SHA-256 Verification Digests
- Authentication events, user administration, rule mutations/simulations/exports, event ingestion detections, incident status transitions/notes/playbook attestations, alert triage, connector actions, report actions, MITRE views, AI analysis calls, and preference updates write records to `audit_logs`.
- Verification digests are calculated using the canonical `compute_audit_hash(audit_id, operator, action, target, ts_iso)` function in [`backend/app/services/detection.py`](../backend/app/services/detection.py):
  `SHA-256(f"{audit_id}|{operator}|{action}|{target}|{ts_iso}")`.
- Forensic evidence packets (`GET /api/incidents/{incident_id}/evidence-packet`) include a canonical SHA-256 `package_integrity` digest over packet contents.

### SQLite Runtime Foreign-Key Enforcement
- [`backend/app/database.py`](../backend/app/database.py) attaches an engine `connect` listener (`enable_sqlite_foreign_keys`) that executes `PRAGMA foreign_keys=ON` on every new SQLite DBAPI connection, enforcing referential integrity (`incident_notes`, `alert_notifications`, `user_preferences`) at runtime.

### Report Export & Download Safeguards
- Implemented in [`backend/app/services/reporting.py`](../backend/app/services/reporting.py) and [`backend/app/routers/reports.py`](../backend/app/routers/reports.py):
  - **XSS Prevention:** All dynamic fields rendered into standalone HTML reports pass through `html.escape(str(val), quote=True)`.
  - **CSV Formula Injection Mitigation:** `safe_csv_val()` prefixes values beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
  - **Secret Redaction:** `redact_sensitive_text()` scrubs bearer tokens, `AKIA...` AWS keys, and inline secret/password key-value patterns before rendering report content.
  - **Safe Download Headers & Size Caps:** `GET /api/reports/{report_id}/download` serves `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`; report generation enforces `MAX_REPORT_SIZE_BYTES` (10 MB).

### User Preference Isolation
- `GET` and `PUT /api/settings/preferences` resolve `user_id` exclusively from the authenticated JWT (`current_user.id`) rather than client-supplied IDs, preventing cross-user preference reads or writes.

---

## 2. Known Security Limitations

1. **No Hardware MFA / Second-Factor Authentication:** Login relies solely on username/email and password. Hardware tokens (WebAuthn/FIDO2) and TOTP MFA are not implemented or enforced.
2. **JWT Storage in `localStorage`:** The SPA stores `cybershield_token` in browser `localStorage`, which exposes active session tokens if an XSS vulnerability were ever introduced in client dependencies. No refresh-token rotation endpoint is implemented (`ACCESS_TOKEN_EXPIRE_MINUTES` defaults to `1440`).
3. **Audit Log Tamper-Evidence Scope:** Each `AuditLog` row computes an independent SHA-256 digest over its own attributes, rather than linking hashes into a sequential cryptographic chain across consecutive rows or writing to append-only external/WORM storage. An attacker with direct write access to the SQLite database file could modify both row fields and `verification_hash`.
4. **No Built-In HTTP Rate Limiting on Auth Routes:** `/api/auth/login` and `/api/auth/register` log failures to `audit_logs` but do not throttle IP addresses or implement account lockouts.
5. **Simulated External Connectors & Threat Feeds:** Connectors (`POST /api/connectors/{connector_id}/test`) and alert dispatchers operate locally without TLS client certificates or real outbound API secret management (`config` fields are stored as plain text strings in SQLite if populated).
6. **Client IP Extraction:** `_client_ip` reads `request.client.host` directly without trusted reverse-proxy `X-Forwarded-For` validation.

---

## 3. Production-Hardening Recommendations

If deploying beyond local development or demonstration use:

1. **Set Production Environment & Strong Secrets:** Run with `ENVIRONMENT=production` and generate a high-entropy `JWT_SECRET_KEY` (`>= 32` characters) via a secrets manager, reducing `ACCESS_TOKEN_EXPIRE_MINUTES` (e.g., 15–60 minutes).
2. **Add TLS Termination & Reverse Proxy Hardening:** Place FastAPI behind Nginx, Caddy, or a cloud load balancer enforcing HTTPS, HSTS, strict `CORS_ORIGINS`, and rate limiting on `/api/auth/login` and `/api/auth/register`.
3. **Move Session Tokens to `HttpOnly` Cookies:** Replace `localStorage` token persistence with `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`) cookies and CSRF protection.
4. **Add MFA for Privileged Accounts:** Require TOTP or WebAuthn for `admin` and `security_analyst` operators before production exposure.
5. **Use Client-Server RDBMS & Immutable Audit Sink:** Migrate from single-file SQLite (`DATABASE_URL`) to PostgreSQL with schema migrations (Alembic), and ship audit records to an external append-only SIEM or WORM log store.
6. **Remove/Rotate Default Seed Accounts:** Never run `backend/seed.py` in production; provision operators individually with strong unique credentials.
