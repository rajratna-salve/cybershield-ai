# CyberShield AI

**Detect. Analyze. Respond.**

CyberShield AI is a full-stack Security Operations Center (SOC) workbench built with React, TypeScript, FastAPI, SQLAlchemy, and SQLite. It provides authenticated event ingestion, deterministic threat detection and incident correlation, MITRE ATT&CK Enterprise coverage mapping, alert triage workflows, rule-based security analysis, empirical SOC metrics, multi-format report exports, and tamper-evident SHA-256 audit logging.

---

## 1. Project Overview and Problem Statement

Security operations teams often contend with fragmented telemetry tools, inconsistent incident states, untrusted operational metrics, and noisy alert queues. CyberShield AI consolidates core SOC workflows—telemetry ingestion, rule evaluation, case management, alert triage, reporting, and audit verification—into a unified single-tenant workbench backed by persistent relational storage and role-based access control (RBAC).

> [!NOTE]
> CyberShield AI is an educational/reference SOC application for local or development environments. Several external integration touchpoints (threat intelligence feeds, alert channel dispatches, telemetry connector handshakes, and rule-based assistant responses) are deterministic or simulated locally rather than connected to live third-party SOC appliances or external LLM providers.

---

## 2. Main Objectives

- **Deterministic Threat Detection:** Evaluate ingested security telemetry against stored detection rules (`CS-001` through `CS-020` and custom rules) using signature pattern matching and rolling time-window velocity thresholds (`SSH Brute Force` and `Multi-Port Scan`).
- **Automated Incident Correlation:** Deduplicate and aggregate correlated detections into incidents (`new` → `investigating` → `contained` → `resolved` / `false_positive`) with analyst investigation notes, manual playbook attestations, and forensic evidence packets.
- **Authentic Telemetry & Metrics:** Drive Overview charts, alert badges, MTTD/MTTC/MTTR metrics, and compliance reports directly from SQLite database records without fabricated fallback metrics.
- **Verified Access & Auditability:** Enforce JWT bearer authentication, token revocation (`revoked_tokens`), three-tier RBAC (`admin`, `security_analyst`, `viewer`), SQLite foreign-key constraints (`PRAGMA foreign_keys=ON`), and SHA-256 verification digests on audit records.

---

## 3. Implemented Features

| Area | Capabilities |
| :--- | :--- |
| **Overview Dashboard** | KPI cards (`resolved` + `false_positive` normalization), real 2-hour UTC security event trend chart (`GET /api/events/trend`), live API/database health indicator (`GET /api/health`), database-backed Quick Copilot query bar, and explicit demo telemetry framing. |
| **Security Events** | Validated event ingestion (`POST /api/events/ingest` for analysts/admins), paginated filtering by severity/status/search (`GET /api/events`), and detail inspection. |
| **Threat Detection & Simulation** | CRUD management for detection rules (`admin` writes), Sigma YAML export for signature rules, and read-only simulation (`POST /api/detection-rules/{rule_id}/simulate`) supporting bounded `limit` and `days_back` query filters. |
| **MITRE ATT&CK Coverage** | Enterprise tactic/technique coverage mapping (`GET /api/mitre/matrix`) aggregating active rules and observed incidents across 14 Enterprise tactics. |
| **Incident Response** | Status workflow transitions, investigation notes, manual playbook step attestation (`POST /api/incidents/{incident_id}/playbook-step`), and SHA-256 signed JSON forensic evidence packets (`GET /api/incidents/{incident_id}/evidence-packet`). |
| **Alerts & Notifications** | Persistent alert queue, unread notification bell and drawer synced with `/api/alerts/summary`, acknowledge/silence/resolve/bulk-acknowledge actions, and local simulated dispatch records. |
| **Threat Intelligence** | Searchable synthetic IOC repository (IP, domain, hash, CVE), defanged indicator normalization, and RBAC-protected status updates (`is_simulated: true`). |
| **Rule-Based AI Assistant** | Deterministic database-backed incident analysis, event context analysis, rule playbooks, and Quick Copilot Q&A (`/api/ai/quick-query`) with explicit unsupported-question handling. |
| **SOC Metrics & Reports** | Empirical MTTD/MTTC/MTTR calculation from stored timestamps, on-demand JSON/CSV/HTML generation (`executive_ops`, `compliance_audit`, `mitre_posture`, `incident_postmortem`), safe downloads, and admin retention pruning. |
| **Telemetry Connectors** | Persistent connector inventory with simulated local handshake tests and synthetic telemetry ingestion (`POST /api/connectors/{connector_id}/ingest`). |
| **Global Search & Settings** | Authenticated `Ctrl+K` / `Cmd+K` global search across incidents, events, alerts, and rules (`GET /api/search`), plus user-isolated persistent preferences (`GET`/`PUT /api/settings/preferences`). |
| **Audit Logs & Team Access** | Searchable SHA-256 hashed audit trail (`admin` / `security_analyst`) and full user administration (`admin`). |

---

## 4. Technology Stack

- **Frontend:** React 19 (`^19.2.8`), TypeScript (`~6.0.2`), Vite (`^8.3.0`), Recharts (`^3.10.1`), Lucide React (`^1.57.0`), Oxlint (`^1.81.0`), Node built-in test runner (`node --test`).
- **Backend:** FastAPI (`>=0.115.0`), Uvicorn (`>=0.32.0`), SQLAlchemy (`>=2.0.35`), Pydantic (`>=2.9.2`), Pydantic Settings (`>=2.5.2`), PyJWT (`>=2.9.0`), bcrypt (`>=4.2.0`), PyYAML (`>=6.0.2`), pytest (`>=8.3.3`), httpx (`>=0.27.2`).
- **Database:** SQLite via SQLAlchemy ORM with runtime `PRAGMA foreign_keys=ON` enforcement.

---

## 5. Architecture Overview

CyberShield AI uses a decoupled SPA + REST API architecture:
- The Vite/React frontend (`src/`) communicates with FastAPI over HTTP/JSON using a centralized `fetch` client ([`src/api/client.ts`](src/api/client.ts)) that injects `Authorization: Bearer <token>` and handles `AbortController` request cancellation and `401` session expiration listeners.
- The FastAPI backend (`backend/app/`) organizes endpoints into 15 modular routers, delegating detection, alerting, metrics, simulation, reporting, MITRE mapping, and evidence-packet generation to `backend/app/services/`.
- SQLite tables (12 ORM models in [`backend/app/models.py`](backend/app/models.py)) are initialized on startup via `Base.metadata.create_all(bind=engine)` in the FastAPI lifespan handler.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component, workflow, and database relationship diagrams.

---

## 6. User Roles and Permissions

Three canonical roles are enforced server-side via dependencies in [`backend/app/services/auth.py`](backend/app/services/auth.py):

| Role | Canonical Value | Access Scope |
| :--- | :--- | :--- |
| **Administrator** | `admin` | Full read/write access, user lifecycle management (`/api/users`), detection rule creation/edits/deletion (`/api/detection-rules`), connector deletion, and report retention pruning. Safeguarded against deactivating, demoting, or deleting the last active admin. |
| **Security Analyst** | `security_analyst` | Read telemetry and analytics; ingest events; triage alerts (`acknowledge`, `silence`, `resolve`); transition incidents; add notes and playbook attestations; simulate rules; manage threat indicators and connectors; generate reports; read audit logs. |
| **Viewer** | `viewer` | Read-only access to dashboards, events, incidents, alerts, rules, MITRE matrix, AI analysis/Quick Copilot, threat intel lookups, global search, reports/metrics, and personal workspace preferences. Cannot mutate SOC records or read `/api/audit-logs`. |

Legacy role aliases (such as `Project Owner`, `SOC Analyst`, `read_only`, and `auditor`) are normalized server-side to the three canonical roles above. Public self-registration (`POST /api/auth/register`) rejects `admin` role requests with HTTP `403`.

---

## 7. Installation Prerequisites (Windows)

- **Python:** 3.12+ (recommended with virtual environment support)
- **Node.js:** 22+ or 24+ (for native TypeScript test execution via `node --test tests/client.test.ts` and Vite build)
- **npm:** Included with Node.js

---

## 8. Windows Setup Instructions

### 1. Clone and enter the workspace

```powershell
cd C:\path\to\cybershield-ai
```

### 2. Configure environment variables

Copy the example environment file and set a strong `JWT_SECRET_KEY`:

```powershell
Copy-Item .env.example .env
```

See [Environment Configuration](#10-environment-configuration) before starting in production mode.

### 3. Install backend dependencies

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Seed development data (optional, from `backend/`)

The development seed script ([`backend/seed.py`](backend/seed.py)) populates development demo user accounts (`rajratna` as `admin`, `analyst_marcus` as `security_analyst`, `auditor_elena` as `viewer`), 20 detection rules (`CS-001`–`CS-020`), baseline security events, incidents, notes, SHA-256 hashed audit logs, and simulated threat indicators.

```powershell
cd backend
.\.venv\Scripts\python.exe seed.py
```

> [!IMPORTANT]
> Demo credentials are never embedded in the frontend Login UI or documentation. Run `seed.py` only in development environments, inspect [`backend/seed.py`](backend/seed.py) locally if you need the local test account details, or register new accounts via `POST /api/auth/register` / `POST /api/users`. Use `--reset-users` only when intentionally resetting seeded test users in development; it deletes only known seeded usernames and preserves custom user accounts.

### 5. Install frontend dependencies

From the repository root:

```powershell
npm install
```

---

## 9. Starting the Application

### Backend Startup

Run Uvicorn from the `backend/` directory:

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> [!NOTE]
> [`backend/app/config.py`](backend/app/config.py) resolves the default SQLite path deterministically to `<repo>/backend/cybershield.db` (and resolves relative `sqlite:///./...` overrides against `backend/`), regardless of current working directory. Environment files are resolved from `<repo>/.env` and optional `<repo>/backend/.env` (with `backend/.env` overriding root `.env`, and OS environment variables overriding both). If two pre-existing database files (`./cybershield.db` and `backend/cybershield.db`) exist from earlier versions, both are preserved untouched pending manual review and reconciliation.

### Frontend Startup

From the repository root:

```powershell
npm run dev
```

Vite serves the application at `http://localhost:5173` by default and points API requests at `VITE_API_BASE_URL` (default `http://localhost:8000`).

---

## 10. Environment Configuration

| Variable | Scope | Default | Description |
| :--- | :--- | :--- | :--- |
| `VITE_API_BASE_URL` | Frontend | `http://localhost:8000` | Base URL for FastAPI REST requests (embedded into client bundle at build time). |
| `JWT_SECRET_KEY` | Backend | Dev fallback in `config.py` | HMAC signing key for HS256 JWTs. Must be customized and at least 32 characters when `ENVIRONMENT=production`. |
| `JWT_ALGORITHM` | Backend | `HS256` | JWT signing algorithm. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Backend | `1440` | Token lifetime in minutes (default 24 hours). |
| `ENVIRONMENT` | Backend | `development` | Application environment (`development` or `production`). Setting `production` enforces strict `JWT_SECRET_KEY` validation on startup. |
| `DEBUG` | Backend | `False` | Application debug flag. |
| `DATABASE_URL` | Backend | `sqlite:///<repo>/backend/cybershield.db` | SQLAlchemy database connection URL. Relative SQLite file paths resolve against `backend/`; in-memory, absolute, and non-SQLite URLs are preserved. |
| `CORS_ORIGINS` | Backend | `["http://localhost:5173","http://127.0.0.1:5173","http://localhost:3000"]` | JSON list or comma-parsed origins permitted by FastAPI CORS middleware. |
| `APP_NAME` | Backend | `CyberShield AI API` | Reported service name on `/` and `/api/health`. |
| `APP_VERSION` | Backend | `0.2.0` | Reported API version. |

---

## 11. Testing & Verification

Full test setup and verification details are documented in [docs/TESTING.md](docs/TESTING.md). Common commands:

```powershell
# Backend tests (from backend/ or repository root)
backend\.venv\Scripts\python.exe -m pytest backend/tests/

# Frontend unit & contract tests
npm test

# TypeScript check, lint, and production bundle
npx tsc -b
npm run lint
npm run build
```

---

## 12. API Documentation Reference

- **Interactive OpenAPI / Swagger UI:** `http://127.0.0.1:8000/docs` (when backend is running)
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **Detailed Endpoint & Schema Reference:** [docs/API.md](docs/API.md)

---

## 13. Security Information

CyberShield AI implements bcrypt password hashing (12 rounds), HS256 JWT sessions with `jti` revocation on logout, server-side RBAC, Pydantic validation, SHA-256 audit log digests, SQLite runtime foreign-key enforcement, HTML escaping / CSV formula-prefix neutralization on exports, and secret pattern redaction in reports.

Hardware MFA is **not** implemented or enforced. See [docs/SECURITY.md](docs/SECURITY.md) for full details of implemented controls, known limitations, and production-hardening steps.

---

## 14. Known Limitations

1. **Simulated External Integrations:** Alert channel deliveries (PagerDuty, Slack, Email, Webhook), threat intelligence feeds (`is_simulated: true`), and connector handshakes/telemetry streams run locally without outbound third-party calls.
2. **Rule-Based AI Engine:** The AI Assistant and Overview Quick Copilot use deterministic database queries and rule templates ([`backend/app/services/ai_analysis.py`](backend/app/services/ai_analysis.py)), not an LLM. Unsupported natural-language queries return `supported: false` honestly.
3. **Uninstrumented Infrastructure SLAs:** Overview infrastructure health displays real backend/database heartbeat status and stored counts; gateway/stream latency and SLA uptime percentages are explicitly marked uninstrumented.
4. **No Hardware MFA / Refresh Tokens:** Authentication relies on username/password login issuing single-session JWTs stored in browser `localStorage` without MFA or automatic refresh-token rotation.
5. **Audit Log Architecture:** Audit records include per-row SHA-256 `verification_hash` values for tamper detection, but rows are not cryptographically hash-chained to prior rows or stored on write-once external media.
6. **Single-File SQLite Deployment:** Suitable for local development and evaluation; not designed for multi-node horizontal scaling or high-throughput ingestion.

---

## 15. Project Directory Structure

```text
cybershield-ai/
├── .env.example                # Environment variable template
├── .oxlintrc.json              # Oxlint configuration
├── index.html                  # Vite SPA entry HTML
├── package.json                # Frontend dependencies & npm scripts
├── tsconfig*.json              # TypeScript project configuration
├── vite.config.ts              # Vite build configuration
├── docs/                       # Architecture, API, Security, Testing documentation
├── tests/
│   └── client.test.ts          # Frontend unit & optional live API contract tests
├── src/
│   ├── App.tsx                 # Root React component with AuthProvider & AppShell
│   ├── api/client.ts           # Typed REST API client & response normalizers
│   ├── components/
│   │   ├── common/             # Badges, GlobalSearchModal, NotificationDrawer, Modals
│   │   └── layout/             # AppShell, Header, Sidebar
│   ├── context/                # AuthContext, NotificationContext, PreferencesContext
│   ├── data/mockData.ts        # Static fallback/demo UI definitions
│   ├── pages/                  # Overview, Events, Detection, Incidents, Alerts, Threat Intel, AI, Reports, Audit, Settings, Team, Integrations, Login
│   └── types/                  # TypeScript API & UI domain interfaces
└── backend/
    ├── requirements.txt        # Python dependencies
    ├── seed.py                 # Explicit development database seeding CLI
    ├── app/
    │   ├── config.py           # Pydantic settings & production secret validator
    │   ├── database.py         # SQLAlchemy engine, SessionLocal, SQLite FK PRAGMA
    │   ├── main.py             # FastAPI app, lifespan table init, CORS, 15 routers
    │   ├── models.py           # 12 SQLAlchemy ORM models
    │   ├── schemas.py          # Pydantic request/response contracts & validators
    │   ├── routers/            # 15 FastAPI router modules
    │   └── services/           # Auth, detection, simulation, AI analysis, alerting, reporting, metrics, MITRE, evidence packet
    └── tests/                  # Pytest unit, RBAC, security, & integration suite
```
