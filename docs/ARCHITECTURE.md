# CyberShield AI — System Architecture

This document describes the implemented software architecture, component responsibilities, authentication/RBAC enforcement flow, operational SOC workflows, and database schema of CyberShield AI.

---

## 1. High-Level Architecture

CyberShield AI follows a client–server architecture consisting of a Vite/React TypeScript single-page application communicating over REST/JSON with a modular FastAPI backend persisted to SQLite via SQLAlchemy.

```mermaid
flowchart LR
    UI["React 19 SPA (src/)"] -->|"HTTP/JSON + JWT Bearer"| API["FastAPI App (backend/app/main.py)"]
    API --> AUTH["Auth & RBAC Dependencies (services/auth.py)"]
    API --> ROUTERS["15 Domain Routers (app/routers/)"]
    ROUTERS --> SERVICES["Business Services (app/services/)"]
    SERVICES --> ORM["SQLAlchemy 2.0 ORM (app/models.py)"]
    ORM -->|"PRAGMA foreign_keys=ON"| DB[("SQLite Database")]
```

---

## 2. Frontend Architecture (`src/`)

The frontend is organized around context providers and page-level workspaces without external state-management libraries:

- **API Layer ([`src/api/client.ts`](../src/api/client.ts)):** Centralizes all REST calls against `VITE_API_BASE_URL` (default `http://localhost:8000`), injects JWT tokens from in-memory/`localStorage` (`cybershield_token`), normalizes legacy backend status formats (such as mapping `false-positive` to `false_positive`), exposes typed `ApiClientError` responses, and triggers `onUnauthorized` callbacks on HTTP `401`.
- **Context Providers (`src/context/`):**
  - `AuthContext.tsx`: Restores active sessions via `GET /api/auth/me`, manages login/logout state, and exposes role helpers.
  - `NotificationContext.tsx` + `notificationStore.ts`: Maintains shared notification/alert state across `Header.tsx`, `NotificationDrawer.tsx`, and `Sidebar.tsx`, keeping header badge counts aligned with `summary.active_alerts` (`dispatched` + `pending`) from `/api/alerts/summary`.
  - `PreferencesContext.tsx` + `preferencesStore.ts`: Loads and persists authenticated user preferences from `/api/settings/preferences` and initializes the default landing page on session load.
- **Layout & Navigation (`src/components/layout/`, `src/components/common/`):**
  - `AppShell.tsx` hosts state-based page navigation (`overview`, `events`, `detection`, `intelligence`, `incidents`, `alerts`, `reports`, `audit`, `ai`, `integrations`, `team`, `settings`), registers global `Ctrl+K` / `Cmd+K` search shortcuts, and switches to `LoginPage.tsx` when unauthenticated.
  - `GlobalSearchModal.tsx` + `globalSearchStore.ts` provide debounced, cancellable keyword queries with stale-response sequence protection and page navigation deep links.

---

## 3. Backend & Database Layer (`backend/app/`)

### FastAPI Application & Lifespan ([`backend/app/main.py`](../backend/app/main.py))

- Initializes database tables on startup using `Base.metadata.create_all(bind=engine)` inside the FastAPI `lifespan` context manager.
- Configures `CORSMiddleware` using `settings.CORS_ORIGINS` from [`backend/app/config.py`](../backend/app/config.py).
- Registers a global `Exception` handler returning generic HTTP `500` responses without internal tracebacks.
- Mounts 15 domain routers under `/api/*`.

### SQLAlchemy & SQLite Configuration ([`backend/app/database.py`](../backend/app/database.py))

- Uses SQLAlchemy 2.0 `create_engine` with `pool_pre_ping=True` and `check_same_thread=False` for SQLite.
- Registers `enable_sqlite_foreign_keys` via `@sa_event.listens_for(target_engine, "connect")` so every new SQLite DBAPI connection executes `PRAGMA foreign_keys=ON` before application queries run (scoped strictly to `dialect.name == "sqlite"`).

---

## 4. Authentication & RBAC Flow

```mermaid
sequenceDiagram
    participant Client as React Frontend
    participant Auth as /api/auth/*
    participant Dep as auth.py Dependencies
    participant DB as SQLite (users, revoked_tokens, audit_logs)

    Client->>Auth: POST /api/auth/login (username, password)
    Auth->>DB: Lookup user & verify bcrypt hash
    DB-->>Auth: Active user verified
    Auth->>DB: Write AuditLog (AUTH_LOGIN_SUCCESS)
    Auth-->>Client: HS256 JWT (sub, username, role, jti, exp)

    Client->>Dep: Request with Authorization: Bearer <JWT>
    Dep->>Dep: Decode JWT & verify signature/exp
    Dep->>DB: Check revoked_tokens for jti & verify user.is_active
    Dep->>Dep: Enforce RoleChecker (admin / security_analyst / viewer)
    Dep-->>Client: Authorized or HTTP 401 / 403
```

1. **Password Verification:** Credentials are verified using `bcrypt` with 12 salt rounds (`gensalt(rounds=12)`).
2. **Session Tokens:** `create_access_token()` signs HS256 JWT payloads containing `sub`, `username`, `email`, `role`, `full_name`, unique `jti`, `iat`, and `exp`.
3. **Revocation:** `POST /api/auth/logout` extracts `jti` and inserts a row into `revoked_tokens`. Subsequent requests with that token are rejected with HTTP `401`.
4. **Role Enforcement:** Dependency callables `require_authenticated_user`, `require_analyst_or_admin`, and `require_admin` enforce least privilege at the FastAPI dependency layer. Legacy role strings are mapped deterministically via `normalize_role()`.

---

## 5. Core Application Workflows

### Telemetry Ingestion & Deterministic Detection
- Analysts or administrators submit telemetry to `POST /api/events/ingest` (or simulate connector ingestion via `POST /api/connectors/{connector_id}/ingest`).
- `DetectionEngine` ([`backend/app/services/detection.py`](../backend/app/services/detection.py)) evaluates signature rules (`CS-001`, `CS-003`, `CS-004`, `CS-005`, `CS-010`) and 10-minute rolling velocity rules (`CS-002` SSH brute force `>= 5` attempts; `CS-012` horizontal port scan `>= 5` distinct ports).
- Matched detections escalate event severity when higher, enrich `mitre_tactic`, deduplicate against open incidents (`new`, `investigating`, `contained`) for the same `destination_ip` within 2 hours or create a new `Incident`, increment rule `triggers_count`, dispatch local alert records (`AlertDispatcher`), and write SHA-256 hashed `AuditLog` entries.

### Incident Investigation & Response
- Analysts transition incident statuses (`new`, `investigating`, `contained`, `resolved`, `false_positive`) via `PATCH /api/incidents/{incident_id}` or `/status`. Legacy `false-positive` inputs and outputs are normalized to `false_positive`.
- Status updates automatically create `IncidentNote` records (`note_type="status_change"`) and `AuditLog` entries.
- Analysts record free-text notes (`POST /api/incidents/{incident_id}/notes`) and manual playbook attestations (`POST /api/incidents/{incident_id}/playbook-step` with per-incident `step_id` deduplication). Playbook completions explicitly record `is_automated: false` analyst attestations—CyberShield AI does not run automated endpoint isolation or firewall blocking.
- Any authenticated user can export a deterministic JSON forensic evidence packet (`GET /api/incidents/{incident_id}/evidence-packet`) stamped with a canonical SHA-256 package digest.

### Alert & Notification Lifecycle
- Alerts stored in `alert_notifications` are listed via `GET /api/alerts` and summarized via `GET /api/alerts/summary` (`active_alerts` counts alerts with status `dispatched` or `pending`).
- Analysts/admins transition alerts via `/acknowledge`, `/silence` (5–1440 minutes), `/resolve`, and `/bulk-acknowledge`.
- Header, NotificationDrawer, and Sidebar read from the shared `NotificationContext` store, ensuring immediate badge synchronization after backend confirmation.

### Detection Simulation & Sigma Export
- `SimulationEngine` ([`backend/app/services/simulation.py`](../backend/app/services/simulation.py)) runs read-only evaluations of signature and SSH/port-scan rules against stored `SecurityEvent` rows bounded by optional `limit` (`1..10000`) and `days_back` (`1..3650`) parameters, returning matched IDs and explicit evaluation notes/limitations.
- `SigmaExporter` exports signature-based rules to Sigma YAML (`GET /api/detection-rules/{rule_id}/sigma`) and rejects velocity/custom rules with HTTP `422`.

### Rule-Based Security Analysis & Quick Copilot
- `AIAnalysisEngine` ([`backend/app/services/ai_analysis.py`](../backend/app/services/ai_analysis.py)) builds structured incident dossiers, single-event analyses, rule playbooks, and Quick Copilot answers (`POST /api/ai/quick-query`) strictly from SQLite queries and deterministic templates—never calling external LLMs or fabricating answers for unsupported topics (`supported: false`).

### Threat Intelligence (Simulated Feed)
- `ThreatIntelligencePage.tsx` and `/api/threat-intel/*` query `threat_indicators` (auto-seeding 5 default synthetic indicators when empty), normalize defanged notation (`[.]`), and enforce backend-confirmed state transitions (no retained optimistic state on failure). All list/lookup payloads carry `is_simulated: true`.

### Reporting & SOC Metrics
- `MetricsEngine` ([`backend/app/services/metrics.py`](../backend/app/services/metrics.py)) computes MTTD, MTTC, and MTTR exclusively from verified incident/event timestamps when sample data is valid.
- `ReportGenerator` creates downloadable `json`, `csv`, and standalone `html` artifacts up to 10 MB, persisting them in `generated_reports` with secret redaction, HTML escaping, CSV formula escaping, and admin retention pruning (`DELETE /api/reports/retention`).

### Global Search & User Preferences
- `GET /api/search` executes SQL `LIKE`-escaped queries across incidents, security events, alerts, and detection rules.
- `GET` and `PUT /api/settings/preferences` read and update `user_preferences` rows scoped strictly to `current_user.id`.

---

## 6. Database Schema Overview

Defined in [`backend/app/models.py`](../backend/app/models.py) across 12 SQLAlchemy tables:

```mermaid
erDiagram
    users ||--o| user_preferences : "has workspace settings"
    incidents ||--o{ incident_notes : "tracks triage history"
    incidents ||--o{ alert_notifications : "triggers alerts"

    users {
        string id PK
        string username UK
        string email UK
        string role
        boolean is_active
    }
    user_preferences {
        string id PK
        string user_id FK
        string default_landing_page
        int events_page_size
        string timezone
        string default_report_format
        string alert_min_severity
    }
    security_events {
        string id PK
        datetime timestamp
        string source_ip
        string destination_ip
        int port
        string protocol
        string severity
        string status
    }
    detection_rules {
        string id PK
        string code UK
        string mitre_id
        string severity
        string status
        int triggers_count
    }
    incidents {
        string id PK
        string severity
        string status
        string affected_asset
        int events_count
    }
    incident_notes {
        string id PK
        string incident_id FK
        string note_type
        string author_name
    }
    alert_notifications {
        string id PK
        string incident_id FK
        string channel
        string status
        string severity
    }
    audit_logs {
        string id PK
        string operator
        string action
        string target
        string verification_hash
    }
    revoked_tokens {
        string id PK
        string jti UK
        datetime expires_at
    }
    threat_indicators {
        string id PK
        string indicator_type
        string value UK
        string status
    }
    generated_reports {
        string id PK
        string report_type
        string format
        int file_size_bytes
    }
    integration_connectors {
        string id PK
        string name UK
        string connector_type
        string status
    }
```
