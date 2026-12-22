# CyberShield AI — Testing & Verification Guide

This guide documents test environment setup, directory organization, verification commands, skipped-test behavior, and freshly verified execution results for CyberShield AI.

---

## 1. Test Directory Organization

```text
cybershield-ai/
├── tests/
│   └── client.test.ts                  # Node built-in test suite (API client, store controllers, UI security checks, optional live contract suite)
└── backend/tests/
    ├── conftest.py                     # Session in-memory SQLite engine (`PRAGMA foreign_keys=ON`), transactional `db_session` rollback fixture, `TestClient`
    ├── test_ai_analysis.py             # Rule-based AI incident/event analysis, playbooks, Quick Copilot, RBAC
    ├── test_alerts.py                  # Alert listing, summary counts, acknowledge/silence/resolve, deduplication, simulated dispatch flags
    ├── test_api.py                     # Health, root, events, detection rules, incidents, and audit log search/RBAC/escaping API integration
    ├── test_auth.py                    # Register, login, bcrypt verification, logout revocation (`jti`), `/api/auth/me`
    ├── test_config.py                  # Deterministic SQLite path resolution (`BACKEND_DIR`), relative/in-memory/non-SQLite URLs, `.env` precedence
    ├── test_connectors.py              # Telemetry connector CRUD, simulated handshake tests, synthetic ingestion
    ├── test_database_fk.py             # SQLite `PRAGMA foreign_keys=ON` runtime enforcement across connections and cascades
    ├── test_event_trend.py             # `/api/events/trend` 2-hour UTC aggregation buckets, empty/out-of-window bounds, RBAC
    ├── test_evidence_packet.py         # Incident forensic evidence packet generation, SHA-256 package integrity, audit logging
    ├── test_incidents_management.py    # Incident triage lifecycle, `false_positive` normalization, notes, RBAC
    ├── test_ingestion.py               # Authenticated `POST /api/events/ingest` validation, detection triggering, RBAC
    ├── test_mitre.py                   # MITRE ATT&CK Enterprise matrix aggregation and coverage calculations
    ├── test_playbook_step.py           # Manual playbook step attestation, deduplication (`409`), RBAC
    ├── test_rbac.py                    # Cross-role (`admin`, `security_analyst`, `viewer`) enforcement & user administration
    ├── test_reports.py                 # MTTD/MTTC/MTTR metrics, JSON/CSV/HTML report exports, retention pruning, secret redaction/escaping
    ├── test_search_and_settings.py     # Global search wildcard escaping, user-isolated `/api/settings/preferences` CRUD & validation
    ├── test_security_hardening.py      # Production secret checks, error sanitization, schema validation (`extra="forbid"`)
    ├── test_seed.py                    # Seeded rule codes, MITRE mappings, canonical `compute_audit_hash` checks, user preservation
    ├── test_simulation.py              # Detection rule simulation (`limit`, `days_back`), read-only guarantees, Sigma YAML export
    ├── test_threat_intel.py            # Curated/simulated threat indicator lookup, defang normalization, RBAC, correlation
    └── test_utils.py                   # Shared `compute_audit_hash` SHA-256 digest & `get_client_ip` fallback/proxy-header safety
```

---

## 2. Backend Test Setup & Execution (`pytest`)

Backend tests use an isolated in-memory SQLite database configured in [`backend/tests/conftest.py`](../backend/tests/conftest.py) with transactional rollback per test, so running `pytest` does not modify `backend/cybershield.db` or `./cybershield.db`.

### Prerequisites
Ensure the Python virtual environment in `backend/.venv` has `backend/requirements.txt` installed (`pytest>=8.3.3`, `httpx>=0.27.2`).

### Run Complete Backend Suite

From the `backend/` directory (Windows PowerShell):

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

Or from the repository root:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/ -v
```

### Run Targeted Backend Tests

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests/test_database_fk.py backend/tests/test_seed.py -v
```

---

## 3. Frontend Test Setup & Execution (`node --test`)

Frontend tests live in [`tests/client.test.ts`](../tests/client.test.ts) and execute directly with Node's built-in TypeScript-capable test runner (`node --test tests/client.test.ts`).

### Run Frontend Tests

From the repository root:

```powershell
npm test
```

### Interpreting Skipped Frontend Tests

The final suite inside [`tests/client.test.ts`](../tests/client.test.ts), `Live Backend API contract verification`, probes `http://127.0.0.1:8000/api/health` with a 1-second timeout:

- **When FastAPI is not running locally:** Node reports `1` skipped test (`FastAPI backend server is not running on http://127.0.0.1:8000. Skipping live contract checks.`) while executing all 46 unit, store, API-client serialization, and security regression tests. This is expected in offline/CI runs without a live backend server.
- **When FastAPI is running on port `8000` (with seeded development data):** All 47 tests execute against the running server as well. Note that some checks in `tests/client.test.ts` assume seeded development users (`seed.py`) are present in that live backend database.

---

## 4. TypeScript, Lint & Production Build Checks

Run all commands from the repository root:

### TypeScript Typecheck

```powershell
npx tsc -b
```

### Frontend Linter (`oxlint`)

Configuration lives in [`.oxlintrc.json`](../.oxlintrc.json):

```powershell
npm run lint
```

### Production Bundle Build

Runs `tsc -b` followed by `vite build` outputting bundled assets to `dist/`:

```powershell
npm run build
```

---

## 5. Freshly Verified Check Results (Phase 11 Complete — H1–H4, M1–M7, L1–L4)

The following results were verified after completing all Phase 11 items (including L1 audit-log search, L2 shared utilities, L3 lint cleanup, and L4 deterministic SQLite path configuration):

| Check | Command | Exit Code | Verified Result |
| :--- | :--- | :---: | :--- |
| **Backend Test Suite** | `Set-Location backend; .\.venv\Scripts\python.exe -m pytest -v` | `0` | **375 passed**, 0 failed, 8 upstream Starlette deprecation warnings (in `72.56s`) |
| **TypeScript Build Check** | `npx tsc -b` | `0` | Passed cleanly |
| **Frontend Test Suite** | `npm test` | `0` | **46 passed**, 0 failed, **1 skipped** (`Live Backend API contract verification` — no live server on `127.0.0.1:8000`) |
| **Frontend Linter** | `npm run lint` | `0` | **0 errors**, **21 warnings** across `43` files |
| **Production Build** | `npm run build` | `0` | Built `dist/` assets in `856ms` |

### Retained Lint Warnings (`21`, `0` Errors)

No lint suppression comments were added. After fixing `AppShell.tsx`'s render-time `searchStateRef` assignment in L3 (`22 → 21` warnings), the remaining 21 warnings are intentionally retained to avoid unnecessary churn or risky behavioral refactors:

- **`1 × react(only-export-components)`** (`src/context/AuthContext.tsx:140`): Exports `useAuth` alongside `AuthProvider` (dev Fast Refresh only; no runtime bug).
- **`1 × react(refs)`** (`src/components/layout/AppShell.tsx`): False positive on a lazy `getState: () => searchStateRef.current` closure inside `useMemo`; the ref is not read during render.
- **`2 × react(purity)`** (`src/pages/AIAssistantPage.tsx:138, 140`): False positives on `Date.now()` / `new Date().toLocaleTimeString()` inside the async `handleSendPrompt` event handler (not invoked during render).
- **`17 × react(set-state-in-effect)`**: React Compiler optimization hints across existing working data-fetch effects and prop/context-sync effects.

*(L4 configuration tests in `backend/tests/test_config.py` use isolated `tmp_path` directories and verify that `DATABASE_URL` resolves deterministically to `<repo>/backend/cybershield.db` from any working directory without touching existing `.db` files.)*
