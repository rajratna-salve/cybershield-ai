# CyberShield AI — REST API Reference

This reference documents every endpoint implemented in [`backend/app/routers/`](../backend/app/routers/) and [`backend/app/main.py`](../backend/app/main.py) along with authentication requirements, RBAC roles, request parameters, and response behavior.

- **Default Base URL:** `http://127.0.0.1:8000`
- **Authentication Header:** `Authorization: Bearer <access_token>`
- **Interactive Docs:** `/docs` (Swagger UI) and `/redoc` (ReDoc)
- **Common Auth Errors:**
  - `401 Unauthorized` — Missing, expired, malformed, or revoked (`revoked_tokens`) JWT bearer token.
  - `403 Forbidden` — Authenticated user lacks the required role (`admin` or `security_analyst`) or account is inactive (`is_active=false`).
  - `422 Unprocessable Entity` — Pydantic request or FastAPI query/path validation failure.

---

## 1. Root & System Health

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /` | Public (`include_in_schema=False`) | None | Returns `{ "service": APP_NAME, "version": APP_VERSION, "docs": "/docs" }`. |
| `GET /api/health` | Public | None | Executes `SELECT 1` heartbeat against the DB. Returns `HealthResponse` (`status: "ok" \| "degraded"`, `app_name`, `version`, `environment`, `database_status: "healthy" \| "unhealthy"`, `timestamp`). |

---

## 2. Authentication (`/api/auth`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `POST /api/auth/register` | Public | JSON (`UserRegisterRequest`, `extra="forbid"`): `username` (3–64, alphanumeric/`_`/`-`), `email`, `password` (8–128), opt `full_name`, opt `role` (defaults to `"security_analyst"`). | `201` returning `UserResponse` + creates `AuditLog` (`USER_REGISTERED`). `403` if normalized role is `admin`. `409` on duplicate `username` or `email`. |
| `POST /api/auth/login` | Public | JSON (`LoginRequest`, `extra="forbid"`): `username` (username or email), `password`. | `200` returning `TokenResponse` (`access_token`, `token_type="bearer"`, `expires_in`, `user`) + writes `AUTH_LOGIN_SUCCESS` audit log. `401` on invalid credentials (logs `AUTH_LOGIN_FAILED`). `403` if user is inactive. |
| `POST /api/auth/logout` | Any authenticated user | `Authorization: Bearer <token>` | `200` returning `LogoutResponse`; stores token `jti` in `revoked_tokens` and records `AUTH_LOGOUT` audit entry. `401` if unauthenticated. |
| `GET /api/auth/me` | Any authenticated user | None | `200` returning `UserResponse` for current session. `401` if unauthenticated. |

---

## 3. User Administration (`/api/users`)

All endpoints require `admin` (`require_admin`).

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/users` | `admin` | Query: opt `role` (max 64), opt `is_active` (bool). | `200` list of `UserResponse` ordered by `created_at` desc. |
| `POST /api/users` | `admin` | JSON (`UserCreateRequest`, `extra="forbid"`): `username`, `email`, `password` (min 8), opt `full_name`, `role` (`admin \| security_analyst \| viewer` + aliases), `is_active`. | `201` `UserResponse` + `USER_CREATED` audit log. `409` on duplicate username/email. |
| `GET /api/users/{user_id}` | `admin` | Path: `user_id` | `200` `UserResponse`. `404` if not found. |
| `PATCH /api/users/{user_id}` | `admin` | Path: `user_id`; JSON (`UserUpdateRequest`, `extra="forbid"`): opt `full_name`, `role`, `is_active`. | `200` `UserResponse` + `USER_UPDATED` audit log. `400` if demoting or deactivating the last active admin. `404` if not found. |
| `POST /api/users/{user_id}/reset-password` | `admin` | Path: `user_id`; JSON (`UserPasswordResetRequest`, `extra="forbid"`): `new_password` (8–128). | `200` status confirmation + `USER_PASSWORD_RESET` audit log. `404` if not found. |
| `DELETE /api/users/{user_id}` | `admin` | Path: `user_id` | `200` `{ "status": "deleted", ... }` + `USER_DELETED` audit log. `400` if last active admin. `404` if not found. |

---

## 4. Security Events (`/api/events`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `POST /api/events/ingest` | `admin` or `security_analyst` | JSON (`EventIngestRequest`): `source_ip`, `destination_ip` (IPv4/IPv6), `port` (`1..65535`), `protocol` (1–16), `event_type` (1–128), opt `severity` (`critical\|high\|medium\|low`), opt `status` (`blocked\|flagged\|allowed`), opt `source_location`, opt `mitre_tactic`, opt `raw_payload`, opt `timestamp`. | `201` `EventIngestResponse` (`status="ingested"`, `event`, `matched_rules`, `incident_created`, `audit_logged`). Runs `DetectionEngine`. `422` on invalid IP/port/fields. `500` on DB error. |
| `GET /api/events` | Any authenticated user | Query: `page` (`>=1`, default `1`), `page_size` (`1..200`, default `25`), opt `severity`, opt `status`, opt `search` (matches `source_ip`, `destination_ip`, `event_type`). | `200` `PaginatedEventsResponse` ordered by `timestamp` desc. |
| `GET /api/events/trend` | Any authenticated user | Query: `hours` (even int `2..168`, default `24`). | `200` `EventTrendResponse` with 2-hour UTC `buckets` (`total_events`, `flagged_events`, `blocked_events`). `422` if `hours` is odd or out of bounds. |
| `GET /api/events/{event_id}` | Any authenticated user | Path: `event_id` | `200` `SecurityEventResponse`. `404` if not found. |

---

## 5. Detection Rules & Simulation (`/api/detection-rules`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/detection-rules` | Any authenticated user | Query: opt `severity`, opt `status` (`active\|disabled\|testing`). | `200` `List[DetectionRuleResponse]` sorted by severity then name. |
| `GET /api/detection-rules/{rule_id}` | Any authenticated user | Path: `rule_id` | `200` `DetectionRuleResponse`. `404` if not found. |
| `POST /api/detection-rules` | `admin` | JSON (`DetectionRuleCreateRequest`, `extra="forbid"`): `code`, `name`, `category`, `mitre_id`, `mitre_name`, `severity`, opt `status`, `threshold`, `description`. | `201` `DetectionRuleResponse` + `RULE_CREATED` audit log. `409` on duplicate `code`. |
| `PATCH /api/detection-rules/{rule_id}` | `admin` | Path: `rule_id`; JSON (`DetectionRuleUpdateRequest`, `extra="forbid"`): optional fields matching create minus `code`. | `200` `DetectionRuleResponse` + `RULE_UPDATED` audit log. `404` if not found. |
| `DELETE /api/detection-rules/{rule_id}` | `admin` | Path: `rule_id` | `200` `{ "status": "deleted", ... }` + `RULE_DELETED` audit log. `404` if not found. |
| `POST /api/detection-rules/{rule_id}/simulate` | `admin` or `security_analyst` | Path: `rule_id`; Query: opt `limit` (`1..10000`), opt `days_back` (`1..3650`). | `200` `SimulationResult` (read-only against `SecurityEvent`, writes `RULE_SIMULATION` audit log). `404` if rule missing. `422` if query bounds invalid. |
| `GET /api/detection-rules/{rule_id}/sigma` | Any authenticated user | Path: `rule_id` | `200` `SigmaExportResponse` + `SIGMA_EXPORT` audit log. `422` for velocity/custom rules that cannot export faithfully. `404` if not found. |

---

## 6. Incidents (`/api/incidents`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/incidents` | Any authenticated user | Query: opt `severity`, opt `status` (normalizes `false-positive` to `false_positive`), opt `search`, `sort_by` (`created_at\|updated_at\|events_count\|severity\|title\|affected_asset`), `sort_order` (`asc\|desc`), opt `page` (`>=1`), opt `page_size` (`1..100`). | `200` `PaginatedIncidentsResponse` if `page` or `page_size` is provided, else `List[IncidentResponse]`. |
| `GET /api/incidents/stats/summary` | Any authenticated user | None | `200` dictionary mapping normalized statuses (e.g. `new`, `investigating`, `contained`, `resolved`, `false_positive`) to counts. |
| `GET /api/incidents/{incident_id}` | Any authenticated user | Path: `incident_id` | `200` `IncidentResponse` with nested `notes`. `404` if not found. |
| `PATCH /api/incidents/{incident_id}/status` and `PATCH /api/incidents/{incident_id}` | `admin` or `security_analyst` | Path: `incident_id`; JSON (`IncidentStatusUpdateRequest`, `extra="forbid"`): `status` (`new\|investigating\|contained\|resolved\|false_positive`), opt `reason`. | `200` updated `IncidentResponse`; adds `status_change` note and `INCIDENT_STATUS_UPDATE` audit entry. `404` if missing. `422` on invalid status. |
| `POST /api/incidents/{incident_id}/notes` | `admin` or `security_analyst` | Path: `incident_id`; JSON (`IncidentNoteCreateRequest`, `extra="forbid"`): `content` (1–4000). | `201` `IncidentNoteResponse` + `INCIDENT_NOTE_ADDED` audit log. `422` if blank. `404` if incident missing. |
| `GET /api/incidents/{incident_id}/notes` | Any authenticated user | Path: `incident_id` | `200` `List[IncidentNoteResponse]` newest first. `404` if incident missing. |
| `GET /api/incidents/{incident_id}/evidence-packet` | Any authenticated user | Path: `incident_id` | `200` `ForensicEvidencePacket` with SHA-256 `package_integrity` digest + audit log. `404` if missing. |
| `POST /api/incidents/{incident_id}/playbook-step` | `admin` or `security_analyst` | Path: `incident_id`; JSON (`PlaybookStepCompletionRequest`): `step_id`, `category` (`containment\|investigation\|eradication\|recovery`), `step_description`, `verification_notes`. | `201` `PlaybookStepCompletionResponse` (`is_automated=false`) + `IncidentNote` + `AuditLog`. `409` on duplicate `step_id` for the incident. `404` if incident missing. `422` on validation error. |

---

## 7. Alert Notifications (`/api/alerts`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/alerts` | Any authenticated user | Query: `page`, `page_size` (`1..200`), opt `status`, `channel`, `severity`, `search`. | `200` `PaginatedAlertsResponse` (auto-seeds baseline alerts when table is empty). |
| `GET /api/alerts/summary` | Any authenticated user | None | `200` `AlertSummaryResponse` (`total_alerts`, `active_alerts` counting `dispatched` + `pending`, `acknowledged_alerts`, `muted_alerts`, `resolved_alerts`, `by_channel`, `by_severity`, `rate_limiter_active`). |
| `GET /api/alerts/{alert_id}` | Any authenticated user | Path: `alert_id` | `200` `AlertNotificationResponse`. `404` if not found. |
| `POST /api/alerts/{alert_id}/acknowledge` | `admin` or `security_analyst` | Path: `alert_id`; Opt JSON (`AlertAcknowledgeRequest`): `note`. | `200` updated `AlertNotificationResponse` + audit log. `404` if not found. |
| `POST /api/alerts/{alert_id}/silence` | `admin` or `security_analyst` | Path: `alert_id`; JSON (`AlertSilenceRequest`): `silence_duration_minutes` (`5..1440`, default `60`), `reason` (`3..256`). | `200` updated `AlertNotificationResponse` + audit log. `404` if not found. |
| `POST /api/alerts/{alert_id}/resolve` | `admin` or `security_analyst` | Path: `alert_id` | `200` updated `AlertNotificationResponse` + audit log. `404` if not found. |
| `POST /api/alerts/bulk-acknowledge` | `admin` or `security_analyst` | JSON (`BulkAlertAcknowledgeRequest`): `alert_ids` (1–100 IDs). | `200` list of acknowledged `AlertNotificationResponse` items (skips unknown IDs). |

---

## 8. MITRE ATT&CK Coverage (`/api/mitre`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/mitre/matrix` | Any authenticated user | None | `200` `MitreMatrixResponse` across 14 Enterprise tactics + records `MITRE_MATRIX_VIEW` audit log. |

---

## 9. Threat Intelligence (`/api/threat-intel`)

Responses set `is_simulated: true` to mark curated/synthetic feed records.

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/threat-intel/indicators` | Any authenticated user | Query: `page`, `page_size` (`1..200`), opt `indicator_type` (`ip\|domain\|hash\|cve`), `status` (`active\|monitoring\|blocked\|retired`), `search`. | `200` `PaginatedThreatIndicatorsResponse` (`is_simulated=true`). |
| `GET /api/threat-intel/lookup` | Any authenticated user | Query: `query` (1–256 chars; strips whitespace and normalizes `[.]` defanging). | `200` `ThreatIntelligenceLookupResponse` (`found`, `indicator`, `reputation_summary`, `is_simulated=true`). |
| `POST /api/threat-intel/indicators` | `admin` or `security_analyst` | JSON (`ThreatIndicatorCreateRequest`, `extra="forbid"`): `indicator_type`, `value`, `threat_score` (`0..100`), opt `adversary`, `confidence`, `status`, `source`, `tags`, `description`. | `201` `ThreatIndicatorResponse` + `IOC_CREATED` audit log. `409` on duplicate normalized value. |
| `PATCH /api/threat-intel/indicators/{indicator_id}/status` | `admin` or `security_analyst` | Path: `indicator_id`; JSON (`ThreatIndicatorUpdateRequest`, `extra="forbid"`): opt `status`, `threat_score`, `confidence`, `description`. | `200` updated `ThreatIndicatorResponse` + `IOC_STATUS_UPDATED` audit log. `404` if not found. |

---

## 10. Rule-Based AI Analysis (`/api/ai`)

Deterministic rule-based endpoints using stored database records (no external LLM).

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `POST /api/ai/analyze-incident/{incident_id}` | Any authenticated user | Path: `incident_id` | `200` `AIIncidentAnalysisResponse` + `AI_INCIDENT_ANALYSIS` audit log. `404` if missing. |
| `POST /api/ai/analyze-event/{event_id}` | Any authenticated user | Path: `event_id` | `200` `AIEventAnalysisResponse` + `AI_EVENT_ANALYSIS` audit log. `404` if missing. |
| `GET /api/ai/investigation-playbook/{rule_code}` | Any authenticated user | Path: `rule_code` | `200` `InvestigationPlaybookResponse` + `AI_PLAYBOOK_ACCESS` audit log. `404` if missing. |
| `POST /api/ai/quick-query` | Any authenticated user | JSON (`AIQuickQueryRequest`, `extra="forbid"`): `query` (2–500 non-whitespace chars). | `200` `AIQuickQueryResponse` (`supported`, `intent`, `answer`, `citations`, `supported_topics`) + audit log. Unsupported questions return `supported=false`. `422` on blank/invalid payload. |

---

## 11. SOC Metrics & Reports (`/api/reports`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/reports/metrics` | Any authenticated user | None | `200` `SOCMetricsResponse` (empirical `mttd_*`, `mttc_*`, `mttr_*`, severity/status breakdowns, top targeted assets, analyst stats). |
| `GET /api/reports` | Any authenticated user | Query: `page`, `page_size` (`1..100`), opt `report_type` (`executive_ops\|compliance_audit\|mitre_posture\|incident_postmortem\|all`), opt `format` (`json\|csv\|html\|all`). | `200` `PaginatedReportsResponse`. `422` on invalid `report_type` or `format`. |
| `POST /api/reports/generate` | `admin` or `security_analyst` | JSON (`ReportGenerateRequest`): `report_type`, `format` (default `"json"`), opt `incident_id`. | `201` `GeneratedReportResponse`. `422` on invalid parameters or missing target incident; `500` on generation failure. |
| `GET /api/reports/{report_id}` | Any authenticated user | Path: `report_id` | `200` `GeneratedReportResponse`. `404` if missing. |
| `GET /api/reports/{report_id}/download` | Any authenticated user | Path: `report_id` | `200` raw content (`application/json`, `text/csv`, or `text/html`) with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. `404` if missing. |
| `DELETE /api/reports/retention` | `admin` | Query: `retention_days` (`1..3650`, default `90`). | `200` `{ "status": "success", "purged_count": ..., "retention_days": ... }`. |

---

## 12. Telemetry Connectors (`/api/connectors`)

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/connectors` | Any authenticated user | Query: opt `category`, opt `status`. | `200` `ConnectorsSummaryResponse`. |
| `POST /api/connectors` | `admin` or `security_analyst` | JSON (`ConnectorCreateRequest`, `extra="forbid"`): `name`, `connector_type`, opt `category`, `description`, `config`, `events_per_sec`. | `201` `ConnectorResponse` + audit log. `409` on duplicate name. |
| `GET /api/connectors/{connector_id}` | Any authenticated user | Path: `connector_id` | `200` `ConnectorResponse`. `404` if missing. |
| `PUT /api/connectors/{connector_id}` and `PATCH /api/connectors/{connector_id}` | `admin` or `security_analyst` | Path: `connector_id`; JSON (`ConnectorUpdateRequest`, `extra="forbid"`). | `200` `ConnectorResponse` + audit log. `404` if missing; `409` on name conflict. |
| `DELETE /api/connectors/{connector_id}` | `admin` | Path: `connector_id` | `200` `{ "status": "deleted", ... }` + audit log. `404` if missing. |
| `POST /api/connectors/{connector_id}/test` | `admin` or `security_analyst` | Path: `connector_id` | `200` `ConnectorTestResponse` (simulated local handshake with `details.simulated=true`) + audit log. `404` if missing. |
| `POST /api/connectors/{connector_id}/ingest` | `admin` or `security_analyst` | Path: `connector_id`; Opt JSON (`ConnectorIngestRequest`, `extra="forbid"`). | `201` `ConnectorIngestResponse` creating a `SecurityEvent` and incrementing counters + audit log. `404` if missing. |

---

## 13. Audit Logs, Global Search & User Settings

| Method & Path | Auth / Role | Parameters / Body | Response & Errors |
| :--- | :--- | :--- | :--- |
| `GET /api/audit-logs` | `admin` or `security_analyst` | Query: `page` (`>=1`), `page_size` (`1..200`, default `50`), opt `operator` (max 128), opt `action` (max 128), opt `target` (max 128), opt `search` (max 128, unified case-insensitive search across `action`, `operator`, and `target`). Escapes SQL `LIKE` wildcards (`\`, `%`, `_`). | `200` `PaginatedAuditResponse` ordered by `timestamp` desc. Viewers receive `403`. `422` on invalid bounds/lengths. |
| `GET /api/search` | Any authenticated user | Query: `q` (2–128 chars, min 2 non-whitespace), `limit` (`1..20`, default `5`). | `200` `GlobalSearchResponse` grouped across `incidents`, `events`, `alerts`, `detection_rules`. Escapes SQL `LIKE` wildcards (`\`, `%`, `_`). `422` if query too short. |
| `GET /api/settings/preferences` | Any authenticated user | None (user resolved strictly from JWT `current_user.id`) | `200` `UserPreferencesResponse` (creates default row on first access). |
| `PUT /api/settings/preferences` | Any authenticated user | JSON (`UserPreferencesUpdateRequest`, `extra="forbid"`): opt `default_landing_page`, `events_page_size` (`10\|25\|50\|100`), `timezone`, `default_report_format`, `alert_min_severity`, `compact_tables`, `auto_refresh_events`. | `200` updated `UserPreferencesResponse` + `PREFERENCES_UPDATED` audit log when fields change. `422` on invalid values. |
