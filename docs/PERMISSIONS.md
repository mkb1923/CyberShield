# Permission matrix (V10)

Generated from the backend policy (`POLICY` in `backend/app/main.py`) and the
re-authentication list (`REAUTH` in `backend/app/identity.py`). The policy is
enforced in the API middleware before any handler runs; anything not listed
in the policy requires **Admin**. Every request is additionally scoped to the
caller's active organization by PostgreSQL row level security.

* Roles are per organization membership: Viewer < Analyst < Admin.
* *Platform admin* is a separate global flag (set only with
  `python -m app.maintenance platform-admin`) needed to create organizations,
  revoke every session and reset another platform admin's MFA.
* "Recent re-auth" means the session must have re-entered the password (and
  second factor when enrolled) within the last 10 minutes; otherwise the API
  answers 403 with `X-CS-Reauth: 1` and the UI asks for it.
* When an organization requires MFA, members without an MFA-verified session
  can only reach the MFA enrollment endpoints (403 with `X-CS-MFA-Setup: 1`).
* Separation of duties for approvals is an organization setting
  (`PUT /api/governance`); when enabled the requester of a playbook run or
  response action cannot approve it.

Custom roles are not implemented: the three fixed roles are mapped to
endpoint groups in one place so the mapping can be reviewed and tested
(`tests/test_access.py`, `tests/test_v10_*`).

| Endpoint | Method | Minimum role | Recent re-auth |
|---|---|---|---|
| `/api/activity` | POST | Viewer |  |
| `/api/alerts` | GET | Viewer |  |
| `/api/alerts/export` | GET | Viewer |  |
| `/api/alerts/{aid}/suppress` | POST | Analyst |  |
| `/api/approvals` | GET | Analyst |  |
| `/api/assets` | GET | Viewer |  |
| `/api/assets` | POST | Admin |  |
| `/api/assets/import` | POST | Admin |  |
| `/api/assets/{aid}` | DELETE | Admin |  |
| `/api/assets/{aid}` | GET | Viewer |  |
| `/api/assets/{aid}` | PUT | Admin |  |
| `/api/audit` | GET | Admin |  |
| `/api/audit/export` | GET | Admin |  |
| `/api/audit/verifications` | GET | Admin |  |
| `/api/audit/verifications` | POST | Admin |  |
| `/api/audit/verify` | GET | Admin |  |
| `/api/batches/{bid}/errors` | GET | Viewer |  |
| `/api/batches/{bid}/retry` | POST | Admin |  |
| `/api/catalog` | GET | Viewer |  |
| `/api/compliance` | GET | Viewer |  |
| `/api/compliance/controls/{control}` | PUT | Admin |  |
| `/api/compliance/controls/{control}/tasks` | POST | Admin |  |
| `/api/compliance/export` | GET | Admin |  |
| `/api/compliance/tasks/{tid}` | PATCH | Admin |  |
| `/api/compliance/workspace` | GET | Viewer |  |
| `/api/connectors` | GET | Viewer |  |
| `/api/correlations/config` | GET | Viewer |  |
| `/api/correlations/config` | PUT | Admin |  |
| `/api/dashboard` | GET | Viewer |  |
| `/api/evidence/{fid}` | DELETE | Admin | yes |
| `/api/evidence/{fid}` | GET | Analyst |  |
| `/api/evidence/{fid}/access` | GET | Admin |  |
| `/api/governance` | GET | Viewer |  |
| `/api/governance` | PUT | Admin | yes |
| `/api/health` | GET | none (liveness/readiness) |  |
| `/api/health/details` | GET | Viewer |  |
| `/api/hunt/fields` | GET | Viewer |  |
| `/api/hunt/incident` | POST | Analyst |  |
| `/api/hunt/saved` | GET | Viewer |  |
| `/api/hunt/saved` | POST | Analyst |  |
| `/api/hunt/saved/{sid}` | DELETE | Analyst |  |
| `/api/hunt/search` | POST | Viewer |  |
| `/api/incidents` | GET | Viewer |  |
| `/api/incidents` | POST | Analyst |  |
| `/api/incidents/export` | GET | Viewer |  |
| `/api/incidents/{iid}` | GET | Viewer |  |
| `/api/incidents/{iid}` | PATCH | Analyst |  |
| `/api/incidents/{iid}/alerts` | POST | Analyst |  |
| `/api/incidents/{iid}/comments` | POST | Analyst |  |
| `/api/incidents/{iid}/escalate` | POST | Analyst |  |
| `/api/incidents/{iid}/evidence` | POST | Analyst |  |
| `/api/incidents/{iid}/evidence/files` | POST | Analyst |  |
| `/api/incidents/{iid}/evidence/manifest` | GET | Viewer |  |
| `/api/incidents/{iid}/evidence/{eid}` | DELETE | Analyst |  |
| `/api/incidents/{iid}/graph` | GET | Viewer |  |
| `/api/incidents/{iid}/handover` | GET | Viewer |  |
| `/api/incidents/{iid}/links` | POST | Analyst |  |
| `/api/incidents/{iid}/links/{lid}` | DELETE | Analyst |  |
| `/api/incidents/{iid}/merge` | POST | Analyst |  |
| `/api/incidents/{iid}/meta` | PATCH | Analyst |  |
| `/api/incidents/{iid}/report` | GET | Viewer |  |
| `/api/incidents/{iid}/review` | GET | Viewer |  |
| `/api/incidents/{iid}/review` | PUT | Analyst |  |
| `/api/incidents/{iid}/tasks` | POST | Analyst |  |
| `/api/incidents/{iid}/tasks/{tid}` | PATCH | Analyst |  |
| `/api/incidents/{iid}/workspace` | GET | Viewer |  |
| `/api/ingest` | POST | session Admin or ingestion key |  |
| `/api/ingest/webhook` | POST | ingestion key |  |
| `/api/insights` | GET | Viewer |  |
| `/api/intel/iocs` | GET | Viewer |  |
| `/api/intel/iocs` | POST | Analyst |  |
| `/api/intel/iocs/{iid}/deactivate` | POST | Analyst |  |
| `/api/intel/ip/{value}` | GET | Viewer |  |
| `/api/intel/mitre` | GET | Viewer |  |
| `/api/intel/reload` | POST | Admin |  |
| `/api/intel/sources` | GET | Viewer |  |
| `/api/keys` | GET | Admin |  |
| `/api/keys` | POST | Admin | yes |
| `/api/keys/{key_id}` | DELETE | Admin | yes |
| `/api/login` | POST | none (rate limited) |  |
| `/api/login/mfa` | POST | challenge token |  |
| `/api/logout` | POST | Viewer |  |
| `/api/logs` | GET | Viewer |  |
| `/api/me` | GET | Viewer |  |
| `/api/metrics` | GET | Admin session or metrics token |  |
| `/api/mfa` | GET | Viewer |  |
| `/api/mfa/disable` | POST | Viewer |  |
| `/api/mfa/enable` | POST | Viewer |  |
| `/api/mfa/recovery` | POST | Viewer | yes |
| `/api/mfa/setup` | POST | Viewer |  |
| `/api/notifications` | GET | Viewer |  |
| `/api/notifications/channels` | GET | Admin |  |
| `/api/notifications/channels` | POST | Admin | yes |
| `/api/notifications/channels/{cid}/toggle` | POST | Admin |  |
| `/api/notifications/prefs` | GET | Viewer |  |
| `/api/notifications/prefs` | PUT | Viewer |  |
| `/api/notifications/retry` | POST | Admin |  |
| `/api/orgs` | GET | Viewer |  |
| `/api/orgs` | POST | Admin | yes |
| `/api/orgs/security` | GET | Admin |  |
| `/api/orgs/security` | PUT | Admin | yes |
| `/api/orgs/sessions/revoke` | POST | Admin | yes |
| `/api/orgs/switch` | POST | Viewer |  |
| `/api/orgs/{org}/members` | POST | Admin | yes |
| `/api/playbooks` | GET | Viewer |  |
| `/api/playbooks` | POST | Admin |  |
| `/api/playbooks/runs` | GET | Viewer |  |
| `/api/playbooks/runs/{rid}/approve` | POST | Admin |  |
| `/api/playbooks/runs/{rid}/cancel` | POST | Admin |  |
| `/api/playbooks/runs/{rid}/retry` | POST | Admin |  |
| `/api/playbooks/{pid}/run` | POST | Analyst |  |
| `/api/playbooks/{pid}/versions` | GET | Viewer |  |
| `/api/queue` | GET | Admin |  |
| `/api/read` | POST | Viewer |  |
| `/api/reauth` | POST | Viewer |  |
| `/api/reports` | GET | Viewer |  |
| `/api/reports/summary` | GET | Viewer |  |
| `/api/response/actions` | GET | Viewer |  |
| `/api/response/actions` | POST | Analyst |  |
| `/api/response/actions/{aid}/approve` | POST | Admin |  |
| `/api/response/actions/{aid}/reject` | POST | Admin |  |
| `/api/response/actions/{aid}/rollback` | POST | Admin |  |
| `/api/response/blocklist` | GET | Admin |  |
| `/api/response/policies` | GET | Viewer |  |
| `/api/response/policies/{pid}` | PUT | Admin |  |
| `/api/response/settings` | GET | Admin |  |
| `/api/response/settings` | PUT | Admin | yes |
| `/api/reviews/due` | GET | Analyst |  |
| `/api/rollups` | GET | Admin |  |
| `/api/rollups/rebuild` | POST | Admin |  |
| `/api/rules` | GET | Admin |  |
| `/api/rules` | PUT | Admin |  |
| `/api/rules/custom` | GET | Viewer |  |
| `/api/rules/custom` | POST | Admin |  |
| `/api/rules/custom/test` | POST | Analyst |  |
| `/api/rules/custom/{key}` | GET | Viewer |  |
| `/api/rules/custom/{key}/rollback/{version}` | POST | Admin |  |
| `/api/rules/custom/{key}/toggle` | POST | Admin |  |
| `/api/rules/quality` | GET | Viewer |  |
| `/api/rules/stats` | GET | Viewer |  |
| `/api/sessions` | GET | Viewer |  |
| `/api/sessions/revoke-all` | POST | Viewer | yes |
| `/api/sessions/revoke-others` | POST | Viewer |  |
| `/api/sessions/{sid}` | DELETE | Viewer |  |
| `/api/settings` | GET | Admin |  |
| `/api/settings` | PUT | Admin | yes |
| `/api/sla` | GET | Viewer |  |
| `/api/soc/overview` | GET | Viewer |  |
| `/api/sources` | GET | Viewer |  |
| `/api/sources` | POST | Admin |  |
| `/api/sources/{sid}/disable` | POST | Admin |  |
| `/api/sources/{sid}/rotate` | POST | Admin | yes |
| `/api/suppressions` | GET | Viewer |  |
| `/api/suppressions/{sid}` | DELETE | Analyst |  |
| `/api/users` | GET | Admin |  |
| `/api/users` | POST | Admin | yes |
| `/api/users/{uid}` | PATCH | Admin | yes |
| `/api/users/{uid}/mfa` | DELETE | Admin | yes |
| `/api/users/{uid}/sessions` | DELETE | Admin | yes |
| `/api/users/{uid}/sessions` | GET | Admin |  |
