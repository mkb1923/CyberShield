# V13 final security review

Internal, defensive review of the V13 release candidate, 2026-12-21. It is
not an independent penetration test or audit. Every check below ran locally
against synthetic data; no external service was contacted.

## Method

1. Re-read the V10 OWASP mapping (`docs/SECURITY_REVIEW.md`) and confirmed its
   tests still pass (part of the 262-test backend run).
2. Static checks: `bandit -ll` on `backend/app` (2 findings, both constant
   table or index names, not reachable with input), `pip-audit` on
   `backend/requirements.txt` (no known vulnerabilities), `npm audit` with and
   without dev dependencies (0 vulnerabilities).
3. Manual review of the areas changed or added in V13 (contextual scoring,
   long-window pressure, suppression cache, VPN authentication) and of
   proxy/API limit consistency, WebSocket authorization, cookie flags, Sigma
   YAML parsing, STIX and ATT&CK imports and evidence uploads.

## Findings

| ID | Severity | Area | Status |
|---|---|---|---|
| V13-01 | Medium (availability) | nginx allowed 16 KiB request bodies on routes whose API limit is larger: ATT&CK catalog upload (1 MiB), evidence files (5 MiB), Sigma preview (64 KiB). Behind the bundled proxy these features failed with 413 for realistic inputs. | Fixed in `frontend/nginx.conf`; `test_proxy_body_limits_cover_streaming_api_limits` keeps proxy limits ≥ API limits. |
| V13-05 | High (availability) | On PostgreSQL, a known user signing in from a new address got HTTP 500 and could not log in. The "new address" notice was written before an organization was selected, so RLS and the organization foreign key rejected it. Found during the isolated restore rehearsal (new Docker network = new address). | Fixed in `app/identity.py` (notice written for the session's organization, context restored); `test_known_user_from_new_address_can_log_in` fails without the fix. |
| V13-02 | Low (design) | Contextual scoring lowers the severity of attempts from sources the account already used. An attacker operating from a user's own workstation is still detected and stored but lands in the low band. Privileged commands are only lowered when the actor has earlier privileged history on the same host *and* a familiar session. | Documented; disable per organization with `context_scoring: 0`. |
| V13-03 | Info | New code reads login history for familiarity. It runs inside the caller's transaction, so PostgreSQL RLS limits it to the alert's organization. | Verified by `test_context_history_is_tenant_scoped`. |
| V13-04 | Info | The suppression check now caches active suppressions per transaction. The cache is keyed by a weak reference to the transaction and by organization, so it cannot leak across transactions or tenants. | Verified by `test_suppression_cache_is_tenant_scoped`. |

One high-severity availability defect (V13-05) was found and fixed. No unresolved critical or high-severity issue remains in the reviewed scope.

## Confirmed controls (unchanged, re-checked)

- Session cookie `HttpOnly`, `SameSite=Strict`, `Secure` when `ORIGIN` is
  HTTPS; Argon2id password hashes; MFA challenge bounded per account.
- Writes require exact `Origin` and `X-CSRF: 1`.
- `/api/live` WebSocket requires a valid session and exact origin and
  re-validates the session every 5 seconds; it only sends refresh signals.
- Sigma YAML: `SafeLoader` event scan, 32 KiB, depth 6, anchors/aliases/tags
  rejected. STIX and ATT&CK uploads are streamed with byte limits and schema
  validation. Evidence files are stored with SHA-256 and served as
  attachments with `nosniff`.
- Response automation is dry-run by default; approvals, separation of duties
  and the organization emergency stop are covered by existing tests.

## Residual risks and guidance

- TLS is terminated outside the bundled stack. Put HTTPS in front, set
  `ORIGIN=https://…` (enables the `Secure` cookie flag) and add HSTS at that
  proxy.
- Rate limits are per client address and kept in Redis; behind another proxy
  set `TRUST_PROXY` correctly or limits apply to the proxy's address.
- Credential and audit tables (`users`, `sessions`, `ingestion_keys`,
  `audit_log`, `memberships`) are global and filtered in application code,
  not by RLS.
- Audit retention removes a chain prefix; keep signed audit bundles outside
  the database to detect a full rebuild by the database owner.
- Evidence files are not malware-scanned.
- TAXII and other outbound intelligence feeds are not implemented.
