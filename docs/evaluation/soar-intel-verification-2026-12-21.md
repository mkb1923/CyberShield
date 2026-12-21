# Response (SOAR) safety and intelligence verification — 21 December 2026

Run: `python -m pytest -q tests/test_enterprise.py tests/test_expansion.py
tests/test_phase3_pg.py tests/test_v10_governance.py tests/test_v9.py
tests/test_v12_stix.py -k "dry_run or approval or stop or separation or ssrf or
sigma or ioc or intel or hash or catalog or stix"` against PostgreSQL 16 with
RLS: **18 passed, 0 failed, 0 skipped.** These tests are part of the full
suite and ran again in the final regression.

## Response safety

| Property | Test |
|---|---|
| Dry-run is the default; policies only simulate | `test_enterprise.py::test_dry_run_is_default` |
| Destructive actions need Admin approval; protected networks and recent console addresses can never be restricted; rollback | `test_enterprise.py::test_approval_rollback_and_lockout_protection` |
| Emergency stop freezes approvals, retries, manual and automatic actions; recovery returns to dry-run and keeps two-person approval | `test_expansion.py::test_stop_controls_and_recovery` |
| Emergency stop is per organization and Admin-only | `test_phase3_pg.py::test_stop_isolation_and_authorization` |
| Separation of duties: the requester cannot approve | `test_v10_governance.py::test_separation_of_duties_and_inbox` |
| Approval windows expire; a retried run waits for approval again | `test_v10_governance.py::test_approval_expiry_fails_run_and_retry_waits_again` |
| Playbooks: dry run, approval steps, cancel, idempotent per incident; no arbitrary commands | `test_v9.py::test_playbook_dry_run_approval_cancel_idempotency` |
| Notifications: off by default, SSRF guard (HTTPS, 443, public IPs, no redirects) | `test_v9.py::test_notification_prefs_and_ssrf_guard` |

In the browser run (`docs/screenshots/v13/soar-response.jpg`) the response
center showed dry-run on, zero pending approvals, and every DEMO action as
"Simulated (dry run)". No real system was contacted by any test.

## Intelligence

| Property | Test |
|---|---|
| Only verified indicators raise alerts; heuristic ones only add risk | `test_enterprise.py::test_verified_ioc_alerts_heuristic_does_not` |
| Local indicator file (`INTEL_FILE`) | `test_enterprise.py::test_intel_feed_file` |
| Sigma subset preview and synthetic test; unsupported and malformed rules rejected | `test_expansion.py::test_sigma_preview_and_synthetic_test` |
| SHA-256 indicators, exceptions and risk history are tenant-isolated | `test_phase3_pg.py::test_hash_and_risk_history` |
| Offline ATT&CK catalog import is tenant-isolated | `test_phase3_pg.py::test_offline_catalog_rls` |
| STIX 2.1 bundle round trip with RLS; malformed bundles and size limits | `test_v12_stix.py::test_roundtrip_and_rls`, `::test_malformed_and_limits` |

**TAXII**: not implemented in 13.0.0. No code fetches intelligence from the
network; STIX bundles and the ATT&CK catalog are imported from files by an
administrator. A TAXII client would need outbound network access, credential
storage and feed validation; it is listed for V14 and would ship disabled by
default.
