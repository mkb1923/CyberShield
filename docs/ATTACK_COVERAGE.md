# MITRE ATT&CK coverage — V13.0.0

The mapping below is **heuristic**: technique IDs are assigned by hand to each
built-in rule in `backend/app/catalog.py`. It says which techniques a rule is
*meant* to indicate, not that CyberShield detects every procedure of that
technique. CyberShield does **not** provide complete ATT&CK coverage; it
analyses authentication, web access and a few Windows/Linux administrative
events only. There is no endpoint, process, file or network-flow telemetry.

Columns:

- **Mapped rules**: rules configured with the technique.
- **Rules with automated tests**: the rule name appears in at least one test
  under `backend/tests/` (unit, PostgreSQL or API tests on synthetic data).
- **Observed in held-out evaluation**: number of actionable alerts the rule
  raised on *malicious* scenarios of the frozen final split
  ([EVALUATION.md](EVALUATION.md)). "not in corpus" means the evaluation corpus
  (authentication-focused) has no scenario that exercises the rule; it is not
  a failure, and it is not evidence of detection either.

| Technique | Tactic | Mapped rules | Rules with automated tests | Observed in held-out evaluation (true-positive alerts) |
|---|---|---|---|---|
| T1059.007 Command and Scripting Interpreter: JavaScript | Execution | xss | xss | not in corpus |
| T1070 Indicator Removal | Defense Evasion | admin_tampering | admin_tampering | not in corpus |
| T1078 Valid Accounts | Defense Evasion, Initial Access | success_after_failures, new_source_login, unauthorized_access, unusual_login_time, account_volume, corr_multi_stage_auth, corr_baseline_shift | success_after_failures, new_source_login, unauthorized_access, unusual_login_time, corr_multi_stage_auth, corr_baseline_shift | success_after_failures (12), new_source_login (92), corr_multi_stage_auth (35), corr_baseline_shift (13) |
| T1083 File and Directory Discovery | Discovery | path_traversal | path_traversal | not in corpus |
| T1098 Account Manipulation | Persistence | privilege_change, corr_admin_activity | privilege_change | privilege_change (26) |
| T1110 Brute Force | Credential Access | auth_pressure, success_after_failures, corr_multi_stage_auth | auth_pressure, success_after_failures, corr_multi_stage_auth | auth_pressure (174), success_after_failures (12), corr_multi_stage_auth (35) |
| T1110.001 Brute Force: Password Guessing | Credential Access | brute_force | brute_force | brute_force (48) |
| T1110.003 Brute Force: Password Spraying | Credential Access | password_spraying, corr_multi_account_source | password_spraying, corr_multi_account_source | password_spraying (16), corr_multi_account_source (67) |
| T1110.004 Brute Force: Credential Stuffing | Credential Access | credential_stuffing | credential_stuffing | not in corpus |
| T1189 Drive-by Compromise | Initial Access | xss | xss | not in corpus |
| T1190 Exploit Public-Facing Application | Initial Access | sql_injection, path_traversal | sql_injection, path_traversal | not in corpus |
| T1499 Endpoint Denial of Service | Impact | request_flood | request_flood | not in corpus |
| T1543.003 Create or Modify System Process: Windows Service | Persistence | service_install | service_install | not in corpus |
| T1562.002 Impair Defenses: Disable Windows Event Logging | Defense Evasion | admin_tampering | admin_tampering | not in corpus |
| T1595.003 Active Scanning: Wordlist Scanning | Reconnaissance | sensitive_path_probe | sensitive_path_probe | not in corpus |

Rules without a technique mapping: ioc_match, asset_multi_threat, corr_account_risk_escalation, corr_recurring_activity, corr_cross_source, behavioral_anomaly, manual_report

## What is untested or out of scope

- Web rules (SQL injection, XSS, path traversal, request flood, sensitive path
  probes) are covered by unit and API tests with synthetic requests only; the
  held-out corpus does not contain web traffic.
- Windows persistence and defence-evasion rules (service install, event log
  clearing) are tested with synthetic Windows Security JSON only.
- No coverage at all for: execution on endpoints, lateral movement,
  collection, command and control, exfiltration (no telemetry for them).
- The `credential_stuffing` rule did not fire on the held-out credential
  stuffing scenarios; those scenarios were detected by `auth_pressure` and the
  correlation rules instead (26/26 with every correlation enabled).

The live view of this mapping, with alert counts per technique, is on the
Threat intelligence page (screenshot: `docs/screenshots/v13/attack-coverage.jpg`).
