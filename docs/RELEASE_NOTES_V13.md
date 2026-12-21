# CyberShield 13.0.0 — release notes

Release date: 21 December 2026. Database revision: 017.

V13 brings four development phases together: a safer migration foundation,
a new multilingual interface, security intelligence and detection expansion,
and a final hardening phase with explainable scoring, measured detection
quality, load and reliability testing and release engineering.

## Highlights

- **Explainable contextual scoring.** Authentication alerts now carry the
  factors that raised or lowered their score (familiar account and network,
  routine administration, usual hours, unfamiliar session, critical asset).
  Severity changes; alerts are never dropped. Can be disabled per organization.
- **Long-window authentication signals** for slow brute force, slow spraying
  and many failing accounts on one host; **OpenVPN** sign-ins count as
  authentication.
- **Measured detection quality.** On a frozen, held-out synthetic split (520
  scenarios, 35,291 events, three organizations) with every correlation
  enabled: precision 91.1%, recall 98.1%, F1 94.4% (Phase 3.5: 62.1% /
  73.9% / 67.5%). With correlation off, as on a fresh install: precision 87.5%,
  recall 56.5%. See `docs/EVALUATION.md`.
- **Interface** in ten languages including Arabic (right-to-left), dark and
  light themes, responsive to 390 px; 321 English strings corrected.
- **Backup and restore with matching keys** for Linux and Windows
  (`scripts/backup-stack.*`, `scripts/restore-stack.*`), restore only into new
  projects; a V12.0.2 → V13 rehearsal is documented in
  `docs/UPGRADE_WINDOWS.md`.
- **Migration safety.** `migrate` validates the schema against the recorded
  revision and refuses on mismatch; interrupted runs roll back completely.

## Fixes found by V13 testing

- Signing in from a new address returned HTTP 500 (V13-05).
- nginx body limits were lower than the API's for STIX, the ATT&CK catalog,
  evidence files and Sigma (V13-01).
- Insights and the worker could deadlock under load, failing a batch after
  retries (FOR UPDATE vs. the foreign-key check); insights now locks with
  FOR NO KEY UPDATE and takes the worker's detection lock first.
- Worker throughput regressed from Phase 3 to Phase 3.5; restored by caching
  suppressions per transaction and bounding closed-alert lookups, and further
  improved by skipping correlation window queries for entities without alerts.
- Incident risk points wrapped, response action ids wrapped, and the hunt
  timeline label was untranslated.

## Upgrade

1. Rehearse on a restored copy (`docs/UPGRADE_WINDOWS.md`).
2. Back up with `scripts/backup-stack.sh` or `.ps1`.
3. Stop `web api worker insights`, start the new code; `migrate` applies 017.
4. Optionally enable correlation (Detection rules → Correlation rules) to get
   the measured detection quality; it stays off after an upgrade.

Tested sources: V12.0.2, V13 Phase 2, Phase 3 and Phase 3.5.

## Known limitations

- Synthetic evaluation only; not validated on real traffic; no independent
  security audit.
- Correlation, including `auth_pressure`, must be enabled for the measured
  recall.
- One worker handles roughly 200–700 events/s depending on history size;
  tested to 500,000 events; 1,000,000 not completed
  (`docs/evaluation/load-2026-12-21.md`).
- Eight of the ten languages are machine-assisted without native review; some
  backend texts are Turkish only.
- No TAXII client; Sigma support is a subset.
- PowerShell scripts not yet tested on Windows PowerShell 5.1 / Docker Desktop.
- No license file has been chosen yet (see README).
