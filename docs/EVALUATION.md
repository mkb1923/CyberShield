# Detection evaluation — V13.0.0

This is the evaluation behind the V13.0.0 detection numbers. Everything here is
**synthetic**: generated authentication logs replayed through the real
pipeline. It shows how the rules behave on the scenarios we wrote; it is not a
measurement of real-world detection rates, and it does not cover attacks or
benign behaviour that the generator does not produce.

## Method

- **Corpus**: `backend/lab/scenarios_v2.py`, frozen in commit `9acbef8` before
  any V13 detection change (see [EVALUATION_CORPUS_V2.md](EVALUATION_CORPUS_V2.md)
  for seeds and SHA-256 fingerprints; every result file below repeats the
  fingerprint it was produced from). 760 scenarios, 58,680 ingested events in
  total, 20 categories (10 benign, 10 malicious), three organizations, Linux
  sshd/sudo, Windows Security (4624/4625/4732) and OpenVPN sources, 4–14 days
  of prior history per scenario, duplicated and delayed deliveries, `-`
  addresses, and 1,500 unrelated background events per organization.
- **Labels** come from the scenario category and are fixed before any event is
  generated.
- **Runner**: `backend/lab/evaluate_v2.py`. PostgreSQL 16 with row level
  security, HTTP ingestion, the queue and worker, three tenants. History is
  ingested first and its incidents are closed, so the measured window starts
  from a quiet state.
- **Positive** = at least one *actionable* alert (severity Orta/Medium or
  higher) linked to the scenario's own events. Low-severity alerts stay stored
  and searchable; they are reported separately as "any severity".
- **Splits**: tuning used only `development`; `validation` checked
  generalisation; `final` was not used to change code, thresholds or labels.
  The final split was run with the Phase 3.5 reference (`d04680c` plus the
  frozen corpus and runner) and with the release candidate. After the main
  result it was run twice more with the release candidate only to measure the
  other correlation settings below; no code changed between those runs.

## Results (actionable alerts, every correlation enabled)

| Split / build | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR | FNR |
|---|---|---|---|---|---|---|---|---|---|---|
| development — Phase 3.5 (d04680c) | 45 | 26 | 34 | 15 | 63.4% | 75.0% | 68.7% | 65.8% | 43.3% | 25.0% |
| development — V13.0.0 | 60 | 5 | 55 | 0 | 92.3% | 100.0% | 96.0% | 95.8% | 8.3% | 0.0% |
| validation — Phase 3.5 (d04680c) | 47 | 26 | 34 | 13 | 64.4% | 78.3% | 70.7% | 67.5% | 43.3% | 21.7% |
| validation — V13.0.0 | 60 | 5 | 55 | 0 | 92.3% | 100.0% | 96.0% | 95.8% | 8.3% | 0.0% |
| final — Phase 3.5 (d04680c) | 192 | 117 | 143 | 68 | 62.1% | 73.9% | 67.5% | 64.4% | 45.0% | 26.2% |
| final — V13.0.0 | 255 | 25 | 235 | 5 | 91.1% | 98.1% | 94.4% | 94.2% | 9.6% | 1.9% |

The "any severity" precision on the final split is 66.1% (131 benign scenarios
carry at least one low-severity alert): context scoring lowers severity, it
never deletes an alert.

## Configuration matters

Correlation is off on a fresh install and after an upgrade (so an upgrade does
not change alert volumes). The administrator enables it on the Correlation page;
the suggested set there leaves `auth_pressure` off.

| Final split, V13.0.0 | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR | FNR |
|---|---|---|---|---|---|---|---|---|---|---|
| all correlations incl. auth_pressure | 255 | 25 | 235 | 5 | 91.1% | 98.1% | 94.4% | 94.2% | 9.6% | 1.9% |
| recommended correlations (no auth_pressure) | 152 | 21 | 239 | 108 | 87.9% | 58.5% | 70.2% | 75.2% | 8.1% | 41.5% |
| correlation off (fresh install default) | 147 | 21 | 239 | 113 | 87.5% | 56.5% | 68.7% | 74.2% | 8.1% | 43.5% |

Without `auth_pressure` the categories that need a long or cross-account view
are mostly missed: low_and_slow 0/26, credential_stuffing 1/26,
distributed_bruteforce 1–6/26, internal_spray 4/26, password_spray 11/26.
**The >90% precision and recall figures apply only with every correlation,
including `auth_pressure`, enabled.** We kept the default off for upgrade safety
and document enabling it in the README; changing the default based on the final
split would have been tuning on held-out data.

## Per category (final split)

| Category (final split) | Kind | Phase 3.5 TP/FP/TN/FN | V13.0.0 TP/FP/TN/FN |
|---|---|---|---|
| activity_increase | benign | 0/8/18/0 | 0/0/26/0 |
| admin_operation | benign | 0/26/0/0 | 0/7/19/0 |
| burst_bruteforce | malicious | 26/0/0/0 | 26/0/0/0 |
| compromised_new_source | malicious | 26/0/0/0 | 26/0/0/0 |
| credential_stuffing | malicious | 10/0/0/16 | 26/0/0/0 |
| distributed_bruteforce | malicious | 26/0/0/0 | 26/0/0/0 |
| expired_service_credential | benign | 0/16/10/0 | 0/0/26/0 |
| internal_spray | malicious | 26/0/0/0 | 26/0/0/0 |
| legit_unusual_hours | benign | 0/1/25/0 | 0/1/25/0 |
| low_and_slow | malicious | 0/0/0/26 | 21/0/0/5 |
| maintenance_window | benign | 0/20/6/0 | 0/0/26/0 |
| office | benign | 0/1/25/0 | 0/1/25/0 |
| password_spray | malicious | 26/0/0/0 | 26/0/0/0 |
| privilege_escalation | malicious | 26/0/0/0 | 26/0/0/0 |
| scheduled_job | benign | 0/8/18/0 | 0/8/18/0 |
| shared_nat | benign | 0/24/2/0 | 0/2/24/0 |
| success_after_failures | malicious | 26/0/0/0 | 26/0/0/0 |
| typo_then_success | benign | 0/13/13/0 | 0/6/20/0 |
| vpn_flaky_client | benign | 0/0/26/0 | 0/0/26/0 |
| vpn_to_ssh | malicious | 0/0/0/26 | 26/0/0/0 |

## Grouping, duplicates and latency (final split)

| Final split | Phase 3.5 | V13.0.0 |
|---|---|---|
| Events ingested | 35291 | 35291 |
| Scenarios | 520 | 520 |
| Duplicate alert rate | 0.0 | 0.0 |
| Alerts on background traffic | 0 | 0 |
| Scenarios with more than one alert | 147 | 182 |
| …of which grouped into one incident | 126 | 145 |
| Harness events/s (not a benchmark) | 240.3 | 233.2 |
| Batch latency p50 / p95 / p99 (ms) | 419.42 / 874.87 / 3946.82 | 424.45 / 944.96 / 3741.54 |

Batch latency is the time from HTTP ingest to the worker finishing the batch,
in-process with one worker; it is not a production latency figure. Throughput
numbers are in [throughput-2026-12-21.md](evaluation/throughput-2026-12-21.md).

## Which rules fire

| Rule (final split, V13.0.0) | Actionable alerts on malicious scenarios | on benign scenarios |
|---|---|---|
| auth_pressure | 174 | 5 |
| brute_force | 48 | 1 |
| corr_account_risk_escalation | 25 | 1 |
| corr_baseline_shift | 13 | 0 |
| corr_cross_source | 24 | 0 |
| corr_multi_account_source | 67 | 2 |
| corr_multi_stage_auth | 35 | 1 |
| new_source_login | 92 | 3 |
| password_spraying | 16 | 0 |
| privilege_change | 26 | 7 |
| success_after_failures | 12 | 1 |
| unusual_login_time | 0 | 10 |

## What changed between Phase 3.5 and V13.0.0

1. **Explainable contextual scoring** (`backend/app/auth_context.py`). Signed
   factors are added to an authentication alert's score and stored in its
   details: familiar account/source pair with prior successes (−45), steady
   machine cadence (−5), routine administration by the same actor on the same
   host (−40), login at the account's usual hours (−15), unknown source (+5),
   success from an unfamiliar source (+10), unfamiliar session (+15), critical
   asset (+10). Private addresses are compared exactly, public ones by /24 or
   /64. It can be turned off per organization (`context_scoring` in rule
   settings).
2. **Long-window pressure signals** (`backend/app/pressure.py`): slow failures
   on one account over hours, slow spraying from one source, and many accounts
   failing on one host from several sources.
3. **VPN logins** (OpenVPN) count as authentication for every rule above.

## Remaining errors and known weaknesses

- **False positives (25)**: scheduled jobs running outside the account's
  usual hours (8, `unusual_login_time`), first-time administrative changes
  (7, `privilege_change`), typo-then-success from a first-seen remote address
  (6, mostly `auth_pressure`/`new_source_login`), many users behind one shared
  NAT address (2), unusual-hour logins (2, `unusual_login_time`). They are
  Medium alerts an analyst would plausibly want to see once; none is Critical.
- **False negatives (5)**: low_and_slow scenarios whose failures are spread so
  thinly that they stay under the long-window threshold (8 failures in ≥1 h).
- **Familiar-source downgrade** (V13-02 in the security review): an attacker
  who has already logged in successfully from a network and then guesses
  passwords from it gets a lower score. The alert is still stored.
- The generator is ours. Rules were tuned on scenarios produced by the same
  generator as the held-out split, so the held-out split measures
  generalisation across seeds, organizations and parameters, not across
  unknown attacker behaviour.

## Reproduce

```bash
cd backend
export CS_PG_URL=postgresql+psycopg://postgres@127.0.0.1:5432/postgres   # disposable cluster
CS_SPLIT=final CS_EVAL_CORR=all CS_EVAL_OUT=/tmp/final.json python -m pytest -q -s lab/evaluate_v2.py
```

Result files: `docs/evaluation/{development,validation,final}-{phase35-reference,v13}.json`,
`docs/evaluation/final-v13-correlation-{recommended,off}.json`.
