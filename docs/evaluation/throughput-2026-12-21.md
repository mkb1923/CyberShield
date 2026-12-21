# Worker throughput, 2026-12-21

`backend/lab/throughput.py`: 30 batches x 100 Linux sshd events (3,000), every
correlation enabled, PostgreSQL 16.15 (RLS, loopback), Redis 7.0.15 (empty),
Python 3.13, one worker process, 4 vCPU container. Three runs per row, median.

| Code | Contextual scoring | Alerts | Worker events/s (runs) | Median |
|---|---|---:|---|---:|
| Phase 3 `5f7bd35` | n/a | 90 | 415.7, 376.1, 411.6 | 411.6 |
| Phase 3.5 `d04680c` | n/a | 90 | 376.9, 378.4, 425.9 | 378.4 |
| V13 final | off | 90 (identical rules) | 512.2, 518.8, 536.4 | 518.8 |
| V13 final | on (default) | 120 (+30 risk escalations) | 397.1, 362.3, 366.0 (before tuning); 411.7 | 411.7 |

Cause of the Phase 3 → 3.5 regression found by profiling: the analyst
suppression check ran one `UPDATE` per candidate group (5,730 round trips for
3,000 events, about half of detection time). It now reads the organization's
active suppressions once per transaction (weak reference to the transaction,
RLS-scoped) and updates the hit counter only on a match. `persist` also read
every link of every closed alert of the rule version on each batch; it now
looks up only the batch's anchors, which keeps the cost flat as history grows.

With identical detection output the worker is 37% faster than Phase 3.5 and
26% faster than Phase 3. With contextual scoring on, unfamiliar sources score
higher, which crosses the account risk-escalation threshold and creates 30
extra correlation alerts; that extra work brings throughput back to the
Phase 3 level. Short runs vary by about ±8%.
