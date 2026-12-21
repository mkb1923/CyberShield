# V13 final evaluation corpus (frozen)

Generator: `backend/lab/scenarios_v2.py`. Runner: `backend/lab/evaluate_v2.py`.
Committed before any detection change of the V13 final phase. Labels come from
the scenario category, fixed before events are generated.

| Split | Seed | Scenarios | Scenario events | Background events | SHA-256 fingerprint |
|---|---:|---:|---:|---:|---|
| development | 5101 | 120 | 7,084 | 4,500 | `d19d95f45c1d2594ad8c4562b9124310974c66b72878167b318e29f4f908fcfa` |
| validation | 7207 | 120 | 7,151 | 4,500 | `505d93685f8ab9f8264e2a5890706772bc243497ae76aca425c075421bca836c` |
| final | 9311 | 520 | 30,499 | 4,500 | `33519e8dd567798baf2af4d9832697607bcce2a6ec889f65e2b0fb90e25d755b` |

Rules for use:

- Tune only on `development`; check generalisation on `validation`.
- `final` is run once with the original Phase 3.5 code (reference) and once with
  the release candidate. Its per-category output is not used to change code,
  thresholds or labels.
- The fingerprint covers every rendered line and label; the runner prints it so
  a changed corpus is visible.
