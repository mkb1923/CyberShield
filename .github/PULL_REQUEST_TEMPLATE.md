## Summary

## Checks

- [ ] `ruff format --check` and `ruff check` pass in `backend/`
- [ ] `python -m pytest -q` passes (with `CS_PG_URL` for tenancy, query or migration changes)
- [ ] `npm run build` passes in `frontend/`
- [ ] New behaviour has tests; no test was weakened or skipped
- [ ] Detection changes were tuned on the development split only
- [ ] No secrets, dumps, backups or real telemetry in the diff
