# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's
private vulnerability reporting ("Report a vulnerability" on the Security tab
of this repository). Include the affected version, steps to reproduce and the
impact. Test only against your own installation and with synthetic data.

## Supported versions

| Version | Supported |
|---|---|
| 13.x | yes |
| 12.x and older | no — upgrade to 13.x (see `docs/UPGRADE_WINDOWS.md` for a safe rehearsal) |

## Design principles

- Tenant isolation is enforced in PostgreSQL with row level security
  (`FORCE ROW LEVEL SECURITY`); the few tables outside RLS are filtered in the
  endpoints and covered by tests.
- The application connects with a least-privilege role; the audit log is
  append-only for it and hash-chained per organization.
- External notifications are off by default and pass SSRF checks (HTTPS, port
  443, public addresses only, no redirects).
- Automated response never changes external infrastructure; destructive
  actions require administrator approval, and dry-run is the default mode.
- Evidence files are never executed or parsed; they are always served as
  downloads.
- Identity: Argon2id passwords, optional and enforceable TOTP MFA, recovery
  codes, session management, re-authentication for sensitive actions
  (`docs/IDENTITY.md`).

Further reading: `docs/THREAT_MODEL.md`, `docs/PERMISSIONS.md`,
`docs/SECURITY_REVIEW_V13.md` (the V13 internal review, its fixes and the
residual risks).

CyberShield has **not** had an independent security audit or penetration
test and is not certified against any standard.
