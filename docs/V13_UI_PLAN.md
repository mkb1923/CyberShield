# Phase 2 · CyberShield analyst interface

Preserve the existing React 19, TypeScript and Vite application. Keep hash routes, permission checks, organization switching, CSRF handling and the shared WebSocket in api.ts. No UI changes were made in Phase 1.

1. Establish the visual system in style.css. Consolidate the dark root and late light overrides into paired surface, border, focus, typography, spacing and severity tokens. Replace fixed chart colors and inline layout exceptions. Design an original CyberShield mark, navy dark palette and soft blue-gray light surfaces. Reuse V9.tsx useTheme and cs-theme. Apply the stored preference before first paint.
2. Extract the main.tsx shell. Keep the skip link, active route, org selector, search and role-filtered navigation. Persist the desktop collapse state separately. At narrow widths switch to a drawer with Escape, focus containment and focus return. Preserve visible labels for icon controls.
3. Extend ui.tsx Panel, View, Stat, Pager, Sev and State. Build shared sortable table headers and accessible row actions for Logs, Incidents and Response. Preserve server pagination, filters, selection and keyboard access. Check overflow at 360, 820, 1200 and 1440 pixels.
4. Pilot Soc.tsx with the existing Line, Bars, HBars and Donut components. Use actual overview buckets and freshness metadata. Add keyboard drill-down, textual summaries and equivalent tabular data. Distinguish zero, stale, loading, empty and unavailable. Keep synthetic organization badges visible.
5. Migrate Turkish literals and the i18n.ts DOM observer to typed t.ts keys screen by screen. Preserve cs-lang. Translate errors, help, aria labels, plurals and dates without altering evidence or user content. Retire the observer after key parity and bilingual coverage.
6. Gate each slice with build, keyboard and contrast checks, both themes and locales, refresh persistence, reduced motion, Viewer/Analyst/Admin flows, tenant switching, WebSocket reconnect and the existing ingestion-to-incident browser smoke test. Adjust geometry assertions only alongside explicit expanded and collapsed coverage.

## Implemented baseline
Shared React shell and responsive controls across existing modules, with dashboard event buckets and priority incidents from the API. Use the native selector to override first-visit browser matching. English is the fallback. Keep raw payloads, account names and technical identifiers outside translation calls.

To add a language, register its native name in frontend/src/languages.json, add the matching JSON catalog under frontend/src/locales using en.json keys and placeholder names, and review browser matching and text direction in i18n.ts. Run npm ci and npm run build in frontend. The prebuild check compares catalogs and scans literal calls. Exercise tests/e2e/locales.mjs on an isolated seeded instance and review both themes with a native speaker. Dynamic server strings require separate review.
