# Phase 8.5 — Dashboard Integration Report

## Components Added & Integrated
1. `dashboard/src/components/WebsiteActivity.tsx`:
   - Displays synced `website_visit_events` with search (domain/title), risk category filter, scan status filter (`Not yet scanned`, `Scan completed`, `Scan incomplete`, `Scan failed`, `Risk unavailable`), and sorting (`newest`, `highest_risk`, `domain`).
   - Interactive detail panel showing risk score, scan status, optional normalized path, engine version, detection reasons, and per-domain deletion.
   - JSON export button for user data portability.
2. `dashboard/src/components/ExtensionConnect.tsx`:
   - Privacy & retention controls (`website_history_sync_enabled`, `full_url_sync_enabled`, `retention_days`, delete all history).
   - Single-use pairing code generator with expiry timestamp and copy button.
   - Paired devices table with token prefix, status, last seen timestamp, and one-click device revocation.
3. `dashboard/src/App.tsx`:
   - Added lazy-loaded `website-activity` and `extension-connect` tabs, sidebar navigation entries, and `?tab=activity` / `?tab=connect` / `?tab=settings` deep-linking from the extension popup.
   - Verified production TypeScript + Vite build (`npm --prefix dashboard run build` passed).
