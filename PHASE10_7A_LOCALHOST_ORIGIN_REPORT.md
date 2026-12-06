# Phase 10.7A — Localhost Origin Report

## Evidence Inspected
- `dashboard/package.json`: `"dev": "vite"`, `"dev:dashboard": "vite"`, `"preview": "vite preview"`
- `dashboard/vite.config.ts`: `server: { port: 5173 }` (no `https` or custom `host` configured)
- `README.md` (line 72): `Open http://localhost:5173 to access the dashboard.`
- `supabase/config.toml` (line 14): `additional_redirect_urls = ["http://localhost:5173/*", "https://localhost:3000/*", "chrome-extension://*"]`

## Determined Development Origin
- **Protocol:** `http`
- **Host:** `localhost`
- **Port:** `5173` (or `4173` if running `vite preview`)
- **Exact Expected Browser `Origin` Header:** `http://localhost:5173`
