# VulnScan FastAPI Backend

Real Semgrep + Bandit scanner that writes results to Supabase.

## Setup

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # fill in values
uvicorn app.main:app --reload --port 8000
```

## Environment variables

- `SUPABASE_URL` — your Supabase project URL
- `SUPABASE_SERVICE_ROLE_KEY` — service role key (server-only, bypasses RLS to write scan results)
- `SUPABASE_PUBLISHABLE_KEY` — anon/publishable key (used to verify the user's JWT)
- `ALLOWED_ORIGINS` — comma-separated list of allowed CORS origins (e.g. `https://your-app.lovable.app,http://localhost:5173`)

## Endpoints

- `POST /scan` — body: `{ scan_id, user_id, url, depth, access_token }`. Verifies the user, runs scanners async, returns immediately.
- `GET /health` — health check.

## Notes

- The scanner clones git repos (URLs ending in `.git` or `github.com/owner/repo`) and runs both Semgrep (`p/security-audit`) and Bandit on them.
- For non-repo URLs, only a lightweight HTTP probe is performed; deep web scanning is out of scope.
- Status flows: `pending → scanning → completed | failed`.

## Deploy

Deploy on Render, Fly.io, Railway, or any host that supports long-running Python processes.
Do NOT deploy on Cloudflare Workers — Semgrep/Bandit need real subprocesses and a filesystem.
