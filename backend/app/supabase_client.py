import os
from datetime import datetime, timedelta, timezone
from supabase import create_client, Client

_admin: Client | None = None
_anon: Client | None = None


def _missing_env(*names: str) -> list[str]:
    return [name for name in names if not os.getenv(name)]


def scan_runtime_error() -> str | None:
    missing = _missing_env("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_SERVICE_ROLE_KEY")
    if missing:
        return f"Backend is missing required environment variables: {', '.join(missing)}"
    return None


def admin_client() -> Client:
    global _admin
    if _admin is None:
        url = os.environ["SUPABASE_URL"]
        key = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
        _admin = create_client(url, key)
    return _admin


def anon_client() -> Client:
    global _anon
    if _anon is None:
        url = os.environ["SUPABASE_URL"]
        key = os.environ["SUPABASE_PUBLISHABLE_KEY"]
        _anon = create_client(url, key)
    return _anon


def verify_user_token(access_token: str) -> dict | None:
    """Validate JWT by asking Supabase for the user."""
    try:
        res = anon_client().auth.get_user(access_token)
        u = getattr(res, "user", None)
        if not u:
            return None
        return {"id": u.id, "email": u.email}
    except Exception:
        return None


def update_scan(scan_id: str, fields: dict) -> None:
    admin_client().table("scans").update(fields).eq("id", scan_id).execute()


def reconcile_stale_scans(max_age_minutes: int = 30) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=max_age_minutes)).isoformat()
    fields = {
        "status": "failed",
        "error": "Scan worker stopped before completion. Re-run the scan.",
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    res = admin_client().table("scans").update(fields).eq("status", "scanning").lt("updated_at", cutoff).execute()
    return len(getattr(res, "data", []) or [])
