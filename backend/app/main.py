import os
import logging
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv
from starlette.concurrency import run_in_threadpool

from .scanner import run_scan
from .supabase_client import reconcile_stale_scans, scan_runtime_error, verify_user_token

logger = logging.getLogger(__name__)

load_dotenv()

ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]

app = FastAPI(title="VulnScan Scanner", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS or ["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_reconcile_scans():
    config_error = scan_runtime_error()
    if config_error:
        logger.warning("Skipping stale scan reconciliation: %s", config_error)
        return

    count = reconcile_stale_scans()
    if count:
        logger.warning("Reconciled %s stale scans", count)


class ScanRequest(BaseModel):
    scan_id: str
    user_id: str
    url: str = Field(..., min_length=3, max_length=500)
    depth: str | None = "single"
    access_token: str


@app.get("/health")
def health():
    return {"ok": True, "scanner_ready": scan_runtime_error() is None}


@app.post("/scan")
async def create_scan(req: ScanRequest, bg: BackgroundTasks):
    config_error = scan_runtime_error()
    if config_error:
        raise HTTPException(status_code=503, detail=config_error)

    # Verify the caller is the authenticated user
    user = await run_in_threadpool(verify_user_token, req.access_token)
    if not user or user.get("id") != req.user_id:
        raise HTTPException(status_code=401, detail="Invalid auth token")

    bg.add_task(run_scan, req.scan_id, req.url, req.depth or "single")
    return {"accepted": True, "scan_id": req.scan_id}
