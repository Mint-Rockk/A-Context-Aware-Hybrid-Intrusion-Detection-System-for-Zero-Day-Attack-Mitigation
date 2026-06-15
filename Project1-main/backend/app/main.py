from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
from fastapi import BackgroundTasks, Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import authenticate_user, create_access_token
from .config import settings
from .correlation import correlate_events, in_window
from .db import Alert, AuditLog, get_db, init_db
from .model_service import InferenceResult, model_service
from .preprocessing import REQUIRED_COLUMNS, preprocess_dataset, validate_dataset
from .risk_engine import RiskInput, calculate_final_risk, explanation_and_action, risk_level
from .security import enforce_rate_limit, get_current_user, require_role
from .schemas import AlertOut, AnalyzeRequest, AnalyzeResponse, CurrentUser, LoginRequest, TokenResponse
from .utils import now_utc


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.strict_postgres and not settings.database_url.startswith("postgresql"):
        raise RuntimeError(
            "STRICT_POSTGRES=true requires a PostgreSQL DATABASE_URL")
    init_db()
    yield


app = FastAPI(title="Vigilix API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global state for agent monitoring
agent_last_seen: dict[str, datetime] = {}
latest_data: pd.DataFrame | None = None


def verify_api_key(
    request: Request,
    x_api_key: str = Header(default=""),
    api_key: Optional[str] = Query(default=None),
) -> None:
    provided_key = x_api_key or api_key or request.headers.get("x-api-key", "")
    if settings.api_key and provided_key != settings.api_key:
        raise HTTPException(status_code=401, detail="Invalid API key")


def write_audit(
    db: Session,
    ip_address: str,
    route: str,
    action: str,
    status: str,
    role: str,
    details: str = "",
) -> None:
    db.add(
        AuditLog(
            timestamp=now_utc(),
            ip_address=ip_address,
            route=route,
            action=action,
            status=status,
            role=role or "unknown",
            details=details,
        )
    )
    db.commit()


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = authenticate_user(db, payload.username, payload.password)
    if user is None:
        raise HTTPException(
            status_code=401, detail="Invalid username or password")

    token = create_access_token(user.username, user.role)
    return TokenResponse(
        access_token=token,
        username=user.username,
        role=user.role,
    )


@app.post("/upload")
async def upload_dataset(
    request: Request,
    file: UploadFile = File(...),
    _: None = Depends(verify_api_key),
    __: None = Depends(enforce_rate_limit),
    ___: None = Depends(require_role(settings.allowed_writer_roles)),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    caller_role = current_user.role
    caller_ip = request.client.host if request.client else "unknown"

    if not file.filename.lower().endswith(".csv"):
        write_audit(db, caller_ip, "/upload", "upload_dataset",
                    "rejected", caller_role, "invalid file type")
        raise HTTPException(
            status_code=400, detail="Invalid file type. CSV required.")

    content = await file.read()
    if len(content) == 0:
        write_audit(db, caller_ip, "/upload", "upload_dataset",
                    "rejected", caller_role, "empty file")
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(content) > settings.max_upload_size_mb * 1024 * 1024:
        write_audit(db, caller_ip, "/upload", "upload_dataset",
                    "rejected", caller_role, "file too large")
        raise HTTPException(
            status_code=400,
            detail=f"File too large. Max size is {settings.max_upload_size_mb}MB.",
        )

    try:
        df = pd.read_csv(StringIO(content.decode("utf-8", errors="ignore")))
        validate_dataset(df)
        clean, _ = preprocess_dataset(df)
    except ValueError as exc:
        write_audit(db, caller_ip, "/upload", "upload_dataset",
                    "rejected", caller_role, str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        write_audit(db, caller_ip, "/upload", "upload_dataset",
                    "failed", caller_role, f"CSV parsing failed: {exc}")
        raise HTTPException(
            status_code=400, detail=f"CSV parsing failed: {exc}") from exc

    global latest_data
    latest_data = clean

    uploads_dir = Path(settings.uploads_dir)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    latest_path = uploads_dir / "latest_clean.csv"
    clean.to_csv(latest_path, index=False)
    write_audit(db, caller_ip, "/upload", "upload_dataset",
                "success", caller_role, f"rows={len(clean)}")

    return {
        "message": "Dataset uploaded and validated.",
        "rows": int(len(clean)),
        "features": [c for c in REQUIRED_COLUMNS if c != "Label"],
        "persisted_path": str(latest_path),
    }


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(
    request: Request,
    req: AnalyzeRequest,
    db: Session = Depends(get_db),
    _: None = Depends(verify_api_key),
    __: None = Depends(enforce_rate_limit),
    ___: None = Depends(require_role(settings.allowed_writer_roles)),
    current_user: CurrentUser = Depends(get_current_user),
):
    caller_role = current_user.role
    caller_ip = request.client.host if request.client else "unknown"

    destination_port = req.destination_port if req.destination_port is not None else req.port
    x = np.array(
        [[
            req.flow_duration,
            req.total_fwd_packets,
            req.total_backward_packets,
            req.flow_bytes_per_s,
            req.flow_packets_per_s,
            req.fwd_packet_length_mean,
            req.bwd_packet_length_mean,
            req.packet_length_mean,
            req.packet_length_std,
            req.average_packet_size,
            req.flow_iat_mean,
            req.flow_iat_std,
            req.fwd_iat_mean,
            req.bwd_iat_mean,
            req.syn_flag_count,
            req.ack_flag_count,
            req.psh_flag_count,
            req.idle_mean,
            req.active_mean,
            destination_port,
        ]],
        dtype=float,
    )

    try:
        result = model_service.infer(x)
    except Exception:
        result = InferenceResult(anomaly_score=0.0, attack_probability=0.0)

    base_risk = calculate_final_risk(
        RiskInput(
            anomaly_score=result.anomaly_score,
            attack_probability=result.attack_probability,
            protocol=req.protocol,
            port=destination_port,
            traffic_spike=req.traffic_spike,
            asset_value=req.asset_value,
            flow_bytes_per_s=req.flow_bytes_per_s,
            flow_packets_per_s=req.flow_packets_per_s,
        )
    )

    q = select(Alert).where(Alert.ip_address == req.ip_address)
    previous = db.execute(q).scalars().all()
    now = now_utc()
    recent_events = [a for a in previous if in_window(
        a.timestamp, now, minutes=5)]
    correlated = correlate_events(
        current_risk=base_risk,
        recent_events=recent_events,
        current_port=destination_port,
        current_protocol=req.protocol,
    )

    level = risk_level(correlated)
    explanation, action = explanation_and_action(level)

    alert = Alert(
        timestamp=now,
        ip_address=req.ip_address,
        anomaly_score=result.anomaly_score,
        attack_probability=result.attack_probability,
        risk_score=correlated,
        risk_level=level,
        protocol=req.protocol.upper(),
        destination_port=destination_port,
        explanation=explanation,
        suggested_action=action,
    )
    db.add(alert)
    db.commit()

    write_audit(
        db,
        caller_ip,
        "/analyze",
        "analyze_flow",
        "success",
        caller_role,
        f"risk={correlated:.4f}; ip={req.ip_address}",
    )

    return AnalyzeResponse(
        anomaly_score=result.anomaly_score,
        attack_probability=result.attack_probability,
        risk_score=correlated,
        risk_level=level,
        explanation=explanation,
        suggested_action=action,
    )


@app.post("/agent/heartbeat")
def agent_heartbeat(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(verify_api_key),
    current_user: CurrentUser = Depends(get_current_user),
):
    agent_id = current_user.username
    agent_last_seen[agent_id] = now_utc()
    return {"status": "ok", "timestamp": agent_last_seen[agent_id].isoformat()}


@app.get("/agent/status")
def get_agent_status(
    _: None = Depends(verify_api_key),
    __: CurrentUser = Depends(get_current_user),
):
    now = now_utc()
    status = {}
    for agent_id, last_seen in agent_last_seen.items():
        is_online = (now - last_seen).total_seconds() < 60
        status[agent_id] = {
            "online": is_online,
            "last_seen": last_seen.isoformat(),
        }
    return status


@app.get("/alerts", response_model=list[AlertOut])
def get_alerts(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(verify_api_key),
    __: None = Depends(enforce_rate_limit),
    ___: None = Depends(require_role(settings.allowed_reader_roles)),
    current_user: CurrentUser = Depends(get_current_user),
):
    q = select(Alert).order_by(Alert.timestamp.desc())
    alerts = db.execute(q).scalars().all()

    caller_role = current_user.role
    caller_ip = request.client.host if request.client else "unknown"
    write_audit(db, caller_ip, "/alerts", "read_alerts",
                "success", caller_role, f"count={len(alerts)}")

    return alerts


@app.delete("/alerts")
def clear_alerts(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(verify_api_key),
    __: None = Depends(enforce_rate_limit),
    ___: None = Depends(require_role(settings.allowed_writer_roles)),
    current_user: CurrentUser = Depends(get_current_user),
):
    deleted = db.query(Alert).delete()
    db.commit()

    caller_role = current_user.role
    caller_ip = request.client.host if request.client else "unknown"
    write_audit(db, caller_ip, "/alerts", "clear_alerts",
                "success", caller_role, f"deleted={deleted}")

    return {"message": "Alerts cleared.", "deleted": deleted}


@app.get("/model/metrics")
def get_model_metrics(
    _: None = Depends(verify_api_key),
    __: CurrentUser = Depends(get_current_user),
):
    metrics_path = Path(settings.model_dir) / "metrics.json"
    if not metrics_path.exists():
        raise HTTPException(
            status_code=404, detail="Model metrics not found. Model might not be trained yet.")

    with open(metrics_path, "r") as f:
        return json.load(f)


@app.post("/model/reload")
def reload_models(_: None = Depends(verify_api_key), __: CurrentUser = Depends(get_current_user)):
    try:
        model_service._load()
        return {"message": "Models reloaded."}
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Model reload failed: {exc}")


@app.get("/model/plots/{plot_name}")
def get_model_plot(
    plot_name: str,
    _: None = Depends(verify_api_key),
    __: CurrentUser = Depends(get_current_user),
):
    # Sanitize plot name to prevent path traversal
    safe_name = Path(plot_name).name
    if not safe_name.endswith(".png"):
        safe_name += ".png"

    plot_path = Path(settings.model_dir) / safe_name
    if not plot_path.exists():
        raise HTTPException(
            status_code=404, detail=f"Plot {safe_name} not found.")

    return FileResponse(plot_path)


@app.post("/model/train")
async def trigger_model_training(
    background_tasks: BackgroundTasks,
    _: None = Depends(verify_api_key),
    __: CurrentUser = Depends(get_current_user),
):
    csv_path = Path(settings.uploads_dir) / "latest_clean.csv"
    if not csv_path.exists():
        raise HTTPException(
            status_code=400,
            detail="No dataset found for training. Please upload a CSV first."
        )

    # Note: Using absolute paths and dynamic sys.path to ensure ml.train is found
    # in various deployment environments.
    def run_training():
        import sys
        import os
        project_root = str(Path(__file__).parent.parent.parent.resolve())
        if project_root not in sys.path:
            sys.path.append(project_root)

        from ml.train import train_pipeline
        try:
            train_pipeline(str(csv_path), settings.model_dir)
        except Exception as exc:
            print(f"[!] Background training failed: {exc}")

    background_tasks.add_task(run_training)
    return {"message": "Model training initiated in background."}


@app.get("/alerts/stream")
async def alerts_stream(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(verify_api_key),
    __: None = Depends(enforce_rate_limit),
    ___: None = Depends(require_role(settings.allowed_reader_roles)),
    ____: CurrentUser = Depends(get_current_user),
):
    async def event_generator():
        last_seen_id = -1
        while True:
            if await request.is_disconnected():
                break

            # Create a fresh session for each check to ensure we see new commits
            # from other processes/agents.
            from .db import SessionLocal
            with SessionLocal() as db_fresh:
                latest = db_fresh.execute(select(Alert).order_by(
                    Alert.id.desc()).limit(1)).scalars().first()
                latest_id = int(latest.id) if latest else 0

                if latest_id > last_seen_id:
                    # On first run, we just establish the baseline
                    if last_seen_id == -1:
                        last_seen_id = latest_id
                    else:
                        payload = {
                            "latest_id": latest_id,
                            "latest_timestamp": latest.timestamp.isoformat() if latest else None,
                        }
                        yield f"data: {json.dumps(payload)}\n\n"
                        last_seen_id = latest_id
                else:
                    # Send a keep-alive ping to prevent connection timeouts/errors
                    yield ": ping\n\n"

            await asyncio.sleep(2)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"  # Necessary for Nginx/Proxy stability
        }
    )
