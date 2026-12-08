import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.agents.investigator import run_coil_investigation
from app.core.auth import create_admin_token, require_admin, verify_admin_credentials
from app.core.ledger import append_ledger_event, verify_ledger_chain
from app.core.notifier import send_telegram_alert
from app.core.security import (
    generate_scratch_pin,
    hash_pin,
    save_qr_image,
    sign_coil_payload,
    verify_coil_token,
)
from app.models.database import Base, CoilProduct, LedgerEvent, ScanLog, SessionLocal, engine

load_dotenv()
Base.metadata.create_all(bind=engine)

app = FastAPI(title="SentinelChain AI - Core Trust Engine", version="0.2.0")

Path("qr_codes").mkdir(parents=True, exist_ok=True)
Path("app/static").mkdir(parents=True, exist_ok=True)
app.mount("/qr_codes", StaticFiles(directory="qr_codes"), name="qr_codes")


@app.get("/")
def serve_ui():
    return FileResponse("app/static/index.html")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


class LoginRequest(BaseModel):
    username: str
    password: str


class MintRequest(BaseModel):
    coil_id: str
    batch_id: str
    carton_id: Optional[str] = None


class HandoverRequest(BaseModel):
    carton_id: str
    next_custody: str  # DISTRIBUTOR | RETAILER


class VerifyRequest(BaseModel):
    token: str
    scratch_pin: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class InvestigateRequest(BaseModel):
    image_base64: Optional[str] = None
    image_mime_type: Optional[str] = "image/jpeg"


@app.post("/api/auth/login")
def admin_login(req: LoginRequest):
    if not verify_admin_credentials(req.username, req.password):
        raise HTTPException(status_code=401, detail="Invalid admin username or password")
    token, expires_at = create_admin_token(req.username)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": "ADMIN",
        "expires_at": expires_at,
    }


@app.post("/api/products/mint")
def mint_coil(
    req: MintRequest,
    db: Session = Depends(get_db),
    _admin: dict[str, Any] = Depends(require_admin),
):
    if db.query(CoilProduct).filter(CoilProduct.coil_id == req.coil_id).first():
        raise HTTPException(status_code=400, detail="Coil already minted")

    pin = generate_scratch_pin()
    coil = CoilProduct(
        coil_id=req.coil_id,
        batch_id=req.batch_id,
        carton_id=req.carton_id,
        scratch_pin_hash=hash_pin(pin),
    )
    db.add(coil)
    db.commit()

    token = sign_coil_payload(req.coil_id, req.batch_id)
    qr_path = save_qr_image(token, Path("qr_codes") / f"{req.coil_id}.png")
    append_ledger_event(
        db,
        "MINT",
        {"coil_id": req.coil_id, "batch_id": req.batch_id, "carton_id": req.carton_id},
    )

    return {
        "coil_id": req.coil_id,
        "token": token,
        "scratch_pin_for_label": pin,
        "qr_image_path": qr_path,
    }


@app.post("/api/handover/carton")
def handover_carton(
    req: HandoverRequest,
    db: Session = Depends(get_db),
    _admin: dict[str, Any] = Depends(require_admin),
):
    coils = db.query(CoilProduct).filter(CoilProduct.carton_id == req.carton_id).all()
    if not coils:
        raise HTTPException(status_code=404, detail="No coils found in carton")

    for coil in coils:
        coil.current_custody = req.next_custody
    db.commit()

    append_ledger_event(
        db,
        "HANDOVER",
        {
            "carton_id": req.carton_id,
            "next_custody": req.next_custody,
            "coils_updated": len(coils),
        },
    )
    return {"carton_id": req.carton_id, "coils_updated": len(coils), "custody": req.next_custody}


@app.post("/api/verify")
def verify_scan(req: VerifyRequest, db: Session = Depends(get_db)):
    valid_sig, coil_id, batch_id = verify_coil_token(req.token)
    if not valid_sig:
        return {"status": "COUNTERFEIT_SIG", "reason": "Invalid cryptographic QR signature"}

    coil = db.query(CoilProduct).filter(CoilProduct.coil_id == coil_id).first()
    if not coil:
        return {"status": "COUNTERFEIT_SIG", "reason": "Coil ID not found in registry"}

    status = "GENUINE"
    reasons = []
    pin_burned = False
    now_utc = datetime.now(timezone.utc)

    if req.scratch_pin:
        if hash_pin(req.scratch_pin) != coil.scratch_pin_hash:
            status = "ANOMALY"
            reasons.append("SCRATCH_PIN_MISMATCH")
        elif coil.scratch_pin_claimed:
            status = "REUSED_PIN"
            reasons.append("SCRATCH_PIN_ALREADY_CLAIMED")
        else:
            coil.scratch_pin_claimed = True
            if hasattr(coil, "pin_claimed_at"):
                setattr(coil, "pin_claimed_at", now_utc)
            pin_burned = True

    last_scan = (
        db.query(ScanLog)
        .filter(ScanLog.coil_id == coil_id, ScanLog.latitude.isnot(None), ScanLog.longitude.isnot(None))
        .order_by(ScanLog.id.desc())
        .first()
    )
    if last_scan and req.latitude is not None and req.longitude is not None:
        dist_km = haversine_km(last_scan.latitude, last_scan.longitude, req.latitude, req.longitude)
        elapsed_hours = 0.01
        if last_scan.scanned_at:
            prev_utc = (
                last_scan.scanned_at.replace(tzinfo=timezone.utc)
                if last_scan.scanned_at.tzinfo is None
                else last_scan.scanned_at
            )
            elapsed_hours = max((now_utc - prev_utc).total_seconds() / 3600.0, 0.01)
        speed_kmh = dist_km / elapsed_hours
        if dist_km > 150 and speed_kmh > 800:
            status = "ANOMALY"
            reasons.append(f"IMPOSSIBLE_TRAVEL_{round(speed_kmh, 1)}_KMH")

    log = ScanLog(
        coil_id=coil_id,
        latitude=req.latitude,
        longitude=req.longitude,
        status=status,
        reason=", ".join(reasons) if reasons else None,
    )
    db.add(log)
    db.commit()

    append_ledger_event(
        db,
        "SCAN",
        {
            "coil_id": coil_id,
            "batch_id": batch_id,
            "status": status,
            "pin_burned": pin_burned,
            "reasons": reasons,
        },
    )

    auto_investigation: Optional[dict[str, Any]] = None
    if status in ("ANOMALY", "REUSED_PIN"):
        try:
            inv_result = run_coil_investigation(db=db, coil_id=coil_id)
            append_ledger_event(
                db,
                "INVESTIGATION",
                {
                    "coil_id": coil_id,
                    "trigger": status,
                    "risk_level": inv_result.get("dossier", {}).get("risk_level", "UNKNOWN"),
                },
            )
            auto_investigation = inv_result
        except Exception as exc:
            auto_investigation = {"error": f"Auto-investigation skipped: {exc}"}

    notification: Optional[dict[str, Any]] = None
    if status == "GENUINE" and pin_burned:
        notification = send_telegram_alert(
            f"SentinelChain AI — GENUINE & PIN BURNED\n"
            f"Coil: {coil_id} | Batch: {batch_id}\n"
            f"Custody: {coil.current_custody}\n"
            f"Time (UTC): {now_utc.strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"This scratch code is now permanently burned and cannot be reused."
        )
    elif status in ("ANOMALY", "REUSED_PIN"):
        risk_level = (
            auto_investigation.get("dossier", {}).get("risk_level", "UNKNOWN")
            if isinstance(auto_investigation, dict)
            else "UNKNOWN"
        )
        notification = send_telegram_alert(
            f"SentinelChain AI — ALERT: {status}\n"
            f"Coil: {coil_id} | Batch: {batch_id}\n"
            f"Reasons: {', '.join(reasons) or 'N/A'}\n"
            f"AI Risk Level: {risk_level}"
        )

    return {
        "status": status,
        "coil_id": coil_id,
        "batch_id": batch_id,
        "custody": coil.current_custody,
        "pin_burned": pin_burned,
        "reasons": reasons,
        "auto_investigation": auto_investigation,
        "notification": notification,
    }


@app.post("/api/investigate/{coil_id}")
def investigate_coil(
    coil_id: str,
    req: Optional[InvestigateRequest] = None,
    db: Session = Depends(get_db),
):
    coil = db.query(CoilProduct).filter(CoilProduct.coil_id == coil_id).first()
    if not coil:
        raise HTTPException(status_code=404, detail="Coil not found")

    try:
        result = run_coil_investigation(
            db=db,
            coil_id=coil_id,
            image_base64=req.image_base64 if req else None,
            image_mime_type=req.image_mime_type if req else None,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Investigation failed: {exc}")

    append_ledger_event(
        db,
        "INVESTIGATION",
        {
            "coil_id": coil_id,
            "risk_level": result.get("dossier", {}).get("risk_level", "UNKNOWN"),
        },
    )
    return result


@app.get("/api/ledger/events")
def list_ledger_events(
    limit: int = 20,
    db: Session = Depends(get_db),
    _admin: dict[str, Any] = Depends(require_admin),
):
    safe_limit = max(1, min(limit, 100))
    rows = db.query(LedgerEvent).order_by(LedgerEvent.id.desc()).limit(safe_limit).all()
    return {
        "count": len(rows),
        "events": [
            {
                "id": r.id,
                "event_type": r.event_type,
                "payload_json": r.payload_json,
                "prev_hash": r.prev_hash[:12] + "...",
                "current_hash": r.current_hash[:12] + "...",
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@app.get("/api/ledger/audit")
def audit_ledger(db: Session = Depends(get_db)):
    return verify_ledger_chain(db)