"""
FastAPI Backend Application
Multilingual Cybersecurity Assistant: Scam Message Detection & Cyber Incident Guidance
"""
import os
import json
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, HTTPException, Query, UploadFile, File
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from pathlib import Path

import sys
BASE_DIR = Path(__file__).resolve().parent
sys.path.append(str(BASE_DIR))

from src.db import (
    init_db, get_recent_scans, get_recent_complaints, get_complaint_by_id, get_system_metrics
)
from src.scam_detector import get_scam_detector
from src.incident_helper import get_incident_helper
from src.url_qr_engine import get_url_qr_engine
from src.voice_engine import get_voice_assistant, LanguageCode
from src.tts_engine import get_tts_engine
from src.config import METRICS_JSON_PATH

app = FastAPI(
    title="Multilingual AI Cybersecurity Assistant",
    version="4.0.0",
    description="Multilingual Scam Message Detection & Cyber Incident Guidance (Helpline 1930)"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize database schema
init_db()

# Mount static files
static_dir = BASE_DIR / "static"
static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# =============================================================================
# Request Schemas
# =============================================================================

class MessageScanRequest(BaseModel):
    message_text: str = Field(..., example="Your electricity will be disconnected tonight. Call 9876543210")
    lang: Optional[str] = Field(default=None, example="en")

class LinkScanRequest(BaseModel):
    url: str = Field(..., example="http://192.168.1.10/sbi-verify")
    lang: Optional[str] = Field(default="en", example="kn")

class IncidentGuidanceRequest(BaseModel):
    incident_type: str = Field(..., example="UPI Payment Fraud")
    lang: Optional[str] = Field(default="en", example="kn")

class ComplaintGenerateRequest(BaseModel):
    incident_type: str = Field(default="UPI Payment Fraud")
    complainant_name: str = Field(..., example="Rahul Sharma")
    complainant_phone: str = Field(..., example="9876543210")
    victim_bank_wallet: str = Field(..., example="State Bank of India / GooglePay")
    transaction_id_utr: str = Field(..., example="UTR49021893120")
    amount_lost: float = Field(..., example=25000.0)
    suspect_details: str = Field(..., example="Phone: 9812345678, UPI ID: scammer@okaxis")
    incident_narrative: str = Field(..., example="Received call posing as electricity officer asking to install app to avoid power cut.")
    lang: Optional[str] = Field(default="en", example="kn")

class ChatbotRequest(BaseModel):
    query_text: str = Field(..., example="I lost money in a UPI fraud. What should I do?")
    target_lang: Optional[str] = Field(default="en", example="kn")
    history: Optional[List[Dict[str, str]]] = Field(default=None)

class TTSRequest(BaseModel):
    text: str = Field(..., example="ಎಚ್ಚರಿಕೆ! ಇದು ವಂಚನೆಯ ಲಿಂಕ್ ಆಗಿದೆ.")
    lang: Optional[str] = Field(default="en", example="kn")

# =============================================================================
# Dashboard & Status Endpoints
# =============================================================================

@app.get("/", tags=["Dashboard"])
def serve_dashboard():
    index_file = BASE_DIR / "index.html"
    if not index_file.exists():
        index_file = static_dir / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found.")
    return FileResponse(
        str(index_file),
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )

@app.get("/api/status", tags=["System"])
def system_status():
    return {
        "status": "online",
        "scam_detector": "active",
        "incident_helper": "active",
        "helpline": "1930",
        "languages": ["en", "kn", "ml"]
    }

@app.get("/api/metrics", tags=["System"])
def get_metrics():
    stats = get_system_metrics()
    model_report = {}
    if METRICS_JSON_PATH.exists():
        with open(METRICS_JSON_PATH, "r", encoding="utf-8") as f:
            model_report = json.load(f)
    return {
        "live_metrics": stats,
        "model_performance": model_report
    }

# =============================================================================
# Module 1: Scam Message & Link/QR Detection
# =============================================================================

@app.post("/api/detect/message", tags=["Scam Detector"])
def detect_scam_message(req: MessageScanRequest):
    detector = get_scam_detector()
    return detector.analyze_message(req.message_text, user_lang=req.lang)

@app.post("/api/detect/link", tags=["Scam Detector"])
def detect_scam_link(req: LinkScanRequest):
    url_engine = get_url_qr_engine()
    res = url_engine.inspect_url(req.url, lang=req.lang or "en")
    return res

@app.post("/api/detect/qr", tags=["Scam Detector"])
async def detect_scam_qr(file: UploadFile = File(...), lang: str = "en"):
    url_engine = get_url_qr_engine()
    contents = await file.read()
    decoded = url_engine.decode_qr(contents)
    if not decoded:
        raise HTTPException(status_code=400, detail="Could not decode a valid QR code in the uploaded image.")
    res = url_engine.inspect_url(decoded, lang=lang or "en")
    res["decoded_from_qr"] = True
    return res

@app.get("/api/scans/history", tags=["Scam Detector"])
def scan_history(limit: int = Query(default=20, ge=1, le=100)):
    return {"scans": get_recent_scans(limit=limit)}

# =============================================================================
# Module 2: Cyber Incident Guidance & Helpline 1930 Complaints
# =============================================================================

@app.post("/api/incident/guidance", tags=["Incident Helper"])
def get_guidance(req: IncidentGuidanceRequest):
    helper = get_incident_helper()
    return helper.get_immediate_steps(req.incident_type, lang=req.lang or "en")

@app.post("/api/incident/complaint/generate", tags=["Incident Helper"])
def generate_complaint(req: ComplaintGenerateRequest):
    helper = get_incident_helper()
    return helper.generate_formal_complaint(
        incident_type=req.incident_type,
        complainant_name=req.complainant_name,
        complainant_phone=req.complainant_phone,
        victim_bank_wallet=req.victim_bank_wallet,
        transaction_id_utr=req.transaction_id_utr,
        amount_lost=req.amount_lost,
        suspect_details=req.suspect_details,
        incident_narrative=req.incident_narrative,
        lang=req.lang or "en"
    )

@app.get("/api/complaints/history", tags=["Incident Helper"])
def complaints_history(limit: int = Query(default=15, ge=1, le=100)):
    return {"complaints": get_recent_complaints(limit=limit)}

# Legacy compatibility stub to prevent 404 noise from unrefreshed browser tabs
@app.get("/api/traffic/history")
def legacy_traffic_history():
    return {"traffic": []}

@app.get("/api/alerts")
def legacy_alerts():
    return {"alerts": []}

# =============================================================================
# Conversational Multilingual Voice Assistant
# =============================================================================

@app.post("/api/assistant/chat", tags=["Voice Assistant"])
def assistant_chat(req: ChatbotRequest):
    lang_map = {"en": LanguageCode.EN, "kn": LanguageCode.KN, "ml": LanguageCode.ML}
    target_lang = lang_map.get((req.target_lang or "en").lower(), LanguageCode.EN)
    assistant = get_voice_assistant()
    return assistant.process_query(req.query_text, target_lang=target_lang, history=req.history)

@app.post("/api/tts", tags=["Voice Assistant"])
async def synthesize_speech(req: TTSRequest):
    """Synthesize native regional speech audio (MP3) for English, Kannada, and Malayalam."""
    tts = get_tts_engine()
    try:
        audio_bytes = await tts.synthesize_mp3(req.text, lang=req.lang or "en")
        return Response(content=audio_bytes, media_type="audio/mpeg")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"TTS synthesis unavailable: {e}")

if __name__ == "__main__":
    import uvicorn
    print("Starting Cybersecurity Assistant on http://127.0.0.1:8000 ...")
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
