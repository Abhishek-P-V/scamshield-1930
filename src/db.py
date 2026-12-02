"""
Database Management Layer
Stores:
  1. scam_scans: History of analyzed SMS/text messages, links, and QR codes.
  2. incident_complaints: Generated formal complaints for Helpline 1930 & cybercrime.gov.in.
"""
import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import DB_PATH

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    # Scam Scans Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scam_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            target_type TEXT NOT NULL, -- 'Message', 'URL', 'QR Code'
            content TEXT NOT NULL,
            detected_language TEXT NOT NULL,
            is_scam INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            confidence REAL NOT NULL,
            category TEXT NOT NULL,
            red_flags TEXT NOT NULL, -- JSON array
            spoken_summary TEXT NOT NULL
        )
    """)

    # Incident Complaints Table (Helpline 1930 / Cybercrime.gov.in)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incident_complaints (
            complaint_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            incident_type TEXT NOT NULL,
            complainant_name TEXT NOT NULL,
            complainant_phone TEXT NOT NULL,
            victim_bank_wallet TEXT NOT NULL,
            transaction_id_utr TEXT NOT NULL,
            amount_lost REAL NOT NULL,
            suspect_details TEXT NOT NULL,
            incident_narrative TEXT NOT NULL,
            formal_complaint_text TEXT NOT NULL,
            status TEXT DEFAULT 'DRAFT_GENERATED'
        )
    """)

    conn.commit()
    conn.close()

def log_scam_scan(
    target_type: str,
    content: str,
    detected_language: str,
    is_scam: bool,
    verdict: str,
    confidence: float,
    category: str,
    red_flags: list,
    spoken_summary: str
) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO scam_scans (
            timestamp, target_type, content, detected_language,
            is_scam, verdict, confidence, category, red_flags, spoken_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        now_str, target_type, content, detected_language,
        1 if is_scam else 0, verdict, confidence, category,
        json.dumps(red_flags), spoken_summary
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def log_incident_complaint(
    incident_type: str,
    complainant_name: str,
    complainant_phone: str,
    victim_bank_wallet: str,
    transaction_id_utr: str,
    amount_lost: float,
    suspect_details: str,
    incident_narrative: str,
    formal_complaint_text: str
) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO incident_complaints (
            timestamp, incident_type, complainant_name, complainant_phone,
            victim_bank_wallet, transaction_id_utr, amount_lost, suspect_details,
            incident_narrative, formal_complaint_text
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        now_str, incident_type, complainant_name, complainant_phone,
        victim_bank_wallet, transaction_id_utr, amount_lost, suspect_details,
        incident_narrative, formal_complaint_text
    ))
    complaint_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return complaint_id

def get_recent_scans(limit: int = 25) -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scam_scans ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()

    result = []
    for r in rows:
        d = dict(r)
        d["red_flags"] = json.loads(d["red_flags"])
        result.append(d)
    return result

def get_recent_complaints(limit: int = 15) -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incident_complaints ORDER BY complaint_id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_complaint_by_id(cid: int) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incident_complaints WHERE complaint_id = ?", (cid,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_system_metrics() -> Dict[str, Any]:
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scam_scans")
    total_scanned = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scam_scans WHERE is_scam = 1")
    scams_flagged = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incident_complaints")
    total_complaints = cursor.fetchone()[0]

    cursor.execute("SELECT SUM(amount_lost) FROM incident_complaints")
    total_fraud_val = cursor.fetchone()[0] or 0.0

    conn.close()

    return {
        "total_scanned": total_scanned,
        "scams_flagged": scams_flagged,
        "complaints_generated": total_complaints,
        "total_reported_fraud_inr": total_fraud_val
    }
