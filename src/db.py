"""
Database Management Layer
Stores:
  1. scam_scans: History of analyzed SMS/text messages, links, and QR codes.
  2. incident_complaints: Generated formal complaints for Helpline 1930 & cybercrime.gov.in.
"""
import sqlite3
import json
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from pathlib import Path

import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import DB_PATH

VALID_ROLES = {"citizen", "officer", "admin"}
VALID_COMPLAINT_STATUSES = {"DRAFT_GENERATED", "LIEN_INITIATED", "FIR_REGISTERED", "RESOLVED"}


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120000)
    return f"{salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, hash_hex = stored_hash.split("$", 1)
        candidate = hash_password(password, salt=salt_hex).split("$", 1)[1]
        return hmac.compare_digest(candidate, hash_hex)
    except Exception:
        return False


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    # Users Table (Role-Based Access Control)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'citizen',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    # Sessions Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            ip_address TEXT DEFAULT '127.0.0.1',
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Safely add ip_address if upgrading existing DB
    cursor.execute("PRAGMA table_info(sessions)")
    session_cols = {r[1] for r in cursor.fetchall()}
    if "ip_address" not in session_cols:
        cursor.execute("ALTER TABLE sessions ADD COLUMN ip_address TEXT DEFAULT '127.0.0.1'")

    # Login & Authentication Audit Logs Table (Who logged in as Citizen/Officer/Admin)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            user_id INTEGER,
            username TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            event_type TEXT NOT NULL, -- 'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT', 'REGISTER'
            ip_address TEXT DEFAULT '127.0.0.1',
            details TEXT DEFAULT ''
        )
    """)

    # Officer-to-Victim Contact & Response Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS victim_contacts (
            contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id INTEGER NOT NULL,
            officer_username TEXT NOT NULL,
            officer_name TEXT NOT NULL,
            channel TEXT NOT NULL, -- 'Phone Call', 'SMS / WhatsApp', 'Portal Notice'
            message_to_victim TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (complaint_id) REFERENCES incident_complaints(complaint_id)
        )
    """)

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

    # Seed default RBAC demo accounts if users table is empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        default_users = [
            ("admin", hash_password("Admin@1930"), "System Administrator", "admin", 1, now_str),
            ("officer", hash_password("Officer@1930"), "Cyber Cell 1930 Officer", "officer", 1, now_str),
            ("citizen", hash_password("Citizen@1930"), "Kiran Kumar (Citizen)", "citizen", 1, now_str),
        ]
        cursor.executemany(
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            default_users,
        )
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

    # Seed default RBAC demo accounts if users table is empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        default_users = [
            ("admin", hash_password("Admin@1930"), "System Administrator", "admin", 1, now_str),
            ("officer", hash_password("Officer@1930"), "Cyber Cell 1930 Officer", "officer", 1, now_str),
            ("citizen", hash_password("Citizen@1930"), "Kiran Kumar (Citizen)", "citizen", 1, now_str),
        ]
        cursor.executemany(
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            default_users,
        )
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

    # Seed default RBAC demo accounts if users table is empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        default_users = [
            ("admin", hash_password("Admin@1930"), "System Administrator", "admin", 1, now_str),
            ("officer", hash_password("Officer@1930"), "Cyber Cell 1930 Officer", "officer", 1, now_str),
            ("citizen", hash_password("Citizen@1930"), "Kiran Kumar (Citizen)", "citizen", 1, now_str),
        ]
        cursor.executemany(
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            default_users,
        )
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


# =============================================================================
# RBAC User & Session Management Helpers
# =============================================================================

def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username.strip(),))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def create_user(username: str, password: str, full_name: str, role: str = "citizen") -> Dict[str, Any]:
    clean_user = username.strip()
    clean_role = role.strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of {sorted(VALID_ROLES)}.")
    if len(clean_user) < 3 or len(password) < 6:
        raise ValueError("Username must be at least 3 characters and password at least 6 characters.")

    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            (clean_user, hash_password(password), full_name.strip() or clean_user, clean_role, now_str),
        )
        uid = cursor.lastrowid
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise ValueError(f"Username '{clean_user}' already exists.")
    conn.close()
    return {
        "id": uid,
        "username": clean_user,
        "full_name": full_name.strip() or clean_user,
        "role": clean_role,
        "is_active": 1,
        "created_at": now_str,
    }


def list_users() -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, full_name, role, is_active, created_at FROM users ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_user_status(user_id: int, is_active: bool) -> bool:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if is_active else 0, user_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated


def update_user_role(user_id: int, role: str) -> bool:
    clean_role = role.strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'.")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (clean_role, user_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated


def create_session(user_id: int, ip_address: str = "127.0.0.1", ttl_hours: int = 24) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now()
    expires = now + timedelta(hours=ttl_hours)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at, ip_address) VALUES (?, ?, ?, ?, ?)",
        (token, user_id, now.strftime("%Y-%m-%d %H:%M:%S"), expires.strftime("%Y-%m-%d %H:%M:%S"), ip_address or "127.0.0.1"),
    )
    conn.commit()
    conn.close()
    return token


def get_session_user(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT u.id, u.username, u.full_name, u.role, u.is_active, s.expires_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token,),
    )
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    data = dict(row)
    if not data["is_active"]:
        return None
    try:
        if datetime.strptime(data["expires_at"], "%Y-%m-%d %H:%M:%S") < datetime.now():
            delete_session(token)
            return None
    except Exception:
        return None
    return {
        "id": data["id"],
        "username": data["username"],
        "full_name": data["full_name"],
        "role": data["role"],
    }


def delete_session(token: str) -> None:
    if not token:
        return
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()


def update_complaint_status(complaint_id: int, status: str) -> bool:
    clean_status = status.strip().upper()
    if clean_status not in VALID_COMPLAINT_STATUSES:
        raise ValueError(f"Invalid complaint status '{status}'. Must be one of {sorted(VALID_COMPLAINT_STATUSES)}.")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE incident_complaints SET status = ? WHERE complaint_id = ?", (clean_status, complaint_id))
    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated


# =============================================================================
# Login Audit & Officer Victim-Contact Logging
# =============================================================================

def log_auth_event(
    user_id: Optional[int],
    username: str,
    full_name: str,
    role: str,
    event_type: str,
    ip_address: str = "127.0.0.1",
    details: str = "",
) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        """
        INSERT INTO login_logs (timestamp, user_id, username, full_name, role, event_type, ip_address, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (now_str, user_id, username, full_name, role, event_type, ip_address or "127.0.0.1", details),
    )
    log_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return log_id


def get_login_logs(role_filter: Optional[str] = None, limit: int = 60) -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    if role_filter and role_filter.lower() in VALID_ROLES:
        cursor.execute(
            "SELECT * FROM login_logs WHERE LOWER(role) = LOWER(?) ORDER BY id DESC LIMIT ?",
            (role_filter.lower(), limit),
        )
    else:
        cursor.execute("SELECT * FROM login_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_active_sessions() -> List[Dict[str, Any]]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT s.rowid AS session_id, u.id AS user_id, u.username, u.full_name, u.role,
               s.created_at, s.expires_at, COALESCE(s.ip_address, '127.0.0.1') AS ip_address
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.expires_at >= ? AND u.is_active = 1
        ORDER BY s.rowid DESC
        """,
        (now_str,),
    )
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def revoke_session_by_id(session_id: int) -> bool:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE rowid = ?", (session_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def get_login_summary_stats() -> Dict[str, Any]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM login_logs WHERE event_type = 'LOGIN_SUCCESS'")
    total_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'officer'")
    officer_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'citizen'")
    citizen_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'admin'")
    admin_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM login_logs WHERE event_type = 'LOGIN_FAILED'")
    failed_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM sessions WHERE expires_at >= ?", (now_str,))
    active_sessions = cursor.fetchone()[0]

    conn.close()
    return {
        "total_logins": total_logins,
        "officer_logins": officer_logins,
        "citizen_logins": citizen_logins,
        "admin_logins": admin_logins,
        "failed_logins": failed_logins,
        "active_sessions": active_sessions,
    }


def log_victim_contact(
    complaint_id: int,
    officer_username: str,
    officer_name: str,
    channel: str,
    message_to_victim: str,
) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        """
        INSERT INTO victim_contacts (complaint_id, officer_username, officer_name, channel, message_to_victim, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (complaint_id, officer_username, officer_name, channel, message_to_victim, now_str),
    )
    cid = cursor.lastrowid
    conn.commit()
    conn.close()
    return cid


def get_victim_contacts(complaint_id: Optional[int] = None, limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    if complaint_id is not None:
        cursor.execute(
            "SELECT * FROM victim_contacts WHERE complaint_id = ? ORDER BY contact_id DESC LIMIT ?",
            (complaint_id, limit),
        )
    else:
        cursor.execute("SELECT * FROM victim_contacts ORDER BY contact_id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]
