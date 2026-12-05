"""
Database Management Layer
Supports:
  - Online PostgreSQL via DATABASE_URL (Render Managed PostgreSQL, Neon, Supabase, etc.)
  - Local SQLite fallback (cyber_assistant.db) when DATABASE_URL is not configured

Stores:
  1. users, sessions, login_logs: RBAC authentication & login audit trail.
  2. scam_scans: History of analyzed SMS/text messages, links, and QR codes.
  3. incident_complaints & victim_contacts: Helpline 1930 complaints & officer outreach.
"""
import hashlib
import hmac
import json
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.append(str(Path(__file__).resolve().parent.parent))
from src.config import DATABASE_URL, DB_PATH

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None

VALID_ROLES = {"citizen", "officer", "admin"}
VALID_COMPLAINT_STATUSES = {"DRAFT_GENERATED", "LIEN_INITIATED", "FIR_REGISTERED", "RESOLVED"}
_INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + ((psycopg2.IntegrityError,) if psycopg2 is not None else ())


def is_postgres_enabled() -> bool:
    return bool(DATABASE_URL)


def get_database_backend() -> str:
    return "postgresql" if is_postgres_enabled() else "sqlite"


def _adapt_sql(query: str) -> str:
    return query.replace("?", "%s") if is_postgres_enabled() else query


def _execute(cursor, query: str, params: Tuple[Any, ...] = ()):
    return cursor.execute(_adapt_sql(query), params)


def _executemany(cursor, query: str, rows: List[Tuple[Any, ...]]):
    return cursor.executemany(_adapt_sql(query), rows)


def _insert_returning(cursor, query: str, params: Tuple[Any, ...], pk_col: str) -> int:
    if is_postgres_enabled():
        cursor.execute(f"{_adapt_sql(query)} RETURNING {pk_col}", params)
        row = cursor.fetchone()
        return int(row[pk_col])
    cursor.execute(query, params)
    return int(cursor.lastrowid)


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
    if is_postgres_enabled():
        if psycopg2 is None:
            raise RuntimeError(
                "DATABASE_URL is configured, but psycopg2-binary is not installed. "
                "Install it with: pip install psycopg2-binary"
            )
        return psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _seed_default_users(cursor) -> None:
    _execute(cursor, "SELECT COUNT(*) AS cnt FROM users")
    if cursor.fetchone()["cnt"] != 0:
        return

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    default_users = [
        ("admin", hash_password("Admin@1930"), "System Administrator", "admin", 1, now_str),
        ("officer", hash_password("Officer@1930"), "Cyber Cell 1930 Officer", "officer", 1, now_str),
        ("citizen", hash_password("Citizen@1930"), "Kiran Kumar (Citizen)", "citizen", 1, now_str),
    ]
    if is_postgres_enabled():
        sql = (
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (username) DO NOTHING"
        )
    else:
        sql = (
            "INSERT OR IGNORE INTO users (username, password_hash, full_name, role, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)"
        )
    _executemany(cursor, sql, default_users)


def init_db():
    use_pg = is_postgres_enabled()
    pk_type = "SERIAL PRIMARY KEY" if use_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    float_type = "DOUBLE PRECISION" if use_pg else "REAL"

    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Users Table (Role-Based Access Control)
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS users (
                id {pk_type},
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'citizen',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
        """)

        # Sessions Table
        if use_pg:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id SERIAL PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    ip_address TEXT DEFAULT '127.0.0.1'
                )
            """)
        else:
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
            # Safely add ip_address if upgrading existing SQLite DB
            cursor.execute("PRAGMA table_info(sessions)")
            session_cols = {r[1] for r in cursor.fetchall()}
            if "ip_address" not in session_cols:
                cursor.execute("ALTER TABLE sessions ADD COLUMN ip_address TEXT DEFAULT '127.0.0.1'")

        # Login & Authentication Audit Logs Table (Who logged in as Citizen/Officer/Admin)
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS login_logs (
                id {pk_type},
                timestamp TEXT NOT NULL,
                user_id INTEGER,
                username TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                event_type TEXT NOT NULL,
                ip_address TEXT DEFAULT '127.0.0.1',
                details TEXT DEFAULT ''
            )
        """)

        # Scam Scans Table
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS scam_scans (
                id {pk_type},
                timestamp TEXT NOT NULL,
                target_type TEXT NOT NULL,
                content TEXT NOT NULL,
                detected_language TEXT NOT NULL,
                is_scam INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                confidence {float_type} NOT NULL,
                category TEXT NOT NULL,
                red_flags TEXT NOT NULL,
                spoken_summary TEXT NOT NULL
            )
        """)

        # Incident Complaints Table (Helpline 1930 / Cybercrime.gov.in)
        # Created before victim_contacts to satisfy foreign key constraints on PostgreSQL.
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS incident_complaints (
                complaint_id {pk_type},
                timestamp TEXT NOT NULL,
                incident_type TEXT NOT NULL,
                complainant_name TEXT NOT NULL,
                complainant_phone TEXT NOT NULL,
                victim_bank_wallet TEXT NOT NULL,
                transaction_id_utr TEXT NOT NULL,
                amount_lost {float_type} NOT NULL,
                suspect_details TEXT NOT NULL,
                incident_narrative TEXT NOT NULL,
                formal_complaint_text TEXT NOT NULL,
                status TEXT DEFAULT 'DRAFT_GENERATED'
            )
        """)

        # Officer-to-Victim Contact & Response Logs Table
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS victim_contacts (
                contact_id {pk_type},
                complaint_id INTEGER NOT NULL,
                officer_username TEXT NOT NULL,
                officer_name TEXT NOT NULL,
                channel TEXT NOT NULL,
                message_to_victim TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (complaint_id) REFERENCES incident_complaints(complaint_id)
            )
        """)

        _seed_default_users(cursor)
        conn.commit()
    finally:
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
    try:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        scan_id = _insert_returning(
            cursor,
            """
            INSERT INTO scam_scans (
                timestamp, target_type, content, detected_language,
                is_scam, verdict, confidence, category, red_flags, spoken_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_str, target_type, content, detected_language,
                1 if is_scam else 0, verdict, confidence, category,
                json.dumps(red_flags), spoken_summary
            ),
            "id",
        )
        conn.commit()
        return scan_id
    finally:
        conn.close()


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
    try:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        complaint_id = _insert_returning(
            cursor,
            """
            INSERT INTO incident_complaints (
                timestamp, incident_type, complainant_name, complainant_phone,
                victim_bank_wallet, transaction_id_utr, amount_lost, suspect_details,
                incident_narrative, formal_complaint_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_str, incident_type, complainant_name, complainant_phone,
                victim_bank_wallet, transaction_id_utr, amount_lost, suspect_details,
                incident_narrative, formal_complaint_text
            ),
            "complaint_id",
        )
        conn.commit()
        return complaint_id
    finally:
        conn.close()


def get_recent_scans(limit: int = 25) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "SELECT * FROM scam_scans ORDER BY id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
    finally:
        conn.close()

    result = []
    for r in rows:
        d = dict(r)
        d["red_flags"] = json.loads(d["red_flags"])
        result.append(d)
    return result


def get_recent_complaints(limit: int = 15) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "SELECT * FROM incident_complaints ORDER BY complaint_id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_complaint_by_id(cid: int) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "SELECT * FROM incident_complaints WHERE complaint_id = ?", (cid,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_system_metrics() -> Dict[str, Any]:
    conn = get_connection()
    try:
        cursor = conn.cursor()

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM scam_scans")
        total_scanned = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM scam_scans WHERE is_scam = 1")
        scams_flagged = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM incident_complaints")
        total_complaints = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT SUM(amount_lost) AS total FROM incident_complaints")
        total_fraud_val = float(cursor.fetchone()["total"] or 0.0)
    finally:
        conn.close()

    return {
        "total_scanned": total_scanned,
        "scams_flagged": scams_flagged,
        "complaints_generated": total_complaints,
        "total_reported_fraud_inr": total_fraud_val,
    }


# =============================================================================
# RBAC User & Session Management Helpers
# =============================================================================

def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username.strip(),))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_user(username: str, password: str, full_name: str, role: str = "citizen") -> Dict[str, Any]:
    clean_user = username.strip()
    clean_role = role.strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of {sorted(VALID_ROLES)}.")
    if len(clean_user) < 3 or len(password) < 6:
        raise ValueError("Username must be at least 3 characters and password at least 6 characters.")
    if get_user_by_username(clean_user) is not None:
        raise ValueError(f"Username '{clean_user}' already exists.")

    conn = get_connection()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_name = full_name.strip() or clean_user
    try:
        cursor = conn.cursor()
        uid = _insert_returning(
            cursor,
            "INSERT INTO users (username, password_hash, full_name, role, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
            (clean_user, hash_password(password), clean_name, clean_role, now_str),
            "id",
        )
        conn.commit()
    except _INTEGRITY_ERRORS:
        conn.rollback()
        raise ValueError(f"Username '{clean_user}' already exists.")
    finally:
        conn.close()

    return {
        "id": uid,
        "username": clean_user,
        "full_name": clean_name,
        "role": clean_role,
        "is_active": 1,
        "created_at": now_str,
    }


def list_users() -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "SELECT id, username, full_name, role, is_active, created_at FROM users ORDER BY id ASC")
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_user_status(user_id: int, is_active: bool) -> bool:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "UPDATE users SET is_active = ? WHERE id = ?", (1 if is_active else 0, user_id))
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    finally:
        conn.close()


def update_user_role(user_id: int, role: str) -> bool:
    clean_role = role.strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'.")
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "UPDATE users SET role = ? WHERE id = ?", (clean_role, user_id))
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    finally:
        conn.close()


def create_session(user_id: int, ip_address: str = "127.0.0.1", ttl_hours: int = 24) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now()
    expires = now + timedelta(hours=ttl_hours)
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(
            cursor,
            "INSERT INTO sessions (token, user_id, created_at, expires_at, ip_address) VALUES (?, ?, ?, ?, ?)",
            (token, user_id, now.strftime("%Y-%m-%d %H:%M:%S"), expires.strftime("%Y-%m-%d %H:%M:%S"), ip_address or "127.0.0.1"),
        )
        conn.commit()
        return token
    finally:
        conn.close()


def get_session_user(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(
            cursor,
            """
            SELECT u.id, u.username, u.full_name, u.role, u.is_active, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        )
        row = cursor.fetchone()
    finally:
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
    try:
        cursor = conn.cursor()
        _execute(cursor, "DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
    finally:
        conn.close()


def update_complaint_status(complaint_id: int, status: str) -> bool:
    clean_status = status.strip().upper()
    if clean_status not in VALID_COMPLAINT_STATUSES:
        raise ValueError(f"Invalid complaint status '{status}'. Must be one of {sorted(VALID_COMPLAINT_STATUSES)}.")
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, "UPDATE incident_complaints SET status = ? WHERE complaint_id = ?", (clean_status, complaint_id))
        updated = cursor.rowcount > 0
        conn.commit()
        return updated
    finally:
        conn.close()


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
    try:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_id = _insert_returning(
            cursor,
            """
            INSERT INTO login_logs (timestamp, user_id, username, full_name, role, event_type, ip_address, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now_str, user_id, username, full_name, role, event_type, ip_address or "127.0.0.1", details),
            "id",
        )
        conn.commit()
        return log_id
    finally:
        conn.close()


def get_login_logs(role_filter: Optional[str] = None, limit: int = 60) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        if role_filter and role_filter.lower() in VALID_ROLES:
            _execute(
                cursor,
                "SELECT * FROM login_logs WHERE LOWER(role) = LOWER(?) ORDER BY id DESC LIMIT ?",
                (role_filter.lower(), limit),
            )
        else:
            _execute(cursor, "SELECT * FROM login_logs ORDER BY id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_active_sessions() -> List[Dict[str, Any]]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    session_id_expr = "s.session_id" if is_postgres_enabled() else "s.rowid"
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(
            cursor,
            f"""
            SELECT {session_id_expr} AS session_id, u.id AS user_id, u.username, u.full_name, u.role,
                   s.created_at, s.expires_at, COALESCE(s.ip_address, '127.0.0.1') AS ip_address
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.expires_at >= ? AND u.is_active = 1
            ORDER BY {session_id_expr} DESC
            """,
            (now_str,),
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def revoke_session_by_id(session_id: int) -> bool:
    col_name = "session_id" if is_postgres_enabled() else "rowid"
    conn = get_connection()
    try:
        cursor = conn.cursor()
        _execute(cursor, f"DELETE FROM sessions WHERE {col_name} = ?", (session_id,))
        deleted = cursor.rowcount > 0
        conn.commit()
        return deleted
    finally:
        conn.close()


def get_login_summary_stats() -> Dict[str, Any]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        cursor = conn.cursor()

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM login_logs WHERE event_type = 'LOGIN_SUCCESS'")
        total_logins = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'officer'")
        officer_logins = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'citizen'")
        citizen_logins = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM login_logs WHERE event_type = 'LOGIN_SUCCESS' AND role = 'admin'")
        admin_logins = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM login_logs WHERE event_type = 'LOGIN_FAILED'")
        failed_logins = cursor.fetchone()["cnt"]

        _execute(cursor, "SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at >= ?", (now_str,))
        active_sessions = cursor.fetchone()["cnt"]
    finally:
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
    try:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cid = _insert_returning(
            cursor,
            """
            INSERT INTO victim_contacts (complaint_id, officer_username, officer_name, channel, message_to_victim, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (complaint_id, officer_username, officer_name, channel, message_to_victim, now_str),
            "contact_id",
        )
        conn.commit()
        return cid
    finally:
        conn.close()


def get_victim_contacts(complaint_id: Optional[int] = None, limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        if complaint_id is not None:
            _execute(
                cursor,
                "SELECT * FROM victim_contacts WHERE complaint_id = ? ORDER BY contact_id DESC LIMIT ?",
                (complaint_id, limit),
            )
        else:
            _execute(cursor, "SELECT * FROM victim_contacts ORDER BY contact_id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
