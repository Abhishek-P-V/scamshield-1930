"""
Authentication & Role-Based Access Control (RBAC) Layer
Supports 3 Cybersecurity Workbench Roles:
  - citizen : Public citizen / fraud victim (Scan SMS/Links/QR, Chat, Generate 1930 Draft)
  - officer : Cyber Cell / Helpline 1930 Officer (Citizen capabilities + Complaint Triage, Audit Log, Benchmarks)
  - admin   : System Administrator (Full access + User & Role Management, System Governance)
"""
from typing import Dict, Any, Callable
from fastapi import Header, HTTPException, Depends

from src.db import (
    get_user_by_username,
    verify_password,
    create_session,
    get_session_user,
    delete_session,
    create_user,
    log_auth_event,
)

ROLE_PERMISSIONS = {
    "citizen": [
        "scan:message",
        "scan:link",
        "scan:qr",
        "assistant:chat",
        "incident:guidance",
        "incident:draft",
    ],
    "officer": [
        "scan:message",
        "scan:link",
        "scan:qr",
        "assistant:chat",
        "incident:guidance",
        "incident:draft",
        "complaints:view_all",
        "complaints:triage",
        "metrics:benchmarks",
    ],
    "admin": [
        "scan:message",
        "scan:link",
        "scan:qr",
        "assistant:chat",
        "incident:guidance",
        "incident:draft",
        "complaints:view_all",
        "complaints:triage",
        "metrics:benchmarks",
        "admin:users",
        "admin:roles",
    ],
}


def authenticate_user(username: str, password: str, ip_address: str = "127.0.0.1") -> Dict[str, Any]:
    user = get_user_by_username(username)
    if not user or not verify_password(password, user["password_hash"]):
        log_auth_event(
            user_id=user["id"] if user else None,
            username=username.strip() or "unknown",
            full_name=user["full_name"] if user else "Unregistered Attempt",
            role=user["role"] if user else "unknown",
            event_type="LOGIN_FAILED",
            ip_address=ip_address,
            details="Invalid password or unknown username",
        )
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if not user["is_active"]:
        log_auth_event(
            user_id=user["id"],
            username=user["username"],
            full_name=user["full_name"],
            role=user["role"],
            event_type="LOGIN_FAILED",
            ip_address=ip_address,
            details="Account disabled by Administrator",
        )
        raise HTTPException(status_code=403, detail="Account is disabled. Contact System Administrator.")

    token = create_session(user["id"], ip_address=ip_address)
    role = user["role"]
    log_auth_event(
        user_id=user["id"],
        username=user["username"],
        full_name=user["full_name"],
        role=role,
        event_type="LOGIN_SUCCESS",
        ip_address=ip_address,
        details=f"Signed in as {role.upper()}",
    )
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": role,
            "permissions": ROLE_PERMISSIONS.get(role, []),
        },
    }


def register_citizen_account(username: str, password: str, full_name: str, ip_address: str = "127.0.0.1") -> Dict[str, Any]:
    try:
        user = create_user(username=username, password=password, full_name=full_name, role="citizen")
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

    token = create_session(user["id"], ip_address=ip_address)
    log_auth_event(
        user_id=user["id"],
        username=user["username"],
        full_name=user["full_name"],
        role="citizen",
        event_type="REGISTER",
        ip_address=ip_address,
        details="Self-registered new CITIZEN account",
    )
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": "citizen",
            "permissions": ROLE_PERMISSIONS["citizen"],
        },
    }


def get_current_user(authorization: str = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required. Please log in.")
    token = authorization.split(" ", 1)[1].strip()
    user = get_session_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session token. Please log in again.")
    user["token"] = token
    user["permissions"] = ROLE_PERMISSIONS.get(user["role"], [])
    return user


def require_roles(*allowed_roles: str) -> Callable:
    def _dependency(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Access denied for role '{user['role']}'. Required role: {', '.join(allowed_roles)}."
            )
        return user

    return _dependency


def logout_session(user: Dict[str, Any], ip_address: str = "127.0.0.1") -> None:
    delete_session(user.get("token", ""))
    log_auth_event(
        user_id=user.get("id"),
        username=user.get("username", "unknown"),
        full_name=user.get("full_name", ""),
        role=user.get("role", "unknown"),
        event_type="LOGOUT",
        ip_address=ip_address,
        details="User signed out",
    )
