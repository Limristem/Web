"""Append-only audit log with hash chaining for tamper evidence."""

import hashlib
import json
import os
import secrets
import threading
from datetime import datetime

_lock = threading.Lock()
_file_lock = threading.Lock()

# Prefer production path; fall back to package instance.
_AUDIT_FILE_CANDIDATES = [
    "/var/log/limristem-web/audit.log",
    "/opt/limristem-web/instance/logs/audit.log",
]


def _resolve_audit_file(instance_path=None):
    for path in _AUDIT_FILE_CANDIDATES:
        parent = os.path.dirname(path)
        if os.path.isdir(parent) or parent.startswith("/var/log"):
            try:
                os.makedirs(parent, exist_ok=True)
                return path
            except OSError:
                continue
    if instance_path:
        path = os.path.join(instance_path, "logs", "audit.log")
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            return path
        except OSError:
            pass
    return os.path.join(os.path.dirname(__file__), "instance", "logs", "audit.log")


def _canonical_payload(entry):
    """Stable JSON for hashing (no entry_hash field)."""
    data = {
        "timestamp": entry.get("timestamp"),
        "actor_id": entry.get("actor_id"),
        "actor_username": entry.get("actor_username"),
        "ip_address": entry.get("ip_address"),
        "action": entry.get("action"),
        "resource_type": entry.get("resource_type"),
        "resource_id": entry.get("resource_id"),
        "details": entry.get("details") or {},
        "prev_hash": entry.get("prev_hash") or "",
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(entry):
    return hashlib.sha256(_canonical_payload(entry).encode("utf-8")).hexdigest()


def _append_file_line(path, line):
    parent = os.path.dirname(path)
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError:
        return
    with _file_lock:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        try:
            os.chmod(path, 0o640)
        except OSError:
            pass


def log_action(
    action,
    resource_type=None,
    resource_id=None,
    details=None,
    actor=None,
    ip_address=None,
    instance_path=None,
):
    """
    Record an audit event. Never raises to callers (best-effort).
    Writes both to SQLite (AuditLog) and an append-only file.
    """
    try:
        try:
            from .database import db
            from .models import AuditLog
        except ImportError:
            from database import db
            from models import AuditLog

        from flask import has_request_context, request, g, has_app_context

        if actor is None and has_request_context():
            actor = getattr(g, "user", None)
        if ip_address is None and has_request_context():
            ip_address = request.remote_addr

        actor_id = getattr(actor, "id", None) if actor is not None else None
        actor_username = getattr(actor, "username", None) if actor is not None else None

        # Serialize details safely
        safe_details = {}
        if isinstance(details, dict):
            for key, value in details.items():
                # Never store secrets
                if any(s in str(key).lower() for s in ("password", "secret", "token", "key", "pass")):
                    safe_details[key] = "[REDACTED]"
                else:
                    safe_details[key] = value
        elif details is not None:
            safe_details = {"message": str(details)[:2000]}

        now_utc = datetime.utcnow().replace(microsecond=0)
        ts = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        with _lock:
            prev_hash = ""
            if has_app_context():
                last = AuditLog.query.order_by(AuditLog.id.desc()).first()
                if last and last.entry_hash:
                    prev_hash = last.entry_hash

            entry = {
                "timestamp": ts,
                "actor_id": actor_id,
                "actor_username": actor_username or "",
                "ip_address": ip_address or "",
                "action": action,
                "resource_type": resource_type or "",
                "resource_id": str(resource_id) if resource_id is not None else "",
                "details": safe_details,
                "prev_hash": prev_hash,
            }
            entry_hash = compute_entry_hash(entry)

            if has_app_context():
                row = AuditLog(
                    timestamp=now_utc,
                    actor_id=actor_id,
                    actor_username=actor_username,
                    ip_address=ip_address,
                    action=action,
                    resource_type=resource_type,
                    resource_id=str(resource_id) if resource_id is not None else None,
                    details=json.dumps(safe_details, default=str),
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
                db.session.add(row)
                try:
                    db.session.commit()
                except Exception:
                    db.session.rollback()
                    # Still write file for durability
                    pass

            file_path = _resolve_audit_file(instance_path)
            file_record = dict(entry)
            file_record["entry_hash"] = entry_hash
            _append_file_line(file_path, json.dumps(file_record, sort_keys=True, default=str))

            return entry_hash
    except Exception as exc:
        # Never break the main request path
        print(f"[audit] failed to log action {action}: {exc}")
        return None


def verify_chain(limit=5000):
    """
    Verify hash chain integrity of the last `limit` audit rows.
    Returns (ok: bool, message: str, broken_id: int|None).
    """
    try:
        try:
            from .models import AuditLog
        except ImportError:
            from models import AuditLog

        rows = (
            AuditLog.query.order_by(AuditLog.id.asc())
            .limit(limit)
            .all()
        )
        prev = ""
        for row in rows:
            details = {}
            if row.details:
                try:
                    details = json.loads(row.details)
                except Exception:
                    details = {"raw": row.details}
            entry = {
                "timestamp": row.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if row.timestamp else "",
                "actor_id": row.actor_id,
                "actor_username": row.actor_username or "",
                "ip_address": row.ip_address or "",
                "action": row.action,
                "resource_type": row.resource_type or "",
                "resource_id": row.resource_id or "",
                "details": details,
                "prev_hash": row.prev_hash or "",
            }
            # Verify prev_hash chain link
            if (row.prev_hash or "") != prev:
                return False, f"Chain break at id={row.id}: prev_hash mismatch", row.id
            if not row.entry_hash or len(row.entry_hash) != 64:
                return False, f"Missing/invalid entry_hash at id={row.id}", row.id

            # Verify entry_hash strictly against canonical payload
            expected = compute_entry_hash(entry)
            if not secrets.compare_digest(row.entry_hash, expected):
                return False, f"Tampered audit entry at id={row.id}: entry_hash mismatch", row.id
            prev = row.entry_hash
        return True, f"Verified {len(rows)} entries", None
    except Exception as exc:
        return False, str(exc), None
