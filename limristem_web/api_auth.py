"""API token helpers (Bearer authentication)."""

import hashlib
import secrets
from datetime import datetime


TOKEN_PREFIX = "lrw_"


def generate_token():
    """Return (raw_token, prefix, sha256_hex). Raw token is shown once."""
    raw = TOKEN_PREFIX + secrets.token_hex(24)
    prefix = raw[:12]
    token_hash = hash_token(raw)
    return raw, prefix, token_hash


def hash_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def resolve_token(raw_token):
    """
    Look up ApiToken + Admin. Returns (admin, api_token_row) or (None, None).
    """
    if not raw_token or not raw_token.startswith(TOKEN_PREFIX):
        return None, None
    try:
        try:
            from .database import db
            from .models import Admin, ApiToken
        except ImportError:
            from database import db
            from models import Admin, ApiToken

        th = hash_token(raw_token)
        row = ApiToken.query.filter_by(token_hash=th, is_active=True).first()
        if not row:
            return None, None
        admin = Admin.query.get(row.admin_id)
        if not admin or getattr(admin, "is_active", True) is False:
            return None, None
        row.last_used_at = datetime.now()
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
        return admin, row
    except Exception:
        return None, None


def extract_bearer(request):
    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    # Alternate header
    key = request.headers.get("X-API-Key") or request.headers.get("X-Limristem-Token")
    if key:
        return key.strip()
    return None
