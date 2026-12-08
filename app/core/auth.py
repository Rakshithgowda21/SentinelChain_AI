import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import Header, HTTPException, status


def _get_secret() -> bytes:
    secret = os.getenv("AUTH_SECRET_KEY", "dev-only-insecure-secret-change-me")
    return secret.encode("utf-8")


def _get_admin_username() -> str:
    return os.getenv("ADMIN_USERNAME", "admin").strip()


def _get_admin_password() -> str:
    return os.getenv("ADMIN_PASSWORD", "ChangeMe@2026!")


def verify_admin_credentials(username: str, password: str) -> bool:
    expected_user = _get_admin_username()
    expected_pass = _get_admin_password()

    user_ok = hmac.compare_digest(username.strip().encode("utf-8"), expected_user.encode("utf-8"))
    # Hash both inputs before comparing so length doesn't leak
    given_digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b"sentinelchain-salt", 120_000)
    expected_digest = hashlib.pbkdf2_hmac("sha256", expected_pass.encode("utf-8"), b"sentinelchain-salt", 120_000)
    pass_ok = hmac.compare_digest(given_digest, expected_digest)
    return user_ok and pass_ok


def create_admin_token(username: str, ttl_seconds: int = 60 * 60 * 12) -> tuple[str, int]:
    expires_at = int(time.time()) + ttl_seconds
    payload = {"sub": username, "role": "ADMIN", "exp": expires_at}
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(_get_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}", expires_at


def decode_and_verify_token(token: str) -> dict[str, Any]:
    if "." not in token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format")

    payload_b64, sig = token.rsplit(".", 1)
    expected_sig = hmac.new(_get_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or tampered session token")

    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed session token")

    if int(data.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token expired; please log in again")

    if data.get("role") != "ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")

    return data


def require_admin(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer token. Log in as Admin first.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    return decode_and_verify_token(token)