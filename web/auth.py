"""Console sign-in: one shared operator password, kept as a salted hash in the data dir."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from fastapi.responses import JSONResponse
from starlette.requests import HTTPConnection, Request
from starlette.websockets import WebSocketClose

from config import get_settings

COOKIE = "redsim_session"
SESSION_S = 12 * 3600
MIN_LENGTH = 8
MAX_TRIES, LOCK_S = 5, 60
# The page itself holds no data; these two endpoints do their own checking.
_PUBLIC = {"/", "/api/session", "/api/password"}

_sessions: Dict[str, Tuple[float, str]] = {}  # token -> (expires, password hash it was opened under)
_tries: Dict[str, Tuple[int, float]] = {}     # client address -> (wrong tries, time of the last)


def _path() -> Path:
    s, name = get_settings(), "console_password.json"
    # resolved_data_dir() moves elsewhere when the disk is full. Following it there would find
    # no password and offer the first-visit form to anyone.
    configured = Path(s.data_dir) / name
    return configured if configured.exists() else s.resolved_data_dir() / name


def _load() -> Optional[dict]:
    """None only when no password was ever set; an unreadable file raises, which keeps the door shut."""
    try:
        return json.loads(_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def _hash(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=5).hex()


def is_set() -> bool:
    return _load() is not None


def set_password(password: str) -> Path:
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Use at least {MIN_LENGTH} characters")
    salt, path = secrets.token_hex(16), _path()
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"salt": salt, "hash": _hash(password, salt)}, f)
    if os.geteuid() == 0:  # reset with sudo: the service user must still be able to read it
        owner = path.parent.stat()
        os.chown(tmp, owner.st_uid, owner.st_gid)
    os.replace(tmp, path)
    return path


def check(password: str, client: str) -> str:
    """Return "" when the password is right, else what to tell the person."""
    now = time.time()
    for addr in [a for a, (_, last) in _tries.items() if now - last > LOCK_S]:
        del _tries[addr]
    count, last = _tries.get(client, (0, now))
    if count >= MAX_TRIES:
        return f"Too many wrong tries. Wait {int(LOCK_S - (now - last)) + 1} s"
    saved = _load()
    if saved and hmac.compare_digest(_hash(password, saved["salt"]), saved["hash"]):
        _tries.pop(client, None)
        return ""
    _tries[client] = (count + 1, now)
    return "Wrong password"


def signed_in(conn: HTTPConnection) -> bool:
    expires, under = _sessions.get(conn.cookies.get(COOKIE, ""), (0.0, ""))
    if expires < time.time():
        return False
    saved = _load()  # a changed password ends every session opened under the old one
    return bool(saved) and hmac.compare_digest(under, saved["hash"])


def open_session(request: Request) -> JSONResponse:
    now = time.time()
    for old in [t for t, (expires, _) in _sessions.items() if expires < now]:
        del _sessions[old]
    token = secrets.token_urlsafe(32)
    _sessions[token] = (now + SESSION_S, _load()["hash"])
    r = JSONResponse({"signed_in": True})
    r.set_cookie(COOKIE, token, max_age=SESSION_S, httponly=True, samesite="strict",
                 secure=request.url.scheme == "https")
    return r


def close_session(request: Request) -> JSONResponse:
    _sessions.pop(request.cookies.get(COOKIE, ""), None)
    r = JSONResponse({"signed_in": False})
    r.delete_cookie(COOKIE)
    return r


class RequireSignIn:
    """Everything is closed unless listed, WebSockets included, so a new endpoint starts closed."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            path = scope["path"]
            if path not in _PUBLIC and not path.startswith("/static/") and not signed_in(HTTPConnection(scope)):
                deny = (WebSocketClose(4401) if scope["type"] == "websocket"
                        else JSONResponse({"error": "Sign in first"}, status_code=401))
                return await deny(scope, receive, send)
        await self.app(scope, receive, send)
