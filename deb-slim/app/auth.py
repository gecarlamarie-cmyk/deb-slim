"""Authentification locale et gestion de sessions pour deb-slim-web.

Ce module utilise uniquement la bibliothèque standard Python :
- Hachage scrypt pour le jeton d'administration stocké dans /etc/deb-slim/web-auth.hash
  (le jeton en clair dans /etc/deb-slim/auth.token reste réservé à root:adm 0640).
- Comparaison en temps constant (hmac.compare_digest).
- Sessions en mémoire bornées avec TTL (1 h) et jeton CSRF dédié par session.
- Aucun mot de passe codé en dur, aucun accès root, aucune écriture sur /etc/deb-slim.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

DEFAULT_AUTH_HASH_FILE = Path("/etc/deb-slim/web-auth.hash")
SESSION_COOKIE_NAME = "deb_slim_session"
SESSION_TTL_SECONDS = 3600.0
MAX_SESSIONS = 64

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SALT_BYTES = 16
_MAX_TOKEN_LEN = 256


@dataclass(frozen=True)
class SessionInfo:
    """Session authentifiée côté serveur."""

    session_id: str
    csrf_token: str
    created_at: float
    expires_at: float

    @property
    def session_ref(self) -> str:
        """Identifiant opaque court transmis dans actor.session_ref pour l'audit."""
        return hashlib.sha256(self.session_id.encode("ascii")).hexdigest()[:12]


def hash_admin_token(token: str, *, salt: bytes | None = None) -> str:
    """Calcule une empreinte scrypt portable (format scrypt$n$r$p$salt_b64$dk_b64)."""
    if not token or len(token) > _MAX_TOKEN_LEN:
        raise ValueError("Longueur de jeton invalide.")
    raw_salt = salt if salt is not None else secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        token.encode("utf-8"),
        salt=raw_salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(raw_salt).decode("ascii").rstrip("=")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii").rstrip("=")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_admin_token_hash(token: str, encoded_hash: str) -> bool:
    """Vérifie un jeton contre une empreinte scrypt stockée en temps constant."""
    if not isinstance(token, str) or not token or len(token) > _MAX_TOKEN_LEN:
        return False
    if not isinstance(encoded_hash, str):
        return False
    parts = encoded_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        if n <= 1 or r <= 0 or p <= 0 or n > 65536 or r > 16 or p > 4:
            return False
        salt_pad = "=" * ((4 - len(parts[4]) % 4) % 4)
        dk_pad = "=" * ((4 - len(parts[5]) % 4) % 4)
        salt = base64.urlsafe_b64decode(parts[4] + salt_pad)
        expected = base64.urlsafe_b64decode(parts[5] + dk_pad)
        if not salt or not expected:
            return False
        actual = hashlib.scrypt(
            token.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


class AuthVerifier:
    """Valide les jetons administrateur via DEB_SLIM_ADMIN_TOKEN ou web-auth.hash."""

    def __init__(self, hash_file: Path | None = None) -> None:
        env_path = os.environ.get("DEB_SLIM_AUTH_HASH_FILE")
        self.hash_file = Path(hash_file) if hash_file is not None else Path(env_path) if env_path else DEFAULT_AUTH_HASH_FILE

    def _env_token(self) -> str:
        return os.environ.get("DEB_SLIM_ADMIN_TOKEN", "").strip()

    def _read_stored_hash(self) -> str | None:
        try:
            if not self.hash_file.is_file():
                return None
            content = self.hash_file.read_text(encoding="utf-8").strip()
            return content if content.startswith("scrypt$") else None
        except OSError:
            return None

    def is_configured(self) -> bool:
        return bool(self._env_token()) or self._read_stored_hash() is not None

    def verify(self, candidate: str) -> bool:
        if not isinstance(candidate, str):
            return False
        cleaned = candidate.strip()
        if not cleaned or len(cleaned) > _MAX_TOKEN_LEN:
            return False

        env_tok = self._env_token()
        if env_tok:
            return hmac.compare_digest(cleaned.encode("utf-8"), env_tok.encode("utf-8"))

        stored = self._read_stored_hash()
        if stored is None:
            return False
        return verify_admin_token_hash(cleaned, stored)


class SessionStore:
    """Registre borné en mémoire des sessions authentifiées (TTL 1 h)."""

    def __init__(self, *, ttl_seconds: float = SESSION_TTL_SECONDS, max_sessions: int = MAX_SESSIONS) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, SessionInfo] = OrderedDict()

    def _prune(self, now: float) -> None:
        expired = [sid for sid, sess in self._sessions.items() if sess.expires_at <= now]
        for sid in expired:
            self._sessions.pop(sid, None)
        while len(self._sessions) >= self._max_sessions:
            self._sessions.popitem(last=False)

    def create(self, *, now: float | None = None) -> SessionInfo:
        current = now if now is not None else time.time()
        session = SessionInfo(
            session_id=secrets.token_urlsafe(32),
            csrf_token=secrets.token_urlsafe(32),
            created_at=current,
            expires_at=current + self._ttl,
        )
        with self._lock:
            self._prune(current)
            self._sessions[session.session_id] = session
        return session

    def get(self, session_id: str | None, *, now: float | None = None) -> SessionInfo | None:
        if not session_id or len(session_id) > 128:
            return None
        current = now if now is not None else time.time()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if sess.expires_at <= current:
                self._sessions.pop(session_id, None)
                return None
            return sess

    def revoke(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

    @staticmethod
    def verify_csrf(session: SessionInfo, header_value: str | None) -> bool:
        if not isinstance(header_value, str) or not header_value:
            return False
        return hmac.compare_digest(session.csrf_token.encode("ascii"), header_value.strip().encode("utf-8"))


def main() -> int:
    """Utilitaire CLI interne pour générer une empreinte scrypt depuis stdin."""
    import sys

    token = sys.stdin.read().strip()
    if not token:
        print("Jeton vide sur stdin.", file=sys.stderr)
        return 1
    print(hash_admin_token(token))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
