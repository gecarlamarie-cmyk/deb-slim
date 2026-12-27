"""Masquage et troncature sûre des extraits de journaux et messages de diagnostic."""

from __future__ import annotations

import re

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|cookie)(\s*[:=]\s*)([^\s,;'\"]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(deb_slim_session=)[^;\s]+"), r"\1[REDACTED]"),
)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


_SENSITIVE_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "secrets",
    "token",
    "auth_token",
    "api_key",
    "apikey",
    "private_key",
    "cookie",
    "cookies",
    "authorization",
    "session_id",
    "session_cookie",
    "csrf_token",
    "plan_token",
    "env",
    "environ",
    "environment",
    "auth_hash",
    "web_auth_hash",
    "credentials",
})


def redact_text(value: str, *, max_len: int = 160) -> str:
    """Masque les secrets usuels, retire les caractères de contrôle et tronque."""
    if not value:
        return ""
    cleaned = _CTRL_RE.sub(" ", str(value))
    for pattern, replacement in _REDACT_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 1)] + "…"
    return cleaned


def sanitize_diagnostic_payload(value: object, *, max_str_len: int = 512, _depth: int = 0) -> object:
    """Assainit récursivement une réponse de diagnostic avant exposition IPC/HTTP."""
    if _depth > 10:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value, max_len=max_str_len)
    if isinstance(value, (list, tuple)):
        return [sanitize_diagnostic_payload(item, max_str_len=max_str_len, _depth=_depth + 1) for item in value]
    if isinstance(value, dict):
        out: dict[str, object] = {}
        for k, v in value.items():
            key_str = str(k)
            normalized = key_str.strip().lower().replace("-", "_")
            if normalized in _SENSITIVE_KEYS or normalized.endswith(("_secret", "_password", "_passwd", "_token", "_api_key", "_private_key")):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = sanitize_diagnostic_payload(v, max_str_len=max_str_len, _depth=_depth + 1)
        return out
    return redact_text(str(value), max_len=max_str_len)
