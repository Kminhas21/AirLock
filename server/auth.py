"""WebSocket access control (A1 / bug B3, B6). Pure: no FastAPI/Starlette imports."""
from __future__ import annotations

import hmac
import logging
import os
import re
from urllib.parse import unquote_plus
from dataclasses import dataclass
from typing import Mapping

DEFAULT_ALLOWED_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")


@dataclass(frozen=True)
class AccessResult:
    allowed: bool
    reason: str  # "open" | "ok" | "bad_token" | "bad_origin"


def _allowed_origins(env: Mapping[str, str]) -> set[str]:
    parsed = {o.strip() for o in env.get("SENTINEL_ALLOWED_ORIGINS", "").split(",")}
    parsed.discard("")
    return parsed or set(DEFAULT_ALLOWED_ORIGINS)


def check_ws_access(
    origin: str | None, token: str | None, env: Mapping[str, str] = os.environ
) -> AccessResult:
    # An Origin header that is present (even empty or "null") must be allow-listed;
    # only a truly absent header (non-browser client) skips the check.
    if origin is not None and origin not in _allowed_origins(env):
        return AccessResult(False, "bad_origin")

    expected = env.get("SENTINEL_WS_TOKEN", "")
    if not expected:
        return AccessResult(True, "open")
    # Encode to bytes: compare_digest raises TypeError on non-ASCII str.
    if not hmac.compare_digest((token or "").encode(), expected.encode()):
        return AccessResult(False, "bad_token")
    return AccessResult(True, "ok")


# ---------------------------------------------------------------------------- /ws (demo agent) roles (review B6)
# In identity mode the built-in demo agent runs only for an authenticated OPERATOR whose role may decide calls: it spends the
# operator's model budget (OpenRouter / Ollama) and drives the human gate. A viewer cannot run it. The per-operator `servers`
# allowlist does not apply: the demo agent calls no MCP server, only the in-process mock environment.
DEMO_ROLES = ("approver", "admin")


def demo_role_allowed(principal) -> bool:
    return getattr(principal, "kind", None) == "operator" and getattr(principal, "role", None) in DEMO_ROLES


# ---------------------------------------------------------------------------- ?token= never reaches a log line
_QUERY = re.compile(r"\?([^\s\"'#]*)")
_REDACTED = "token=[redacted]"


def _redact_segment(seg: str) -> str:
    # Starlette (parse_qsl) splits on '&', then on the first RAW '=', then percent-decodes the key: '%74oken=' and 'tok%65n=' are the
    # token too. A segment without a raw '=' ('token%3Dabc') is not, but it still carries the secret, so it is judged decoded.
    key = seg.split("=", 1)[0] if "=" in seg else unquote_plus(seg).split("=", 1)[0]
    return _REDACTED if unquote_plus(key) == "token" else seg


def redact_query_token(text: str) -> str:
    """'/ws?token=s3cret&x=1' -> '/ws?token=[redacted]&x=1' (legacy mode URLs carry the shared token), whatever the key's spelling."""
    if "?" not in text:
        return text
    return _QUERY.sub(lambda m: "?" + "&".join(_redact_segment(g) for g in m.group(1).split("&")), text)


class QueryTokenRedactor(logging.Filter):
    """Redacts ?token= in a record's message and string args (uvicorn's access line and its websocket accept/reject lines)."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str) and "?" in record.msg:
                record.msg = redact_query_token(record.msg)
            if isinstance(record.args, tuple):
                record.args = tuple(redact_query_token(a) if isinstance(a, str) and "?" in a else a for a in record.args)
        except Exception:  # noqa: BLE001 - a log filter must never drop or break a log line
            pass
        return True


def install_log_redaction(names=("uvicorn.access", "uvicorn.error")) -> None:
    for name in names:
        lg = logging.getLogger(name)
        if not any(isinstance(f, QueryTokenRedactor) for f in lg.filters):
            lg.addFilter(QueryTokenRedactor())
