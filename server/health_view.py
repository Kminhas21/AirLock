"""What /health shows to whom (hardening of DECISIONS D11: /health used to be unauthenticated AND showed file paths).

PUBLIC view (default): the same keys, but registry / frozen-model PATHS are reduced to the file name and the last per-session
fallback text keeps only "<mode> -> <used>: <ExceptionType>" (the message can carry file paths and parsed content).
DETAIL view (full paths and message): only when the caller proves it may see it:
  * SENTINEL_WS_TOKEN is set  -> the request carries that token (``?token=`` or ``Authorization: Bearer``);
  * SENTINEL_WS_TOKEN is unset -> only when the operator opted in with SENTINEL_HEALTH_DETAIL=1 (local development).
STATUS (review B10: /health used to say "ok" while the hub refused every proxy session): see ``health_status``.
Pure: no FastAPI imports.
"""
from __future__ import annotations

import copy
import hmac
import os
from pathlib import PurePath
from typing import Mapping


def detail_allowed(query_token: str | None, authorization: str | None, env: Mapping[str, str] = os.environ) -> bool:
    expected = env.get("SENTINEL_WS_TOKEN", "")
    if not expected:
        return env.get("SENTINEL_HEALTH_DETAIL", "").strip() == "1"
    supplied = query_token or ""
    if not supplied and authorization and authorization[:7].lower() == "bearer ":
        supplied = authorization[7:].strip()
    return hmac.compare_digest(supplied.encode(), expected.encode())


def _name(path: object) -> object:
    return PurePath(str(path)).name if isinstance(path, str) and path else path


def _fallback_head(text: object) -> object:
    """'<mode> -> <used>: <ExcType>: <message>' -> '<mode> -> <used>: <ExcType>'."""
    if not isinstance(text, str):
        return text
    head, sep, rest = text.partition(": ")
    if not sep:
        return text
    exc = rest.split(": ", 1)[0]
    return f"{head}: {exc}"


def public_view(info: dict) -> dict:
    out = copy.deepcopy(info)
    for key in ("registry", "frozen_model"):
        if isinstance(out.get(key), dict) and "path" in out[key]:
            out[key]["path"] = _name(out[key]["path"])
    if "last_session_fallback" in out:
        out["last_session_fallback"] = _fallback_head(out["last_session_fallback"])
    return out


def policy_view(path: str, policy: object, detail: bool) -> dict:
    """/health `policy` entry (only present when SENTINEL_POLICY is set). ``policy`` is a loaded Policy or None (unusable).
    Public: {digest, rules, usable}; detail adds the path."""
    out = {"digest": policy.digest() if policy is not None else None,
           "rules": len(policy.rules) if policy is not None else 0, "usable": policy is not None}
    if detail:
        out = {"path": path, **out}
    return out


def event_log_view(info: dict, detail: bool) -> dict:
    """/health `event_log` entry (only present when SENTINEL_EVENT_LOG is set). Public: {events, keyed, ok}; detail adds path."""
    out = {"events": info.get("events"), "keyed": bool(info.get("keyed")), "ok": bool(info.get("ok"))}
    if detail:
        out = {"path": info.get("path"), **out}
    return out


def identity_view(store: object, detail: bool) -> dict:
    """/health `identity` entry (only in identity mode). Public: {legacy}. Detail: {tenants, operators, agents, digest, legacy}.
    Never any token or token digest."""
    legacy = bool(getattr(store, "is_legacy", False))
    if not detail:
        return {"legacy": legacy}
    tenants = getattr(store, "tenants", {}) or {}
    return {"tenants": len(tenants), "operators": len(getattr(store, "_ops", ()) or ()),
            "agents": len(getattr(store, "_agents", ()) or ()), "digest": store.digest(), "legacy": legacy}


# ---------------------------------------------------------------------- status (DECISIONS.md "health-truth")
OK, DEGRADED, UNAVAILABLE = "ok", "degraded", "unavailable"


def health_status(*, monitor: object, requested_monitor: object, embedder: object, requested_embedder: object,
                  identity_usable: bool | None = None, event_log_ok: bool | None = None,
                  event_log_write_failed: bool = False, policy_usable: bool | None = None,
                  tenant_policies_usable: bool | None = None, registry_usable: bool | None = None,
                  credentials_configured: bool | None = None) -> tuple[str, list[str]]:
    """-> (status, reasons). ``None`` = not configured (never a problem). Reasons are short codes, safe for the public view;
    the unavailable ones come first.

    unavailable (HTTP 503: the hub cannot accept a proxy session at all):
      identity_unusable       SENTINEL_IDENTITY_FILE set but unusable: every inbox and proxy connection is refused
      event_log_unavailable   SENTINEL_EVENT_LOG set but it did not open/verify (key changed, tampered, not writable, open in another hub):
                              every proxy hello is refused (log_unavailable)
      event_log_write_failed  the LAST append to an open log failed: every hello is refused and every approval becomes
                              deny/log_unavailable until a write succeeds; the next hello retries, so it clears by itself
    degraded (HTTP 200: still serving and deciding, but something important is off):
      no_credentials          neither SENTINEL_WS_TOKEN nor SENTINEL_IDENTITY_FILE: the inbox and proxy sockets refuse everyone
                              (200 on purpose: the local demo / replay backend on /ws is still useful)
      policy_unusable         SENTINEL_POLICY set but unusable: every proxied call is held for the human
      tenant_policy_unusable  a tenant's own policy_file is unusable: that tenant's calls are all held for the human
      registry_unusable       SENTINEL_REGISTRY set but missing / invalid: every call the policy would allow is held for the human
                              (whatever SENTINEL_MONITOR is; the registry monitor modes also show monitor_fallback)
      monitor_fallback        the ACTIVE proposal monitor is not the requested one (stub embedder, bad registry/frozen file)
      embedder_fallback       the ACTIVE embedder is not the requested one (MiniLM failed to load, unknown choice)
    """
    hard, soft = [], []
    if identity_usable is False:
        hard.append("identity_unusable")
    if event_log_ok is False:
        hard.append("event_log_unavailable")
    if event_log_ok is not False and event_log_write_failed:
        hard.append("event_log_write_failed")
    if credentials_configured is False:
        soft.append("no_credentials")
    if policy_usable is False:
        soft.append("policy_unusable")
    if tenant_policies_usable is False:
        soft.append("tenant_policy_unusable")
    if registry_usable is False:
        soft.append("registry_unusable")
    if monitor != requested_monitor:
        soft.append("monitor_fallback")
    if embedder != requested_embedder:
        soft.append("embedder_fallback")
    status = UNAVAILABLE if hard else DEGRADED if soft else OK
    return status, hard + soft


def http_status(status: str) -> int:
    """503 only for "unavailable" (Docker HEALTHCHECK / load balancers fail it); "degraded" stays 200 so a still-useful
    container is not flapped."""
    return 503 if status == UNAVAILABLE else 200
