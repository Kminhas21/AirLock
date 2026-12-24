"""InboxHub: approval inbox for external (MCP proxy) sessions. See docs/plans/PROPOSAL-1-mcp-proxy.md (wire protocol).

Pure asyncio, no FastAPI imports. Peers are duck-typed: ``await peer.send_json(dict)`` and ``await peer.close(code)``.
Fail-closed: anything that is not the exact string "approve" from a human is a deny; a timeout, a proxy disconnect, a
duplicate or an invalid call is a deny. Frames are never trusted: nothing a peer sends can raise out of the hub, and
exception text is never sent to a peer (it goes to the log only).
"""
from __future__ import annotations

import asyncio
import collections
import fnmatch
import hashlib
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import alert_note
import escalation
import eventlog
import gate
import identity as identity_mod
import notify as notify_mod
import policy as policy_mod
import policy_writer
import proposal_monitor
import safe_text

logger = logging.getLogger(__name__)

_logged_policy_problems: set = set()


def _same_file(a: str, b: str) -> bool:
    """Do two policy paths name one file? Same inode when both exist, else the same resolved path (symlinks and `..` followed)."""
    if a == b:
        return True
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        return os.path.realpath(a) == os.path.realpath(b)


def _resolve_policy(path: str | None = None):
    """-> (policy_mode, Policy | None, registry | None). SENTINEL_POLICY unset => (False, None, None): legacy behaviour.
    Set but unusable => (True, None, ...): a BROKEN policy, every call is `ask`. SENTINEL_REGISTRY set but unusable => the registry is
    policy.REGISTRY_UNUSABLE: denies stand, every allow is `ask` (D45). Never raises."""
    path = (path or os.environ.get("SENTINEL_POLICY") or "").strip()        # a tenant's own policy file wins
    if not path:
        return False, None, None
    pol, reason = policy_mod.load_policy_file(path)
    if pol is None:
        if reason not in _logged_policy_problems:
            _logged_policy_problems.add(reason)
            logger.error("SENTINEL_POLICY is set but unusable (%s): EVERY proxied call will be held for the human", reason)
        return True, None, None
    registry = None
    reg_path = (os.environ.get("SENTINEL_REGISTRY") or "").strip()
    if reg_path:
        try:
            import proposal_monitor as _pm
            registry, why = _pm.load_registry(reg_path)
            if registry is None:
                logger.warning("policy: SENTINEL_REGISTRY is set but unusable (%s): every call the policy would allow is held for the human", why)
        except Exception:
            logger.exception("policy: could not load the destination registry: every call the policy would allow is held for the human")
        registry = registry if registry is not None else policy_mod.REGISTRY_UNUSABLE
    return True, pol, registry

MAX_FRAME_BYTES = 1_000_000
SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,40}")
MAX_SERVERS = 50
MAX_AUTO_APPROVE = 200
MAX_SHORT = 200            # server / tool / pattern strings
MAX_CALL_ID = 64
SUMMARY_LIMIT = 300
RING_SIZE = 50             # resolved calls remembered per session (in memory only)
HISTORY_SHOWN = 10
EARLIER_DENIED_SHOWN = 5
PREVIEW_LIMIT = 120
NOTE_LIMIT = 200
# resolutions that are nobody's decision about the call's content: not counted, never "earlier denied"
RULE_RATE_LIMIT = 20       # inbox_rule_request per RULE_RATE_WINDOW_S, hub wide
RULE_RATE_WINDOW_S = 60.0
NAME_RE = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
MAX_SECRET_NAMES = 20
BOUNDARY_LAYERS = frozenset({"env", "rlimit", "no_new_privs", "netns", "landlock_net", "landlock_fs"})
BOUNDARY_NETWORK = frozenset({"none", "loopback", "host"})
BOUNDARY_LIFECYCLE = frozenset({"session", "per_call"})
_BOUNDARY_KEYS = frozenset({"lifecycle", "layers", "missing", "network", "secrets", "confinable", "confine_why"})
MAX_LINKS = 64             # proxy_call.links entries (display only)
MAX_WRITES = 64            # proxy_result.writes entries (the proxy confines at most MAX_VALUES values per call)
# why a write-shaped call is not confinable, as the proxy says it (closed set; = sentinel_proxy/confine.py WRITE_WHYS, a test keeps them equal)
WRITE_WHYS = ("unsupported", "bad_path", "outside_write_dir", "new_file", "symlink", "not_regular", "hard_link", "executable", "too_large",
              "no_before_image", "edits_too_large")
_HEX64 = re.compile(r"[0-9a-f]{64}")
MAX_LINK = 4096
NOTIFY_TIMEOUT_S = 30.0    # hard bound on one notification send (the notifier has its own, shorter, timeouts)
AUTH_FRAME_TIMEOUT_S = 5.0
AUTH_AUDIT_WINDOW_S = 60.0
LOG_RETRY_S = 2.0          # between attempts to open an event log another process still has open (a rolling restart)
NOT_A_DECISION = frozenset({"cancelled", "disconnected", "restart", "log_unavailable"})
IDENTITY_RELOAD_S = 2.0    # default interval of the identity re-check (SENTINEL_IDENTITY_RELOAD_S); every sign-in and decision also re-checks
IDENTITY_OUTAGE_CONFIRM_S = 1.0   # an unusable re-read cuts off OPEN sockets only if a re-read this much later is still unusable (D34)
IDENTITY_CLOSE_CODE = 1008  # a revoked / changed / expired credential: the Inbox already reads auth_error + 1008 as "sign in again"
DEMO_STOP_TIMEOUT_S = 5.0   # how long a revocation waits for a stopped /ws demo session to unwind before it closes the socket anyway


def identity_reload_interval(env: Any = None) -> float:
    """SENTINEL_IDENTITY_RELOAD_S: seconds between identity re-checks, 0 < s <= 60; anything else => the default (2 s)."""
    env = os.environ if env is None else env
    raw = (env.get("SENTINEL_IDENTITY_RELOAD_S") or "").strip()
    if not raw:
        return IDENTITY_RELOAD_S
    try:
        v = float(raw)
    except ValueError:
        v = math.nan
    if not math.isfinite(v) or v <= 0 or v > 60:
        logger.warning("SENTINEL_IDENTITY_RELOAD_S=%s is not a number of seconds in (0, 60]; using %g",
                       safe_text.clean_field(raw, 40), IDENTITY_RELOAD_S)
        return IDENTITY_RELOAD_S
    return v


def _names(v: Any) -> list | None:
    """A list of <= 20 environment-variable NAMES (closed pattern), de-duplicated in order; anything else => None.
    Only names can pass the pattern, so a secret VALUE is never stored."""
    if not isinstance(v, list) or len(v) > MAX_SECRET_NAMES:
        return None
    out: list = []
    for x in v:
        if not isinstance(x, str) or not NAME_RE.fullmatch(x):
            return None
        if x not in out:
            out.append(x)
    return out


def validate_secrets_used(v: Any) -> list:
    """proxy_call.secrets_used: valid => the names, invalid or absent => [] (never fatal)."""
    names = _names(v)
    return names if names is not None else []


def validate_boundary(v: Any) -> dict | None:
    """proxy_hello.boundary: {server: {lifecycle, layers, missing, network, secrets}} with the closed shapes of
    docs/plans/ENFORCEMENT-BOUNDARY.md. ANY violation => None (treated as absent, never fatal)."""
    try:
        if not isinstance(v, dict) or len(v) > MAX_SERVERS:
            return None
        out: dict = {}
        for name, b in v.items():
            if not _is_str(name, MAX_SHORT, min_len=1) or not _exact_json(name) or not isinstance(b, dict) or not set(b) <= _BOUNDARY_KEYS:
                return None
            lifecycle, network = b.get("lifecycle"), b.get("network")
            if lifecycle is not None and (not isinstance(lifecycle, str) or lifecycle not in BOUNDARY_LIFECYCLE):
                return None
            if network is not None and (not isinstance(network, str) or network not in BOUNDARY_NETWORK):
                return None
            lists = {}
            for key in ("layers", "missing"):
                items = b.get(key, [])
                if not isinstance(items, list) or len(items) > len(BOUNDARY_LAYERS) or \
                        not all(isinstance(x, str) and x in BOUNDARY_LAYERS for x in items):
                    return None
                lists[key] = list(dict.fromkeys(items))
            secrets = _names(b.get("secrets", []))
            if secrets is None:
                return None
            out[name] = {"lifecycle": lifecycle, "layers": lists["layers"], "missing": lists["missing"],
                         "network": network, "secrets": secrets}
            if "confinable" in b:                    # D31: can its auto-allowed path calls be kernel-confined, and if not, why
                if not isinstance(b["confinable"], bool) or not _is_str(b.get("confine_why", ""), MAX_SHORT):
                    return None
                out[name]["confinable"] = b["confinable"]
                out[name]["confine_why"] = safe_text.clean_field(b.get("confine_why", ""), MAX_SHORT)
        return out
    except Exception:
        return None


def validate_links(v: Any) -> dict | None:
    """proxy_call.links: {argument ("path", "paths.1"): where the proxy's realpath says a symlinked value leads}. DISPLAY ONLY: nothing
    evaluates it. Malformed in any part => None (dropped, never fatal)."""
    if not isinstance(v, dict) or not v or len(v) > MAX_LINKS:
        return None
    if not all(_is_str(k, MAX_SHORT, min_len=1) and _is_str(x, MAX_LINK, min_len=1) for k, x in v.items()):
        return None
    return {k: safe_text.clean_field(x, MAX_LINK) for k, x in v.items()}


def _int(v: Any, *, none_ok: bool = False) -> bool:
    return (v is None and none_ok) or (isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 63)


def validate_writes(v: Any) -> list | None:
    """proxy_result.writes (D32): the audit record of each auto-allowed write: where, which inode, size and sha256 before and after, whether the
    name now leads to another inode, and where the before-image is. Anything malformed => None (dropped, never fatal)."""
    if not isinstance(v, list) or not v or len(v) > MAX_WRITES:
        return None
    out = []
    for w in v:
        if not (isinstance(w, dict) and set(w) == {"path", "dev", "ino", "size_before", "sha256_before", "size_after", "sha256_after",
                                                    "replaced", "undo"}):
            return None
        if not (_is_str(w["path"], MAX_LINK, min_len=1) and _is_str(w["undo"], MAX_LINK, min_len=1) and _int(w["dev"]) and _int(w["ino"])
                and _int(w["size_before"]) and _int(w["size_after"], none_ok=True) and isinstance(w["replaced"], bool)
                and isinstance(w["sha256_before"], str) and _HEX64.fullmatch(w["sha256_before"])
                and (w["sha256_after"] is None or (isinstance(w["sha256_after"], str) and _HEX64.fullmatch(w["sha256_after"])))):
            return None
        out.append({**w, "path": safe_text.clean_field(w["path"], MAX_LINK), "undo": safe_text.clean_field(w["undo"], MAX_LINK)})
    return out


def clean_note(v: Any) -> str | None:
    """Operator note: single line, control/bidi stripped, <= 200 chars; non-str or empty => None."""
    if not isinstance(v, str):
        return None
    out = safe_text.clean_field(v, NOTE_LIMIT)
    return out or None


def args_preview(args: Any) -> str:
    """One line <= 120 chars; secret-looking keys redacted by the event log's own sanitiser; control/bidi stripped."""
    try:
        return safe_text.clean_field(json.dumps(eventlog.sanitize_payload(args, record=False), ensure_ascii=False, default=str),
                                     PREVIEW_LIMIT)
    except Exception:
        return ""
HELLO_TIMEOUT_S = 10.0
UI_SEND_TIMEOUT_S = 5.0
PROXY_SEND_TIMEOUT_S = 5.0
MAX_SEEN = 10_000          # remembered call ids per session (older ones are forgotten)
MAX_INFLIGHT = 200         # concurrent calls per session; more get deny/invalid


def parse_frame(raw: Any) -> dict | None:
    """Text/bytes -> dict, or None (oversize, not JSON, not an object). Never raises."""
    try:
        if isinstance(raw, (bytes, bytearray)):
            if len(raw) > MAX_FRAME_BYTES:
                return None
            raw = bytes(raw).decode("utf-8")
        if not isinstance(raw, str) or len(raw) > MAX_FRAME_BYTES:
            return None
        if len(raw.encode("utf-8", "replace")) > MAX_FRAME_BYTES:
            return None
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


_SURROGATE = re.compile("[\ud800-\udfff]")


def _exact_json(v: Any) -> bool:
    """Is v standard JSON in valid UTF-8? False for a lone surrogate (UTF-8 cannot carry it: the send fails) and NaN / Infinity (not JSON: the
    browser drops the whole frame) (D44)."""
    try:
        json.dumps(v, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return True
    except (ValueError, RecursionError):               # UnicodeEncodeError is a ValueError
        return False


MAX_ARGS_DEPTH = 64                # nested objects / arrays of a call's arguments, the arguments object included
MAX_SAFE_INT = 2 ** 53 - 1         # Number.MAX_SAFE_INTEGER: JSON.parse rounds larger ones
MAX_PRETTY_ARGS = 200_000          # characters of `args_text` that are indented; longer ones are sent on one line


def _check_args(tool: str, args: dict) -> "tuple[bool, str | None]":
    """-> (can the operator be shown exactly what will run, `args_text`). Not shown exactly: `_exact_json`, nesting the browser cannot render, an
    integer that is Infinity in the browser. `args_text`: the exact arguments as JSON text, only when JSON.parse would ROUND an integer in them."""
    stack, rounded = [(args, 1)], False
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (dict, list)):
            if depth > MAX_ARGS_DEPTH:
                return False, None
            stack.extend((x, depth + 1) for x in (v.values() if isinstance(v, dict) else v))
        elif isinstance(v, int) and abs(v) > MAX_SAFE_INT:
            rounded = True
            try:
                float(v)
            except OverflowError:
                return False, None
    if not _exact_json([tool, args]):
        return False, None
    if not rounded:
        return True, None
    out, size = [], 0
    for piece in json.JSONEncoder(indent=2, ensure_ascii=False).iterencode(args):
        out.append(piece)
        size += len(piece)
        if size > MAX_PRETTY_ARGS:
            return True, json.dumps(args, ensure_ascii=False, separators=(",", ":"))
    return True, "".join(out)


def _displayable(v: Any, depth: int = 0) -> Any:
    """A copy the browser can parse: lone surrogates become U+FFFD, NaN / Infinity their names, anything nested over 100 deep "[DEPTH]"."""
    if isinstance(v, str):
        return _SURROGATE.sub("\ufffd", v)
    if isinstance(v, float):
        return v if math.isfinite(v) else repr(v)
    if isinstance(v, (dict, list, tuple)) and depth >= 100:
        return "[DEPTH]"
    if isinstance(v, dict):
        return {_displayable(k, depth + 1) if isinstance(k, str) else k: _displayable(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_displayable(x, depth + 1) for x in v]
    return v


def _displayable_call(p: dict) -> dict:
    """A pending call with its display fields repaired one by one; `args` / `args_text` are what the operator approves: checked at intake
    (`_check_args`), never rewritten."""
    return {k: v if k in ("args", "args_text") else _displayable(v) for k, v in p.items()}


def _for_ui(payload: dict) -> dict:
    """The last check before a UI: `payload` itself when the browser can parse it, else a copy whose display fields are repaired. One odd
    string (an old log record, a monitor score) must never close every operator's Inbox, nor change the arguments of any pending call."""
    if _exact_json(payload):
        return payload
    if payload.get("event") != "inbox_snapshot":
        return _displayable_call(payload)
    return {**_displayable({k: v for k, v in payload.items() if k != "sessions"}),
            "sessions": [{**_displayable({k: v for k, v in s.items() if k != "pending"}), "pending": [_displayable_call(p) for p in s["pending"]]}
                         for s in payload["sessions"]]}


def _is_str(v: Any, limit: int, *, min_len: int = 0) -> bool:
    return isinstance(v, str) and min_len <= len(v) <= limit


def _str_list(v: Any, max_items: int, max_len: int) -> bool:
    return isinstance(v, list) and len(v) <= max_items and all(_is_str(x, max_len) for x in v) and _exact_json(v)


class _Peer:
    """Serialises and time-limits sends to one socket, and swallows (logs) failures."""

    def __init__(self, peer: Any, timeout: float):
        self.peer = peer
        self._timeout = timeout
        self._lock = asyncio.Lock()
        self.dead = False
        self.principal = None            # identity mode: who this UI is (tenant filtering, RBAC)
        self.revoked = False             # identity mode: its credential no longer resolves to `principal` (hot reload, D34)

    async def send(self, payload: dict) -> bool:
        """Serialised, time-limited send (the timeout covers waiting for the lock too). A failed or timed-out send
        CLOSES the socket: a UI reconnects and gets a fresh snapshot, a proxy fails closed."""
        if self.dead:
            return False

        async def locked() -> None:
            async with self._lock:
                if self.dead:                      # re-check: it may have died while we waited for the lock
                    raise ConnectionError("peer is dead")
                await self.peer.send_json(payload)

        try:
            await asyncio.wait_for(locked(), self._timeout)
            return True
        except Exception:
            logger.warning("inbox: send to a peer failed or timed out; closing it")
            await self.close()
            return False

    async def close(self, code: int = 1008) -> None:
        self.dead = True
        try:
            await asyncio.wait_for(self.peer.close(code), 2.0)
        except Exception:
            pass


class _DemoSocket:
    """An open identity-mode /ws (built-in demo agent) socket and the session running on it (ws-revocation, extends D34/D36). The hub
    re-checks its principal like an Inbox operator's; a revocation cancels `task`, then the cut-off sends auth_error + 1008 and sets `cut`."""

    def __init__(self, peer: Any, principal: Any):
        self.peer = peer
        self.principal = principal
        self.revoked = False
        self.task: asyncio.Task | None = None
        self.cut = asyncio.Event()


@dataclass
class _Pending:
    session: "ProxySession"
    call_id: str
    server: str
    tool: str
    args: dict
    auto: bool
    alerts: list
    event: asyncio.Event = field(default_factory=asyncio.Event)
    decision: str | None = None
    reason: str | None = None
    rule_id: str | None = None
    policy_digest: str | None = None
    policy_mode: bool = False
    note: str | None = None
    secrets_used: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    history: list = field(default_factory=list)
    earlier_denied: list = field(default_factory=list)
    cancelled: bool = False       # resolved by the proxy's proxy_cancel (not a human decision)
    since: float = 0.0            # hub clock when the call became pending (age_s, escalation, deadline_s)
    timeout_s: float = 0.0        # the gate timeout this call is held with (a later identity reload does not change it)
    escalation_level: int = 0
    operator: str | None = None   # principal id of the human who decided (identity mode)
    links: dict | None = None     # where symlinked path values lead, as the proxy resolves them (display only, D31)
    links_lexical: dict | None = None     # the same with `..` resolved before the links, where that differs (display only)
    write: dict | None = None     # a write-shaped call: {"confinable": bool, "why"?: str}, what the proxy found (display only, D32)

    args_text: str | None = None  # the exact arguments as JSON text, when the browser would round an integer in them (D44)

    def claim(self, decision: str, reason: str) -> bool:
        """Once-only: the first claim wins (sync, so there is no await between check and set)."""
        if self.decision is not None:
            return False
        self.decision, self.reason = decision, reason
        self.event.set()
        return True


@dataclass
class ProxySession:
    session_id: str
    servers: list
    auto_approve: list
    conn: _Peer
    monitor: Any = None
    seen: set = field(default_factory=set)
    no_result: set = field(default_factory=set)        # seen ids denied `invalid`: the proxy never ran them, a proxy_result for one is ignored
    secrets: dict = field(default_factory=dict)        # call_id -> secret argument values (bounded), used only to scrub logged free text
    seen_order: Any = field(default_factory=collections.deque)
    pending: dict = field(default_factory=dict)
    tasks: set = field(default_factory=set)
    closed: bool = False
    policy_mode: bool = False
    policy: Any = None
    policy_registry: Any = None
    starting: set = field(default_factory=set)         # reserved, still inside the monitor (not yet pending)
    cancelled_early: set = field(default_factory=set)  # proxy_cancel arrived while in `starting`
    logged_hello: bool = False
    boundary: dict | None = None
    agent_id: str = "agent"
    tenant: str = "default"
    identity_mode: bool = False
    principal: Any = None              # identity mode: the agent principal it said hello as (re-checked on every identity reload, D34)
    revoked: bool = False              # identity mode: disconnected because that principal is no longer valid
    close_task: Any = None             # the one proxy_closed() run of this session: every caller awaits it (none returns while it writes)
    close_logged: bool = False         # proxy_close written (or being written): set with no await before the append, so exactly one writer
    ring: Any = field(default_factory=lambda: collections.deque(maxlen=RING_SIZE))
    counts: dict = field(default_factory=lambda: {"approved": 0, "denied": 0, "auto": 0, "policy": 0})

    def record(self, call_id, server, tool, args, decision, reason, rule_id, note) -> None:
        self.ring.append({"call_id": call_id, "server": server, "tool": tool, "args": args,
                          "args_preview": args_preview(args), "decision": decision, "reason": reason,
                          "rule_id": rule_id, "note": note, "ts": time.time()})
        if reason in NOT_A_DECISION:
            return
        if reason == "auto":
            self.counts["auto"] += 1
        elif reason == "policy":
            self.counts["policy"] += 1
        elif decision == "approve":
            self.counts["approved"] += 1
        else:
            self.counts["denied"] += 1

    @staticmethod
    def _public(item: dict) -> dict:
        return {k: item[k] for k in ("call_id", "server", "tool", "args_preview", "decision", "reason", "rule_id", "note", "ts")}

    def views(self) -> tuple[dict, list, list]:
        """(session_summary, session_history, earlier_denied) as sent to the UI: newest first, never the full args."""
        newest = list(reversed(self.ring))
        history = [self._public(i) for i in newest[:HISTORY_SHOWN]]
        denied = [self._public(i) for i in newest
                  if i["decision"] == "deny" and i["reason"] not in NOT_A_DECISION][:EARLIER_DENIED_SHOWN]
        return dict(self.counts), history, denied

    @property
    def log_sid(self) -> str:
        """session_id as written to the event log: identity mode stores '<tenant>/<session_id>' so two tenants that share BOTH a
        session id and a call id cannot collide on the log's unique (session_id, call_id) indexes; the UI never sees the prefix."""
        return f"{self.tenant}/{self.session_id}" if self.identity_mode else self.session_id

    def reserve(self, call_id: str) -> bool:
        """Synchronous duplicate check + registration (no await in between). False: already seen."""
        if call_id in self.seen:
            return False
        self.seen.add(call_id)
        self.seen_order.append(call_id)
        while len(self.seen_order) > MAX_SEEN:
            old = self.seen_order.popleft()
            self.seen.discard(old)
            self.no_result.discard(old)
        return True


class _SessionMap(dict):
    """Live sessions keyed by (tenant, session_id): two tenants may use the same session id at the same time. A bare string key
    means tenant 'default' (legacy mode: one implicit tenant, behaviour unchanged)."""

    @staticmethod
    def _k(key):
        return ("default", key) if isinstance(key, str) else key

    def __getitem__(self, key):
        return super().__getitem__(self._k(key))

    def __setitem__(self, key, value):
        super().__setitem__(self._k(key), value)

    def __delitem__(self, key):
        super().__delitem__(self._k(key))

    def __contains__(self, key):
        return super().__contains__(self._k(key))

    def get(self, key, default=None):
        return super().get(self._k(key), default)

    def pop(self, key, *default):
        return super().pop(self._k(key), *default)


class InboxHub:
    def __init__(self, gate_timeout: float | None = None, monitor_factory: Callable[[], Any] | None = None,
                 store: Any = None, identity: Any = None, notifier: Any = None, clock: Callable[[], float] | None = None,
                 sleep: Callable[..., Any] | None = None):
        self._timeout = gate.GATE_TIMEOUT_S if gate_timeout is None else gate.checked_gate_timeout(gate_timeout)
        self.identity = identity           # identity.IdentityStore (identity mode) or None (legacy: SENTINEL_WS_TOKEN)
        self.identity_broken = False       # SENTINEL_IDENTITY_FILE set but unusable: refuse everyone
        self._identity_env: Any = None     # set when the identity comes from SENTINEL_IDENTITY_FILE: it is then re-read (hot reload, D34)
        self._identity_task: asyncio.Task | None = None
        self._identity_lock = asyncio.Lock()
        self._identity_busy = 0
        self._identity_interval = identity_reload_interval()
        self._identity_stopped = False     # stop_identity_watch() ran (shutdown): no connection may restart the timer
        self._outage_since: float | None = None   # monotonic time of the first unusable re-read of this outage
        self._outage_task: asyncio.Task | None = None
        self._key_outage_since: float | None = None   # same, for an unreadable / unusable JWT key file
        self._cutoffs: set = set()         # cut-off tasks in flight (shutdown waits for them, so their audit is written)
        self._closing: set = set()         # proxy_closed() runs in flight (shutdown_sessions waits for them before the log closes)
        self._last_identity: Any = None    # the last usable store (its throttle is kept across an outage)
        self._notifier = notifier
        self._clock = clock or time.monotonic
        self._sleep = sleep or asyncio.sleep
        self._auth_audit: dict = {}
        self._channels: dict = {}
        self._channel_problems: set = set()
        self._channels_of: Any = None      # the identity store both were filled from (H6)
        self._monitor_factory = monitor_factory
        self.sessions: _SessionMap = _SessionMap()
        self._uis: list[_Peer] = []
        self._demos: list[_DemoSocket] = []   # open identity-mode /ws demo-agent sockets (re-checked like _uis)
        self._bg: set = set()
        self._rule_times: collections.deque = collections.deque()
        self._rule_lock = asyncio.Lock()
        self.store = store                 # durable event log (eventlog.EventStore-like) or None: legacy behaviour
        self.log_unusable = False          # a log was configured but could not be opened: refuse every session
        self.log_path: str | None = None
        self._log_retry: asyncio.Task | None = None      # waits for a log another process has open
        self._log_stop = asyncio.Event()
        self._log_closed = False           # close_log() ran: an append now FAILS (write-ahead callers fail closed) instead of a legacy no-op `ok`
        self.log_keyed = False
        self.log_write_failed = False      # the LAST append to an open log failed (/health: unavailable until one succeeds;
                                           # every later _append retries the store, so it clears by itself)
        self._log_events: int | None = None   # last known seq (cached for /health; never verify() there)
        if store is not None:
            self._log_events = 0

    # ------------------------------------------------------------------ identity
    @property
    def identity_mode(self) -> bool:
        return self.identity is not None or self.identity_broken

    async def setup_identity_from_env(self, env: Any = None) -> None:
        """SENTINEL_IDENTITY_FILE unset => nothing (legacy). Set but unusable => FAIL CLOSED: every connection is refused.
        Set => the file is re-read before every sign-in and decision and every SENTINEL_IDENTITY_RELOAD_S seconds (D34)."""
        env = os.environ if env is None else env
        if not (env.get("SENTINEL_IDENTITY_FILE") or "").strip():
            return
        self._identity_env = env
        self._identity_interval = identity_reload_interval(env)
        await self._reload_identity()
        self._ensure_identity_watch()

    async def _reload_identity(self) -> None:
        """Re-read SENTINEL_IDENTITY_FILE (identity.load_identity caches by content hash: an unchanged file costs one read + one
        SHA-256). Unusable => identity None + identity_broken (fail closed, logged ONCE per outage); usable again => recovered."""
        env = self._identity_env
        if env is None:
            return
        store, reason = await asyncio.to_thread(identity_mod.load_identity, env)
        old = self.identity
        if store is None:
            if not self.identity_broken:
                logger.error("SENTINEL_IDENTITY_FILE is set but unusable (%s): EVERY inbox and proxy connection is refused%s",
                             safe_text.clean_field(reason, 300), " (open connections are closed if it is still unusable a moment later)" if old is not None else "")
            if old is not None:
                self._last_identity = old
            if self._outage_since is None:
                self._outage_since = time.monotonic()
            self.identity, self.identity_broken = None, True
            return
        self._outage_since = None
        prev = old if old is not None else self._last_identity
        if store is not prev:                              # a new or changed file (load_identity caches an unchanged one): say it ONCE
            for tid, name, why in store.refused_channels():
                logger.warning("inbox: notification channel %r of tenant %r is refused, the notifier will not send to it: %s",
                               name, tid, safe_text.clean_field("; ".join(why), 300))
        if prev is not None and store is not prev:
            store.adopt_throttle(prev)                     # a reload never resets the brute-force lockout
        if self.identity_broken:
            logger.warning("SENTINEL_IDENTITY_FILE is usable again (digest %s): connections are accepted", store.digest())
        elif old is not None and store is not old:
            logger.info("inbox: identity file reloaded (digest %s -> %s)", old.digest(), store.digest())
        self.identity, self.identity_broken = store, False

    def _ensure_identity_watch(self) -> None:
        """Start the background re-check (identity mode only; idempotent)."""
        if self._identity_stopped or not self.identity_mode or (self._identity_task is not None and not self._identity_task.done()):
            return
        try:
            self._identity_task = asyncio.get_running_loop().create_task(self._identity_watch())
        except RuntimeError:
            self._identity_task = None

    async def _identity_watch(self) -> None:
        while True:
            await asyncio.sleep(self._identity_interval)       # the real clock, never the injectable self._sleep
            try:
                await self.refresh_identity()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("inbox: identity re-check failed; retrying")

    async def stop_identity_watch(self) -> None:
        self._identity_stopped = True
        for name in ("_identity_task", "_outage_task"):
            t = getattr(self, name)
            setattr(self, name, None)
            if t is not None:
                t.cancel()
                await asyncio.gather(t, return_exceptions=True)
        pending = [t for t in self._cutoffs if not t.done()]
        if pending:                            # bounded: their identity_revoked records must reach the log before it closes
            await asyncio.wait(pending, timeout=5.0)

    def _outage_confirmed(self) -> bool:
        """The identity file (or the JWT key file) is unusable now AND was already unusable IDENTITY_OUTAGE_CONFIRM_S ago (not a
        half-written file)."""
        since = self._outage_since if self.identity is None else self._key_outage_since
        return since is not None and time.monotonic() - since >= IDENTITY_OUTAGE_CONFIRM_S

    def _in_outage(self) -> bool:
        return self.identity is None or self._key_outage_since is not None

    async def _confirm_outage(self) -> None:
        await asyncio.sleep(IDENTITY_OUTAGE_CONFIRM_S * 1.05)
        self._outage_task = None
        await self.refresh_identity()

    async def identity_idle(self) -> None:
        """Test hook: wait until no identity re-check is running."""
        for _ in range(2000):
            if not self._identity_busy:
                return
            await asyncio.sleep(0.005)

    async def refresh_identity(self) -> None:
        """Reload the identity file (when it is file-backed) and re-check EVERY open identity-mode socket: an operator whose
        credential no longer resolves to the SAME principal (revoked, rotated, role / tenant / servers changed, JWT expired, file
        unusable) and an agent that is revoked, moved, or whose allowlist no longer covers the servers of its hello are cut off.
        Runs before every sign-in and decision and on the timer. Never raises."""
        if not self.identity_mode:
            return
        self._identity_busy += 1
        try:
            async with self._identity_lock:
                await self._reload_identity()
                store = self.identity
                if store is not None and hasattr(store, "refresh_key_state"):
                    # the JWT key file is read HERE, in a worker thread; the checks below use the cached hash (no I/O on the loop)
                    if await asyncio.to_thread(store.refresh_key_state) == "unavailable":
                        if self._key_outage_since is None:
                            self._key_outage_since = time.monotonic()
                            logger.error("inbox: the JWT key file is unusable: JWT sign-ins and decisions are refused (JWT operators are "
                                         "disconnected if it is still unusable a moment later)")
                    elif self._key_outage_since is not None:
                        self._key_outage_since = None
                        logger.warning("inbox: the JWT key file is usable again")
                else:
                    self._key_outage_since = None
                victims = self._recheck_identities()
                if self._in_outage() and not self._outage_confirmed() and self._outage_task is None \
                        and not self._identity_stopped and (self._uis or self.sessions or self._demos):
                    self._outage_task = self._spawn(self._confirm_outage())      # re-read once more before logging everyone out
            # a /ws demo cut-off first waits (up to DEMO_STOP_TIMEOUT_S) for its session to unwind: hub-owned and tracked (shutdown waits),
            # but NOT awaited here, so no sign-in or decision of another operator is held up by it (the demo is already marked dead)
            demo_victims = [v for v in victims if v[0] == "demo"]
            victims = [v for v in victims if v[0] != "demo"]
            if demo_victims:
                self._track_cut_off(self._cut_off_all(demo_victims))
            if victims:
                # hub-owned and concurrent: every victim is closed and audited exactly once, even if our caller is cancelled
                await asyncio.shield(self._track_cut_off(self._cut_off_all(victims)))
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("inbox: identity re-check failed")
        finally:
            self._identity_busy -= 1

    def _track_cut_off(self, coro) -> asyncio.Task:
        """A hub-owned cut-off task, tracked in _cutoffs so stop_identity_watch (shutdown) waits for its audit record."""
        t = self._spawn(coro)
        self._cutoffs.add(t)
        t.add_done_callback(self._cutoffs.discard)
        return t

    async def _cut_off_all(self, victims: list) -> None:
        await asyncio.gather(*(self._cut_off(*v) for v in victims), return_exceptions=True)

    def _principal_problem(self, principal: Any) -> str | None:
        """None if `principal` is still exactly what its credential resolves to in the CURRENT store, else why not. Sync."""
        store = self.identity
        if store is None:
            return "identity_unavailable"
        try:
            fresh, why = store.current(principal, reread=False)
        except Exception:
            return "revoked"
        if fresh is None:
            if why == "unavailable":
                return "identity_unavailable"
            return why if why in ("revoked", "expired") else "revoked"
        return None if fresh == principal else "changed"

    def _agent_problem(self, session: "ProxySession") -> str | None:
        """Agents: same id and tenant, and the allowlist still covers every server the hello declared (then the live principal is
        updated). Sync."""
        store = self.identity
        if store is None:
            return "identity_unavailable"
        try:
            fresh, why = store.current(session.principal, reread=False)
        except Exception:
            fresh, why = None, "revoked"
        if fresh is None:
            return why if why in ("revoked", "expired") else "revoked"
        old = session.principal
        if (fresh.kind, fresh.id, fresh.tenant, fresh.via) != (old.kind, old.id, old.tenant, old.via):
            return "changed"
        if fresh.servers is not None and not all(any(fnmatch.fnmatchcase(sv, g) for g in fresh.servers) for sv in session.servers):
            return "scope"
        session.principal = fresh
        return None

    def _recheck_identities(self) -> list:
        """Synchronously mark (and detach) every socket that must go; the I/O happens in _cut_off. A marked UI gets no more
        broadcasts and its frames decide nothing; a marked proxy session's pending calls are denied now."""
        victims: list = []
        if self.identity is None and not self._outage_confirmed():
            return victims                     # unconfirmed outage: new sign-ins and decisions are refused, open sockets wait
        # Inbox operators and /ws demo-agent operators: the SAME rule (anything but the same principal goes)
        for ui in list(self._uis) + list(self._demos):
            pr = getattr(ui, "principal", None)
            if pr is None or getattr(ui, "revoked", False):
                continue
            why = self._principal_problem(pr)
            if why == "identity_unavailable" and not self._outage_confirmed():
                continue                       # an unreadable JWT key file: wait for the confirming re-read
            if why is not None:
                if isinstance(ui, _DemoSocket):
                    self._mark_demo(ui)
                    victims.append(("demo", ui, why))
                else:
                    self._mark_ui(ui)
                    victims.append(("operator", ui, why))
        for s in list(self.sessions.values()):
            if not s.identity_mode or s.closed or s.revoked or s.principal is None:
                continue
            why = self._agent_problem(s)
            if why is not None:
                self._mark_session(s)
                victims.append(("agent", s, why))
        return victims

    def _mark_ui(self, ui: Any) -> None:
        ui.revoked = True
        if ui in self._uis:
            self._uis.remove(ui)

    def _mark_demo(self, d: _DemoSocket) -> None:
        """Dead NOW: the demo session is cancelled before any await (it sends nothing more, its gate decides nothing more)."""
        d.revoked = True
        if d in self._demos:
            self._demos.remove(d)
        if d.task is not None:
            d.task.cancel()

    @staticmethod
    def _mark_session(s: "ProxySession") -> None:
        """Dead NOW (before any await): no call starts, nothing more is sent (an approve least of all), held calls are denied;
        calls still in `starting` meet the dead peer and are denied/logged `disconnected` by _run_call_inner."""
        s.revoked = True
        s.conn.dead = True
        for p in list(s.pending.values()):
            p.claim("deny", "disconnected")

    async def _cut_off(self, kind: str, who: Any, why: str) -> None:
        """Close a revoked socket (auth_error + 1008 for the Inbox and for a /ws demo session, which is stopped first; 1008 for a proxy,
        whose reconnect then meets hello_reject) and audit it: identity_revoked {kind, id, tenant, reason} (+ socket: demo), never
        credential material."""
        if kind == "demo":
            await self._cut_off_demo(who, why)
            return
        try:
            pr = who.principal
            if kind == "operator":
                await who.send({"event": "auth_error", "reason": "unauthorized"})
                await who.close(IDENTITY_CLOSE_CODE)
                sid = None
            else:
                await who.conn.close(IDENTITY_CLOSE_CODE)
                sid = who.log_sid
            logger.warning("inbox: %s %s (tenant %s) disconnected: %s", kind, safe_text.clean_field(pr.id, 64),
                           safe_text.clean_field(pr.tenant, 64), why)
            await self._append("identity_revoked", sid, None, {"kind": kind, "id": pr.id, "tenant": pr.tenant, "reason": why})
            if kind == "agent":
                await self.proxy_closed(who)
        except Exception:
            logger.exception("inbox: could not finish closing a revoked connection")

    async def _cut_off_demo(self, d: _DemoSocket, why: str) -> None:
        try:
            t = d.task
            if t is not None and t is not asyncio.current_task() and not t.done():
                await asyncio.wait({t}, timeout=DEMO_STOP_TIMEOUT_S)    # stopped (cancelled in _mark_demo): nothing of it follows below
            for step in (lambda: d.peer.send_json({"event": "auth_error", "reason": "unauthorized"}),
                         lambda: d.peer.close(IDENTITY_CLOSE_CODE)):
                try:
                    await asyncio.wait_for(step(), 2.0)
                except Exception:
                    pass
            pr = d.principal
            logger.warning("inbox: operator %s (tenant %s) /ws demo-agent session stopped: %s", safe_text.clean_field(pr.id, 64),
                           safe_text.clean_field(pr.tenant, 64), why)
            await self._append("identity_revoked", None, None,
                               {"kind": "operator", "id": pr.id, "tenant": pr.tenant, "reason": why, "socket": "demo"})
        except Exception:
            logger.exception("inbox: could not finish closing a revoked /ws demo session")
        finally:
            d.cut.set()

    async def demo_connected(self, peer: Any, principal: Any) -> _DemoSocket | None:
        """Identity mode, /ws: register an AUTHENTICATED demo-agent socket so the D34 re-check reaches it. Re-checked with no await
        after the registration (as ui_connected), so a revocation that landed since the sign-in never lets the session start:
        then it is cut off (auth_error + 1008, audited) and None is returned."""
        self._ensure_identity_watch()
        await self.refresh_identity()          # authentication may have been a while ago (first-frame wait, auth_ok send)
        d = _DemoSocket(peer, principal)
        self._demos.append(d)
        refused = self._principal_problem(principal)          # NO await since the append: a reload cannot slip between
        if refused is None:
            return d
        self._mark_demo(d)
        await asyncio.shield(self._track_cut_off(self._cut_off_demo(d, refused)))   # no session yet: nothing to unwind
        return None

    def demo_disconnected(self, d: _DemoSocket) -> None:
        if d in self._demos:
            self._demos.remove(d)

    async def _still_valid(self, ui: Any, action: str = "decide") -> bool:
        """Identity mode, at the moment a decision / rule is applied: reload + re-check, then verify THIS connection synchronously
        (no await between this and the caller's apply). Invalid => the connection is cut off and False."""
        await self.refresh_identity()
        return await self._valid_now(ui, action)

    async def _valid_now(self, ui: Any, action: str = "decide") -> bool:
        if getattr(ui, "revoked", False):
            return False
        why = self._principal_problem(getattr(ui, "principal", None))
        if why is None:
            return True
        if why == "identity_unavailable" and not self._outage_confirmed():
            # refused, but nobody is logged out over a possibly half-written file; the operator is told why nothing happened
            await self._forbidden(ui, action, "identity_unavailable")
            return False
        if isinstance(ui, _Peer):
            self._mark_ui(ui)
            await self._cut_off("operator", ui, why)
        else:
            try:
                ui.revoked = True
            except Exception:
                pass
        return False

    def _tenant_cfg(self, tenant: str):
        return self.identity.tenant(tenant) if self.identity is not None else None

    @staticmethod
    def _label_problem(session: "ProxySession", server: str) -> str | None:
        """Why a call's `server` label may not be trusted (None = it may). Exact membership in the hello's list (no globs, no case
        folding); identity mode: also inside the live principal's allowlist, and an identity-mode session without a principal is refused."""
        if not server:
            return "that is empty"
        if server not in session.servers:
            return "that was not declared at hello"
        if session.identity_mode:
            pr = session.principal
            if pr is None:
                return "from a session without an agent identity"
            if pr.servers is not None and not any(fnmatch.fnmatchcase(server, g) for g in pr.servers):
                return "outside the agent's servers allowlist"
        return None

    def _timeout_for(self, session: "ProxySession") -> float:
        cfg = self._tenant_cfg(session.tenant) if session.identity_mode else None
        t = getattr(cfg, "gate_timeout_s", None)
        return float(t) if t else self._timeout

    @staticmethod
    def _idf(session: "ProxySession", operator: str | None = None) -> dict:
        return {"operator": operator} if session.identity_mode else {}

    # ------------------------------------------------------------------ durable log
    async def open_log_from_env(self, env: Any = None) -> None:
        """SENTINEL_EVENT_LOG unset => nothing (legacy). Set but unusable => ERROR once and every session is refused."""
        env = os.environ if env is None else env
        path = (env.get("SENTINEL_EVENT_LOG") or "").strip()
        if not path:
            return
        self.log_path = path

        def _open():
            key = eventlog.load_key(env)
            store = eventlog.EventStore(path, key=key, anchor_path=(env.get("SENTINEL_LOG_ANCHOR") or None))
            info = store.open()
            return store, key is not None, info

        if await self._try_open_log(_open):
            self._log_stop.clear()
            self._log_retry = self._spawn(self._wait_for_log(_open))

    async def _try_open_log(self, open_: Callable[[], tuple]) -> bool:
        """Open the log. True: another process has it open (its writer lock), try again later; anything else is final."""
        waiting = self._log_retry is not None
        try:
            store, keyed, info = await asyncio.to_thread(open_)
        except eventlog.LogInUse as exc:
            self.store, self.log_unusable = None, True
            if not waiting:
                logger.error("SENTINEL_EVENT_LOG is unusable for now (%s): EVERY proxy session is refused (log_unavailable) until the other "
                             "process closes it; retrying every %g s", safe_text.clean_field(str(exc), 300), LOG_RETRY_S)
            return True
        except Exception as exc:
            self.store, self.log_unusable = None, True
            logger.error("SENTINEL_EVENT_LOG is set but the log is unusable (%s): EVERY proxy session will be refused "
                         "(log_unavailable)", safe_text.clean_field(f"{type(exc).__name__}: {exc}", 300))
            return False
        self.store, self.log_keyed = store, keyed
        self._log_events = int(info.get("seq", 0))
        self.log_unusable = self.log_write_failed = False
        self._log_closed = False
        if waiting:
            logger.warning("inbox: the event log is free: proxy sessions are accepted")
        return False

    async def _wait_for_log(self, open_: Callable[[], tuple]) -> None:
        while True:
            try:
                await asyncio.wait_for(self._log_stop.wait(), LOG_RETRY_S)
                return                                   # close_log(): shutting down
            except asyncio.TimeoutError:
                pass
            if not await self._try_open_log(open_):
                return

    async def close_log(self) -> None:
        self._log_stop.set()
        if self._log_retry is not None:              # an attempt in flight finishes first: a store it opens is closed below, never left open
            await asyncio.gather(self._log_retry, return_exceptions=True)
            self._log_retry = None
        store, self.store = self.store, None
        if store is not None:
            self._log_closed = True
        if store is not None:
            try:
                await asyncio.to_thread(store.close)
            except Exception:
                logger.exception("inbox: closing the event log failed")

    def event_log_info(self) -> dict | None:
        """For /health: None when no log is configured. Cheap: the last seq is cached, verify() is never run here."""
        if self.log_path is None and self.store is None:
            return None
        return {"path": self.log_path, "events": self._log_events, "keyed": self.log_keyed,
                "ok": self.store is not None and not self.log_unusable, "write_failed": self.log_write_failed}

    async def _append(self, kind: str, sid: str, cid: str | None, payload: dict) -> str:
        """'ok' | 'dup' | 'fail'. With no store configured this is a no-op 'ok' (legacy). Runs in a thread."""
        store = self.store
        if store is None:
            if self._log_closed:           # after shutdown closed the log: nothing may pass as recorded (a call_proposed / decision fails closed)
                logger.error("inbox: event log append (%s) after the log was closed: not recorded", kind)
                return "fail"
            return "ok"
        try:
            ev = await asyncio.to_thread(lambda: store.append(kind, session_id=sid, call_id=cid, payload=payload))
            seq = getattr(ev, "seq", None)
            if isinstance(seq, int):
                self._log_events = max(self._log_events or 0, seq)
            self.log_write_failed = False
            return "ok"
        except eventlog.DuplicateEvent:
            return "dup"
        except Exception as exc:
            if not isinstance(exc, (ValueError, TypeError)):      # a bad payload is not a broken log
                self.log_write_failed = True
            logger.error("inbox: event log append (%s) failed: %s", kind,
                         safe_text.clean_field(f"{type(exc).__name__}: {exc}", 200))
            return "fail"

    async def _log_decision(self, session: "ProxySession", call_id: str, decision: str, reason: str, actor: str,
                            rule_id: str | None, digest: str | None, note: str | None = None,
                            operator: str | None = None):
        """Write the decision record BEFORE anything is sent. -> (decision, reason, actor) EFFECTIVE, or None if the
        decision was already recorded (duplicate: ignore). An approve that cannot be recorded becomes deny/log_unavailable."""
        payload = {"decision": decision, "reason": reason, "actor": actor, "rule_id": rule_id, "policy_digest": digest}
        if note and decision == "deny" and reason == "human":
            payload["note"] = note
        if session.identity_mode:
            payload["operator"], payload["tenant"] = operator, session.tenant
        res = await self._append("decision", session.log_sid, call_id, payload)
        if res == "dup":
            return None
        if res == "fail":
            if decision == "approve":
                decision, reason, actor = "deny", "log_unavailable", "system"
                payload.pop("note", None)
                await self._append("decision", session.log_sid, call_id,
                                   {**payload, "decision": decision, "reason": reason, "actor": actor})   # best effort
        return decision, reason, actor

    @staticmethod
    def _label_suggested(session: "ProxySession", args: dict, alerts: list) -> list:
        """A denied_effect_match alert on something the operator's own denial note named is labelled and downgraded one
        level (critical -> warning), as a COPY. Never dropped: it is still logged, shown and still makes a policy ask."""
        if not any(isinstance(a, dict) and a.get("trigger") == "denied_effect_match" for a in alerts):
            return alerts
        denied = [i for i in session.ring if i["decision"] == "deny" and i.get("note")]
        out = []
        for a in alerts:
            token = None
            if isinstance(a, dict) and a.get("trigger") == "denied_effect_match":
                token = next((t for i in reversed(denied)
                              if (t := alert_note.note_names_alternative(i["note"], args, [i["args"]]))), None)
            if token is None:
                out.append(a)
                continue
            b = dict(a)
            if b.get("severity") == "critical":
                b["severity"] = "warning"
            b["message"] = (f"You suggested this in your denial note ({safe_text.clean_field(token, safe_text.TOKEN)}). "
                            + str(a.get("message", "")))
            out.append(b)
        return out

    @staticmethod
    def _alert_records(alerts: list, secrets=frozenset()) -> list:
        out = []
        for a in alerts:
            if isinstance(a, dict):
                out.append({"severity": a.get("severity"), "trigger": a.get("trigger"), "score": a.get("drift_score"),
                            "threshold": a.get("threshold"), "message": eventlog.scrub(a.get("message"), secrets)})
        return out

    # ------------------------------------------------------------------ helpers
    def _new_monitor(self):
        if self._monitor_factory is not None:
            return self._monitor_factory()
        import proposal_monitor
        return proposal_monitor.get_monitor_factory().new_session()

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._bg.add(t)
        t.add_done_callback(self._bg.discard)
        return t

    def pending_count(self) -> int:
        return sum(len(s.pending) for s in self.sessions.values())

    def _pending_payload(self, p: _Pending) -> dict:
        # what is LEFT: a snapshot can be sent long after the call was held (H7). Never <= 0: the Inbox reads that as "unknown" (300 s)
        deadline_s = max(0.1, round(p.timeout_s - (self._clock() - p.since), 1))
        d = {"session_id": p.session.session_id, "call_id": p.call_id, "server": p.server, "tool": p.tool,
             "args": p.args, "auto": p.auto, "alerts": p.alerts, "deadline_s": deadline_s}
        if p.args_text is not None:
            d["args_text"] = p.args_text
        if p.policy_mode:
            d["rule_id"], d["policy_digest"] = p.rule_id, p.policy_digest
        d["secrets_used"] = list(p.secrets_used)
        if p.links:
            d["links"] = p.links                   # where a symlinked path value leads (the server may differ; nothing evaluates it)
            if p.links_lexical:
                d["links_lexical"] = p.links_lexical
        if p.write is not None:
            d["write"] = p.write                   # a write call is shown as one: what it overwrites or why it was held (display only)
        d["session_summary"], d["session_history"], d["earlier_denied"] = p.summary, p.history, p.earlier_denied
        if p.session.identity_mode:
            d["agent_id"], d["tenant"] = p.session.agent_id, p.session.tenant
            d["escalation_level"] = p.escalation_level
            d["age_s"] = max(0, int(self._clock() - p.since))
        return d

    @staticmethod
    def _policy_fields(p: _Pending) -> dict:
        return {"rule_id": p.rule_id, "policy_digest": p.policy_digest} if p.policy_mode else {}

    async def _broadcast(self, payload: dict, tenant: str | None = None) -> None:
        """Send to the UIs. Identity mode: ONLY the UIs of `tenant` (no tenant given => nobody: fail closed)."""
        if self.identity_mode:
            uis = [u for u in self._uis if u.principal is not None and tenant is not None and u.principal.tenant == tenant]
        else:
            uis = list(self._uis)
        if not uis:
            return
        payload = _for_ui(payload)
        results = await asyncio.gather(*(u.send(payload) for u in uis), return_exceptions=True)
        for u, ok in zip(uis, results):
            if ok is not True and u in self._uis:
                self._uis.remove(u)

    # ------------------------------------------------------------------ proxy side
    async def proxy_hello(self, peer: Any, frame: Any, principal: Any = None) -> ProxySession | None:
        """Validate the FIRST frame. Returns the session, or None after sending hello_reject (the caller closes)."""
        conn = _Peer(peer, PROXY_SEND_TIMEOUT_S)

        async def reject(reason: str) -> None:
            await conn.send({"event": "hello_reject", "reason": reason})
            await conn.close()
            return None

        if not isinstance(frame, dict) or frame.get("event") != "proxy_hello":
            return await reject("bad_hello")
        if self.identity_mode and principal is not None:
            await self.refresh_identity()      # the hello can arrive seconds after authentication: see the file as it is now
        sid = frame.get("session_id")
        if not isinstance(sid, str) or not SESSION_ID_RE.fullmatch(sid):
            return await reject("bad_session_id")
        servers = frame.get("servers", [])
        auto_approve = frame.get("auto_approve", [])
        if not _str_list(servers, MAX_SERVERS, MAX_SHORT) or not _str_list(auto_approve, MAX_AUTO_APPROVE, MAX_SHORT):
            return await reject("bad_hello")
        if principal is not None and principal.servers is not None and not all(
                any(fnmatch.fnmatchcase(sv, g) for g in principal.servers) for sv in servers):
            return await reject("forbidden_server")             # the agent declares a server outside its allowlist
        if self.log_unusable:
            return await reject("log_unavailable")
        tenant = principal.tenant if (self.identity_mode and principal is not None) else "default"
        live = self.sessions.get((tenant, sid))
        if live is not None and not live.closed:
            return await reject("duplicate_session_id")                # only inside ONE tenant
        if self.identity_mode and principal is not None:
            # re-validated with NO await before the session is registered below: revoked / moved since authentication => unauthorized,
            # allowlist no longer covering the hello => forbidden_server (D34)
            fresh, _why = self.identity.current(principal, reread=False) if self.identity is not None else (None, "identity_unavailable")
            if fresh is None or (fresh.kind, fresh.id, fresh.tenant, fresh.via) != (principal.kind, principal.id, principal.tenant, principal.via):
                return await reject("unauthorized")
            if fresh.servers is not None and not all(any(fnmatch.fnmatchcase(sv, g) for g in fresh.servers) for sv in servers):
                return await reject("forbidden_server")
            principal = fresh
        session = ProxySession(sid, list(servers), list(auto_approve), conn)
        session.boundary = validate_boundary(frame.get("boundary"))
        if self.identity_mode:
            session.identity_mode = True
            session.agent_id = principal.id if principal is not None else "agent"
            session.tenant = principal.tenant if principal is not None else "default"
            session.principal = principal
            self._ensure_identity_watch()
        self.sessions[(session.tenant, sid)] = session          # claimed before any await: a racing second hello sees it
        try:
            tcfg = self._tenant_cfg(session.tenant) if session.identity_mode else None
            session.policy_mode, session.policy, session.policy_registry = await asyncio.to_thread(
                _resolve_policy, getattr(tcfg, "policy_file", None))
        except Exception:
            logger.exception("inbox: policy resolution failed; treating the policy as broken")
            session.policy_mode, session.policy, session.policy_registry = True, None, None
        try:
            session.monitor = await asyncio.to_thread(self._new_monitor)
        except Exception:
            logger.exception("inbox: could not build a monitor for session %s; auto calls will be held", sid)
            session.monitor = None
        if session.closed:                 # closed during the awaits above (shutdown_sessions): never log or ack it now
            return await reject("log_unavailable")
        if self.store is not None or self._log_closed:     # write-ahead: the hello is on disk before the ack
            res = await self._append("proxy_hello", session.log_sid, None, self._hello_payload(session))
            if res != "ok":
                if self.sessions.get((session.tenant, sid)) is session:
                    del self.sessions[(session.tenant, sid)]
                session.closed = True
                return await reject("log_unavailable")
            session.logged_hello = True
            if session.closed:             # closed while the hello was being written: its close saw no logged hello, so the proxy_close is ours
                await self._log_proxy_close(session)
                return await reject("log_unavailable")
        # gate_timeout_s: the timeout that applies to THIS session (tenant or hub), so the proxy's safety net never denies "timeout" while
        # an operator can still approve (D-NEXT robustness); an old proxy ignores the extra field
        if not await conn.send({"event": "hello_ack", "session_id": sid, "gate_timeout_s": self._timeout_for(session)}):
            # the proxy is already gone, but frames it queued first (a call sent in the same instant) are still readable:
            # keep the session so serve_proxy reads them; its finally-cleanup denies and logs whatever is pending
            return session
        # a UI that is already open learns the servers and the boundary from this event (the snapshot only reaches UIs that connect later):
        # without them a sandboxed session would be displayed as unsandboxed
        self._spawn(self._broadcast({"event": "inbox_session", "session_id": sid, "state": "open",
                                     "servers": session.servers, "boundary": session.boundary}, session.tenant))
        return session

    def _hello_payload(self, session: "ProxySession") -> dict:
        mon = session.monitor
        reg, frozen = session.policy_registry, None
        try:
            if reg is None:
                reg = getattr(mon, "registry", None)
            if self._monitor_factory is None:
                fm = proposal_monitor.get_monitor_factory().frozen_model
                frozen = fm.get("sha256") if isinstance(fm, dict) else None
        except Exception:
            pass
        try:
            reg_digest = reg.digest() if reg is not None else None
        except Exception:
            reg_digest = None
        return {"session_id": session.session_id, "servers": session.servers, "auto_approve": session.auto_approve,
                "monitor_mode": getattr(mon, "mode", None) if mon is not None else None,
                "policy_digest": session.policy.digest() if session.policy is not None else None,
                "registry_digest": reg_digest, "frozen_model_sha256": frozen, "boundary": session.boundary,
                **({"agent_id": session.agent_id, "tenant": session.tenant} if session.identity_mode else {})}

    async def handle_proxy_frame(self, session: ProxySession, frame: Any) -> bool:
        """Process one parsed frame. Returns False when the connection must be closed (protocol violation)."""
        if not isinstance(frame, dict):
            logger.warning("inbox: proxy %s sent a non-object frame; closing", session.session_id)
            return False
        if session.revoked:                    # its agent identity was revoked (D34): nothing more from it
            return False
        ev = frame.get("event")
        if ev == "proxy_call":
            return self._start_call(session, frame)
        if ev == "proxy_result":
            await self._forward_result(session, frame)
            return True
        if ev == "proxy_cancel":
            self._cancel(session, frame)
            return True
        logger.warning("inbox: proxy %s sent unknown event %s; ignoring", session.session_id, repr(ev)[:80])
        return True

    def _cancel(self, session: ProxySession, frame: dict) -> None:
        """proxy_cancel: the proxy dropped the call. Never approves, never closes the connection, never teaches the monitor."""
        call_id = frame.get("call_id")
        if not _is_str(call_id, MAX_CALL_ID, min_len=1):
            logger.warning("inbox: ignoring a proxy_cancel without a usable call_id from %s", session.session_id)
            return
        reason = "timeout" if frame.get("reason") == "timeout" else "cancelled"
        p = session.pending.get(call_id)
        if p is not None:
            if p.claim("deny", reason):          # once-only: a no-op if a human (or the timer) already decided
                p.cancelled = True
            return
        if call_id in session.starting:
            session.cancelled_early.add(call_id)
            return
        logger.info("inbox: proxy_cancel for an unknown or already resolved call ignored")

    def _start_call(self, session: ProxySession, frame: dict) -> bool:
        call_id = frame.get("call_id")
        if not _is_str(call_id, MAX_CALL_ID, min_len=1) or not _exact_json(call_id):      # no reply could name it: the lost link is the deny
            logger.warning("inbox: proxy %s sent a proxy_call without a usable call_id; closing", session.session_id)
            return False
        # reserve (session_id, call_id) NOW, synchronously: two frames can never both pass the duplicate check
        fresh = session.reserve(call_id)
        if not fresh:
            coro = self._reply(session, call_id, "deny", "duplicate")
        elif len(session.tasks) >= MAX_INFLIGHT:
            logger.warning("inbox: session %s exceeded %d in-flight calls", session.session_id, MAX_INFLIGHT)
            coro = self._reply(session, call_id, "deny", "invalid")
        else:
            session.starting.add(call_id)
            coro = self._run_call(session, call_id, frame)
        task = asyncio.create_task(coro)
        session.tasks.add(task)
        task.add_done_callback(session.tasks.discard)
        return True

    async def _reply(self, session: ProxySession, call_id: str, decision: str, reason: str,
                     note: str | None = None, confine: dict | None = None) -> None:
        if decision == "deny" and reason == "invalid":
            # validated after its id was reserved: the id stays used (a retry is a duplicate) but no result is ever taken for it
            session.no_result.add(call_id)
        if session.revoked:                    # its identity was revoked (D34): nothing more reaches it, an approve least of all
            if decision == "approve":          # an approve already on record that never reached the proxy: say so in the log
                await self._append("call_result", session.log_sid, call_id, {"status": "not_delivered", "reason": "agent_revoked"})
            return
        msg = {"event": "proxy_decision", "call_id": call_id, "decision": decision, "reason": reason}
        if confine and decision == "approve" and reason == "policy":      # the proxy runs it in a worker confined to these objects (D31)
            msg["confine"] = confine
        if note and decision == "deny" and reason == "human":      # the operator's note reaches the agent on human denials only
            msg["note"] = note
        await session.conn.send(msg)

    async def _register(self, session: ProxySession, tool: str, args: dict, decision: str) -> None:
        if session.monitor is None:
            return
        try:
            await asyncio.to_thread(session.monitor.register_decision, tool, args, decision)
        except Exception:
            logger.exception("inbox: monitor.register_decision failed; continuing")

    async def _run_call(self, session: ProxySession, call_id: str, frame: dict) -> None:
        try:
            await self._run_call_inner(session, call_id, frame)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("inbox: unexpected error handling call %r; denying", call_id)
            session.pending.pop(call_id, None)
            await self._reply(session, call_id, "deny", "invalid")
        finally:
            session.starting.discard(call_id)
            session.cancelled_early.discard(call_id)

    async def _run_call_inner(self, session: ProxySession, call_id: str, frame: dict) -> None:
        sid = session.session_id
        server, tool, args, auto = frame.get("server"), frame.get("tool"), frame.get("args"), frame.get("auto")
        if not (_is_str(server, MAX_SHORT) and _is_str(tool, MAX_SHORT, min_len=1) and isinstance(args, dict)
                and isinstance(auto, bool)):
            await self._reply(session, call_id, "deny", "invalid")
            return
        # policy rules (`when.server`) and operator server scopes trust this label: it must be a server the proxy declared at hello and,
        # in identity mode, inside the agent's CURRENT allowlist (hub-scope, review finding B7). Anything else is denied before the
        # monitor, the policy, the log or a UI sees it.
        why = self._label_problem(session, server)
        if why is not None:
            logger.warning("inbox: session %s (agent %s) sent a call with server label %r %s; denied",
                           sid, session.agent_id if session.identity_mode else "-", server[:80], why)
            await self._reply(session, call_id, "deny", "invalid")
            return

        # the human approves what the browser shows, the proxy runs what the agent sent: a call that cannot be shown EXACTLY is denied, never
        # shown altered (D44, H1/H2)
        showable, args_text = await asyncio.to_thread(_check_args, tool, args)
        if not showable:
            logger.warning("inbox: session %s sent a call whose tool name or arguments the Inbox cannot show exactly (a lone surrogate, NaN / "
                           "Infinity, an integer beyond 1.8e308 or more than %d levels of nesting); denied", sid, MAX_ARGS_DEPTH)
            await self._reply(session, call_id, "deny", "invalid")
            return

        secrets_used = validate_secrets_used(frame.get("secrets_used"))     # names only; invalid => []
        # D31: only an exact `true` says the proxy can have the kernel confine this call (an old proxy, a malformed value: false)
        confinable = frame.get("confinable") is True
        # D32: only an exact `true` says the proxy can confine THIS write (an existing plain file it holds a before-image of); anything else asks
        write_confinable = frame.get("write_confinable") is True
        write_info = None
        if "write_confinable" in frame:
            write_info = {"confinable": write_confinable}
            if isinstance(frame.get("write_why"), str) and frame["write_why"] in WRITE_WHYS and not write_confinable:
                write_info["why"] = frame["write_why"]
        links = validate_links(frame.get("links"))
        links_lexical = validate_links(frame.get("links_lexical")) if links else None     # the same values with `..` resolved first
        alerts: list = []
        # "working": a monitor with a detector looked at the call, did not hit an error, and returned a list
        mon = session.monitor
        working = mon is not None and not getattr(mon, "is_rules", False)
        if mon is not None:
            errors_before = proposal_monitor.error_count()
            try:
                alerts = await asyncio.to_thread(mon.on_proposal, "", tool, args, call_id)
                if not isinstance(alerts, list):
                    raise TypeError("monitor returned a non-list")
            except Exception:
                logger.exception("inbox: monitor.on_proposal failed on %r; continuing without alerts", call_id)
                alerts, working = [], False
            if proposal_monitor.error_count() > errors_before:      # real monitors swallow errors and return []
                working = False
        alerts = self._label_suggested(session, args, alerts)
        if call_id in session.cancelled_early:     # the proxy dropped it while the monitor ran: never hold or approve
            return
        # (a session closed while the monitor ran is NOT dropped here: call_proposed is written first, then denied/disconnected below)

        rule_id: str | None = None
        digest: str | None = None
        verdict: str | None = None
        policy_rec = None
        confine: dict | None = None
        if session.policy_mode:
            # the proxy's `auto` flag is IGNORED in policy mode; a broken policy asks for everything
            auto = False
            digest = session.policy.digest() if session.policy is not None else None
            verdict = "ask"
            if session.policy is not None:
                try:
                    dec = await asyncio.to_thread(session.policy.evaluate_call, server, tool, args, confinable=confinable,
                                                  write_confinable=write_confinable,
                                                  registry=session.policy_registry, alerts_present=bool(alerts),
                                                  secrets_used=bool(secrets_used))
                    verdict, rule_id = dec.verdict, dec.rule_id
                    confine = dec.confine if verdict == "allow" and dec.confine else None
                    if verdict not in ("allow", "deny", "ask"):
                        verdict, rule_id, confine = "ask", None, None
                except Exception:
                    logger.exception("inbox: policy evaluation failed; asking the human")
                    verdict, rule_id = "ask", None
            policy_rec = {"verdict": verdict, "rule_id": rule_id, "digest": digest}
            if call_id in session.cancelled_early:
                return

        # what happens next, decided BEFORE anything is logged or sent
        immediate: tuple | None = None            # (decision, reason, actor)
        if session.policy_mode:
            if verdict == "deny":
                immediate = ("deny", "policy", "policy")
            elif verdict == "allow" and working and not alerts:
                immediate = ("approve", "policy", "policy")
        elif auto and working and not alerts and not secrets_used:     # credentials are never granted by the legacy flag
            immediate = ("approve", "auto", "auto")

        # secret VALUES of this call (from its own arguments): free text that may echo them (alert messages, tool output) is scrubbed before it is logged
        call_secrets = eventlog.secret_values(args) if self.store is not None else frozenset()
        if call_secrets:
            session.secrets[call_id] = call_secrets
            while len(session.secrets) > 200:
                session.secrets.pop(next(iter(session.secrets)))
        # write-ahead: call_proposed is on disk before inbox_pending / any auto or policy reply
        res_fields = {"confinable": confinable, **({"write_confinable": write_confinable} if write_info is not None else {}),
                      **({"write_why": write_info["why"]} if write_info and "why" in write_info else {}),
                      **({"links": links} if links else {}),
                      **({"links_lexical": links_lexical} if links_lexical else {})}
        res = await self._append("call_proposed", session.log_sid, call_id,
                                 {"server": server, "tool": tool, "args": args, "auto": auto,
                                  "alerts": self._alert_records(alerts, call_secrets), "policy": policy_rec,
                                  "secrets_used": secrets_used, **res_fields,
                                  **({"tenant": session.tenant} if session.identity_mode else {})})   # a restart denial copies it (B21)
        if res == "dup":                   # the id was used in an EARLIER connection of this session id (the log remembers it): say so (H8)
            session.no_result.add(call_id)         # a proxy_result for it would be filed under the earlier call
            await self._reply(session, call_id, "deny", "duplicate")
            return
        if res == "fail":
            await self._reply(session, call_id, "deny", "log_unavailable")
            return
        if call_id in session.cancelled_early:
            await self._log_decision(session, call_id, "deny", "cancelled", "system", rule_id, digest)
            return
        if session.closed or session.revoked or session.conn.dead:        # a peer we know is dead can receive no decision: never hold or auto-approve for it
            await self._log_decision(session, call_id, "deny", "disconnected", "system", rule_id, digest)
            await self._register(session, tool, args, "deny")
            return

        pol_fields = {"rule_id": rule_id, "policy_digest": digest} if session.policy_mode else {}
        if immediate is not None:
            eff = await self._log_decision(session, call_id, *immediate, rule_id, digest)
            if eff is None:
                return
            decision, reason, _actor = eff
            session.record(call_id, server, tool, args, decision, reason, rule_id, None)
            await self._register(session, tool, args, decision)
            await self._reply(session, call_id, decision, reason, confine=confine)
            await self._broadcast({"event": "inbox_resolved", "session_id": sid, "call_id": call_id, "server": server, "tool": tool,
                                   "decision": decision, "reason": reason, **pol_fields, **self._idf(session)},
                                  session.tenant)
            return

        # held for a human: not auto, or auto with an alert, or auto with a degraded monitor (fail closed)
        p = _Pending(session, call_id, server, tool, args, auto, alerts, rule_id=rule_id, policy_digest=digest,
                     policy_mode=session.policy_mode, secrets_used=secrets_used, links=links, links_lexical=links_lexical, write=write_info,
                     args_text=args_text)
        p.summary, p.history, p.earlier_denied = session.views()        # state BEFORE this call
        session.pending[call_id] = p
        session.starting.discard(call_id)
        # the decision timer starts NOW; the broadcast runs beside it and cannot delay it
        p.since, p.timeout_s = self._clock(), self._timeout_for(session)
        announce = self._spawn(self._broadcast({"event": "inbox_pending", **self._pending_payload(p)}, session.tenant))
        esc = self._start_escalation(p)
        try:
            await asyncio.wait_for(p.event.wait(), p.timeout_s)
        except asyncio.TimeoutError:
            p.claim("deny", "timeout")
        finally:
            if esc is not None:                      # no escalation, no notification after the call is resolved
                esc.cancel()
                await asyncio.gather(esc, return_exceptions=True)
        session.pending.pop(call_id, None)
        if p.cancelled:                  # proxy_cancel: no proxy_decision, no monitor registration
            eff = await self._log_decision(session, call_id, "deny", p.reason or "cancelled", "system", rule_id, digest)
            await asyncio.gather(announce, return_exceptions=True)
            if eff is None:
                return
            session.record(call_id, server, tool, args, "deny", "cancelled", rule_id, None)
            await self._broadcast({"event": "inbox_resolved", "session_id": sid, "call_id": call_id, "server": server, "tool": tool,
                                   "decision": "deny", "reason": p.reason, **self._policy_fields(p), **self._idf(session)},
                                  session.tenant)
            return
        decision, reason = ("approve" if p.decision == "approve" else "deny"), p.reason or "invalid"
        if session.revoked and decision == "approve":      # approved just before the agent was revoked (D34): it will never get it
            decision, reason = "deny", "disconnected"
        actor = "human" if reason == "human" else "system"
        note = p.note if (decision == "deny" and reason == "human") else None      # never a note on an approve
        operator = p.operator if reason == "human" else None
        eff = await self._log_decision(session, call_id, decision, reason, actor, rule_id, digest, note, operator)
        if eff is None:
            await asyncio.gather(announce, return_exceptions=True)
            return
        decision, reason, _actor = eff
        if not (decision == "deny" and reason == "human"):
            note = None
        session.record(call_id, server, tool, args, decision, reason, rule_id, note)
        await self._register(session, tool, args, decision)
        await self._reply(session, call_id, decision, reason, note)
        await asyncio.gather(announce, return_exceptions=True)       # pending before resolved on every UI
        extra_note = {"note": note} if note else {}
        await self._broadcast({"event": "inbox_resolved", "session_id": sid, "call_id": call_id, "server": server, "tool": tool,
                               "decision": decision, "reason": reason, **self._policy_fields(p), **extra_note,
                               **self._idf(session, operator if reason == "human" else None)}, session.tenant)

    async def _forward_result(self, session: ProxySession, frame: dict) -> None:
        call_id, status = frame.get("call_id"), frame.get("status")
        if not _is_str(call_id, MAX_CALL_ID, min_len=1) or call_id not in session.seen \
                or call_id in session.no_result or status not in ("ok", "error"):
            logger.warning("inbox: ignoring a malformed or unknown proxy_result from %s", session.session_id)
            return
        summary = safe_text.clean_field(frame.get("summary", "") if isinstance(frame.get("summary"), str) else "",
                                        SUMMARY_LIMIT)
        writes = validate_writes(frame.get("writes")) if "writes" in frame else None
        if "writes" in frame and writes is None:
            logger.warning("inbox: dropping a malformed `writes` record from %s", session.session_id)
        if self.store is not None:         # best effort: never raises into the call path
            # the tool OUTPUT is free text and often echoes the arguments: by default only its status and length are logged;
            # SENTINEL_LOG_RESULTS=1 also stores the summary, scrubbed of this call's secret argument values
            rec = {"status": status, "summary_len": len(summary)}
            if writes is not None:
                rec["writes"] = writes                 # D32: audit record of an auto-allowed write (digests and the before-image's place, never content)
            if os.environ.get("SENTINEL_LOG_RESULTS") == "1":
                rec["summary"] = eventlog.scrub(summary, session.secrets.get(call_id, frozenset()))
            await self._append("call_result", session.log_sid, call_id, rec)
        await self._broadcast({"event": "inbox_result", "session_id": session.session_id, "call_id": call_id,
                               "status": status, "summary": summary, **({"writes": writes} if writes is not None else {})}, session.tenant)

    async def proxy_closed(self, session: ProxySession) -> None:
        """The proxy went away: every pending call of the session is a deny/disconnected. ONE run per session (a task): a second caller (the
        handler's cleanup and shutdown, or a revocation cut-off) awaits that run instead of returning while its records are still being
        written, and the run is shielded, so a cancelled caller never cuts it short."""
        task = self._start_close(session)
        if task is not None:
            await asyncio.shield(task)

    def _start_close(self, session: ProxySession) -> "asyncio.Future | None":
        """The session's close task, started on the first call (sync: `closed` is set before any frame is handled again)."""
        if session.close_task is None:
            if session.closed:             # never opened (its hello was refused before it was registered): nothing to close
                return None
            session.closed = True
            session.close_task = asyncio.ensure_future(self._close_session(session))
            self._closing.add(session.close_task)
            session.close_task.add_done_callback(self._closing.discard)
            session.close_task.add_done_callback(lambda t, sid=session.session_id: self._close_done(t, sid))
        return session.close_task

    @staticmethod
    def _close_done(task: "asyncio.Future", sid: str) -> None:
        """Retrieve a close task's exception (logged), so a failed close is never a silent 'exception was never retrieved'."""
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("inbox: closing proxy session %s failed: %s", safe_text.clean_field(sid, 64),
                         safe_text.clean_field(f"{type(exc).__name__}: {exc}", 200))

    async def shutdown_sessions(self, timeout: float = 5.0) -> None:
        """Lifespan shutdown, BEFORE close_log: close every session still open and wait (bounded) for every close in flight, so the
        deny/disconnected decisions and the proxy_close records reach the log instead of being dropped by a store that is already closed."""
        for session in list(self.sessions.values()):
            self._start_close(session)
        pending = [t for t in self._closing if not t.done()]
        if pending:
            _done, left = await asyncio.wait(pending, timeout=timeout)
            if left:
                logger.error("inbox: shutdown: %d proxy close(s) still pending after %.1f s: their deny/disconnected and proxy_close records "
                             "are dropped when the event log closes", len(left), timeout)

    async def _close_session(self, session: ProxySession) -> None:
        for p in list(session.pending.values()):
            p.claim("deny", "disconnected")
        if session.tasks:
            await asyncio.gather(*list(session.tasks), return_exceptions=True)
        if self.sessions.get((session.tenant, session.session_id)) is session:
            del self.sessions[(session.tenant, session.session_id)]
        if session.logged_hello:
            await self._log_proxy_close(session)
        await self._broadcast({"event": "inbox_session", "session_id": session.session_id, "state": "closed"},
                              session.tenant)

    async def _log_proxy_close(self, session: ProxySession) -> None:
        if session.close_logged:
            return
        session.close_logged = True        # no await between the check and this: exactly one proxy_close per session
        await self._append("proxy_close", session.log_sid, None, {"reason": "disconnected"})   # best effort

    async def audit_auth_failure(self, kind: str, reason: str, remote: Any) -> None:
        """Log a failed authentication (no credential material), at most once per (kind, address bucket, reason, 60 s). The buckets are the
        throttle's (identity.remote_bucket: IPv6 by /64), so a client rotating inside its /64 cannot flood the log; remote_hash hashes the bucket."""
        try:
            bucket = identity_mod.remote_bucket(remote)
            key = identity_mod.throttle_key(kind, remote) + "|" + str(reason)     # a typo must not hide a later burst or `throttled`
            now = self._clock()
            last = self._auth_audit.get(key)
            if last is not None and now - last < AUTH_AUDIT_WINDOW_S:
                return
            if len(self._auth_audit) > 2048:
                self._auth_audit.clear()
            self._auth_audit[key] = now
            await self._append("auth_failed", None, None, {"kind": kind, "reason": reason,
                                                           "remote_hash": hashlib.sha256(bucket.encode()).hexdigest()[:12]})
        except Exception:
            logger.exception("inbox: could not audit a failed authentication")

    # ------------------------------------------------------------------ escalation
    def _start_escalation(self, p: _Pending):
        if not p.session.identity_mode:
            return None
        cfg = self._tenant_cfg(p.session.tenant)
        levels = tuple(getattr(cfg, "levels", ()) or ())
        if not levels:
            return None
        return asyncio.create_task(self._escalate(p, levels))

    async def _escalate(self, p: _Pending, levels: tuple) -> None:
        fired = 0
        try:
            while p.decision is None:
                for idx, lvl in escalation.plan(levels, self._clock() - p.since, fired):
                    if p.decision is not None:
                        return
                    fired = idx
                    p.escalation_level = idx
                    await self._broadcast({"event": "inbox_escalated", "session_id": p.session.session_id,
                                           "call_id": p.call_id, "level": idx, "after_s": lvl.after_s}, p.session.tenant)
                    for name in lvl.notify:
                        self._notify(p, idx, name)
                nxt = escalation.next_due_in(levels, self._clock() - p.since, fired)
                if nxt is None:
                    return
                await self._sleep(nxt)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("inbox: escalation task failed")

    def _channel(self, tenant: str, name: str):
        # while the file is unusable (identity None) the last usable one still names the channels: an outage must not lose a notification
        store = self.identity if self.identity is not None else self._last_identity
        if store is not self._channels_of:                 # the identity file changed: a removed or edited webhook is never used again (H6)
            self._channels, self._channel_problems, self._channels_of = {}, set(), store
        key = (tenant, name)
        if key in self._channels:
            return self._channels[key]
        ch = None
        cfg = self._tenant_cfg(tenant) or (store.tenant(tenant) if store is not None else None)
        raw = (getattr(cfg, "channels", None) or {}).get(name)
        if raw is None and name in (getattr(cfg, "refused_channels", None) or {}):
            pass                                           # refused by the notifier: already logged at load (D-NEXT robustness, B16)
        elif raw is None:
            if key not in self._channel_problems:
                self._channel_problems.add(key)
                logger.error("inbox: escalation names an unknown channel %r for tenant %r; skipping it", name, tenant)
        else:
            try:
                ch = notify_mod.validate_channel(name, {
                    "type": raw.type, "url": raw.url, "format": raw.format, "secret_env": raw.secret_env,
                    "include_args": raw.include_args, "allow_private": raw.allow_private,
                    "allow_http_loopback": bool(getattr(raw, "allow_http_loopback", False))})
            except Exception as exc:
                logger.error("inbox: notification channel %r of tenant %r is invalid (%s); skipping it", name, tenant,
                             safe_text.clean_field(str(exc), 200))
        self._channels[key] = ch
        return ch

    def _notify(self, p: _Pending, level: int, name: str) -> None:
        ch = self._channel(p.session.tenant, name)
        if ch is None:
            return
        event = {"tenant": p.session.tenant, "agent_id": p.session.agent_id, "server": p.server, "tool": p.tool,
                 "call_id": p.call_id, "age_s": max(0, int(self._clock() - p.since)), "level": level,
                 "link": (os.environ.get("SENTINEL_PUBLIC_URL") or "") + "/#inbox"}
        if ch.include_args:                              # arguments only when the channel opted in, and only the redacted preview
            event["args_preview"] = args_preview(p.args)
        self._spawn(self._send_notification(ch, event, p, level))

    async def _send_notification(self, ch, event: dict, p: _Pending, level: int) -> None:
        ok, status = False, None
        try:
            if self._notifier is None:
                self._notifier = notify_mod.Notifier()
            res = await asyncio.wait_for(self._notifier.send(ch, event), NOTIFY_TIMEOUT_S)
            ok, status = bool(getattr(res, "ok", False)), getattr(res, "status", None)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("inbox: notification to channel %r failed or timed out", ch.name)
        if self.store is not None:                       # best effort
            await self._append("notification", p.session.log_sid, p.call_id,
                               {"channel": ch.name, "level": level, "ok": ok, "status": status})

    # ------------------------------------------------------------------ UI side
    def snapshot(self, recent: list | None = None, capabilities: dict | None = None, principal: Any = None) -> dict:
        """Identity mode: ONLY the principal's tenant (no principal => nothing: fail closed)."""
        sessions = []
        for s in self.sessions.values():
            if self.identity_mode and (principal is None or s.tenant != principal.tenant):
                continue
            pend = [self._pending_payload(p) for p in s.pending.values()]
            sessions.append({"session_id": s.session_id, "servers": s.servers, "boundary": s.boundary, "pending": pend})
        caps = capabilities if capabilities is not None else {"policy_writable": False, "event_log": self.store is not None}
        out = {"event": "inbox_snapshot", "sessions": sessions, "recent": list(recent or []), "capabilities": caps}
        if principal is not None:
            out["principal"] = {"id": principal.id, "tenant": principal.tenant, "role": principal.role}
        return out

    def _policy_path_for(self, principal: Any) -> str:
        """A tenant's own policy file wins over SENTINEL_POLICY (identity mode)."""
        cfg = self._tenant_cfg(principal.tenant) if principal is not None else None
        path = (getattr(cfg, "policy_file", None) or os.environ.get("SENTINEL_POLICY") or "").strip()
        if policy_mod.is_builtin(path):                  # shipped policies are read-only: copy one with `policy_cli init` to edit it
            if path not in _logged_policy_problems:
                _logged_policy_problems.add(path)
                logger.warning("SENTINEL_POLICY_WRITABLE=1 ignored: %s is a built-in policy and read-only "
                               "(python -m policy_cli init OUT.json, then point SENTINEL_POLICY at the copy)", path)
            return ""
        return path

    def _policy_shared(self, principal: Any, path: str) -> bool:
        """True when `path`, the policy file `principal`'s tenant would write, is ALSO the effective policy of another tenant (its own
        `policy_file`, or SENTINEL_POLICY for a tenant without one), compared as files (symlinks, `..`, hard links): a standing rule
        written there would apply to that tenant too (hub-scope, review finding B5). Identity mode without a usable store: shared
        (fail closed). Legacy mode (no principal): one implicit tenant, never shared. Runs in a thread (stats files)."""
        if principal is None:
            return False
        store = self.identity
        if store is None:
            return True
        glob_path = (os.environ.get("SENTINEL_POLICY") or "").strip()
        for tid, cfg in store.tenants.items():
            if tid == principal.tenant:
                continue
            other = (getattr(cfg, "policy_file", None) or glob_path).strip()
            if other and _same_file(other, path):
                return True
        return False

    def _capabilities(self, principal: Any = None) -> dict:
        """policy_writable: SENTINEL_POLICY_WRITABLE=1 AND a usable policy file (identity mode: also role admin, and the
        TENANT's file). Runs in a thread (reads the file)."""
        writable = False
        if (os.environ.get("SENTINEL_POLICY_WRITABLE") or "").strip() == "1" and \
                (principal is None or principal.role == "admin"):
            path = self._policy_path_for(principal)
            if path and not self._policy_shared(principal, path):
                try:
                    writable = policy_mod.load_policy_file(path)[0] is not None
                except Exception:
                    writable = False
        caps = {"policy_writable": writable, "event_log": self.store is not None}
        if principal is not None:
            caps["can_decide"] = principal.role in ("approver", "admin")
        return caps

    async def ui_connected(self, peer: Any, principal: Any = None) -> _Peer:
        """Register a UI and send its snapshot. The UI's send lock is held from registration until the snapshot is out, so any broadcast that
        happens meanwhile (e.g. a proxy closing) queues BEHIND the snapshot: the snapshot is always the first frame a UI receives. The snapshot is
        built after the history read, so it already contains every state change made before it; a later duplicate broadcast is harmless (items are keyed)."""
        ui = _Peer(peer, UI_SEND_TIMEOUT_S)
        ui.principal = principal
        if self.identity_mode:
            self._ensure_identity_watch()
            if principal is not None:
                await self.refresh_identity()  # authentication may have been a while ago (first-frame wait, auth_ok send)
        refused = None
        async with ui._lock:
            self._uis.append(ui)
            if self.identity_mode and principal is not None:
                refused = self._principal_problem(principal)          # NO await since the append: a reload cannot slip between (D34)
                if refused is not None:
                    self._mark_ui(ui)
            if refused is None:
                await self._send_snapshot(ui, principal)
        if refused is not None:
            await self._cut_off("operator", ui, refused)
            return ui
        if ui.dead:
            await ui.close()
        return ui

    async def _send_snapshot(self, ui: _Peer, principal: Any) -> None:
        """Called with ui._lock held (see ui_connected)."""
        recent: list = []
        if self.store is not None:
            try:
                if self.identity_mode:
                    recent = await asyncio.to_thread(self.store.recent_resolved, 50,
                                                     principal.tenant if principal is not None else "\0")
                    prefix = (principal.tenant + "/") if principal is not None else "\0"
                    recent = [{**r, "session_id": r["session_id"][len(prefix):]}
                              if isinstance(r.get("session_id"), str) and r["session_id"].startswith(prefix) else r
                              for r in recent]
                else:
                    recent = await asyncio.to_thread(self.store.recent_resolved, 50)
            except Exception:
                logger.exception("inbox: could not read the recent history from the event log")
        caps = await asyncio.to_thread(self._capabilities, principal) if self.identity_mode \
            else await asyncio.to_thread(self._capabilities)
        try:
            await asyncio.wait_for(ui.peer.send_json(_for_ui(self.snapshot(recent, caps, principal))), UI_SEND_TIMEOUT_S)
        except Exception:
            logger.warning("inbox: could not send the snapshot to a UI; closing it")
            ui.dead = True
            if ui in self._uis:
                self._uis.remove(ui)

    def ui_disconnected(self, ui: _Peer) -> None:
        if ui in self._uis:
            self._uis.remove(ui)

    # ------------------------------------------------------------------ standing rules (OP4)
    def _find_call(self, sid: Any, call_id: Any, tenant: str | None = None):
        """(server, tool, args) of a call this hub saw in THAT session (pending or the in-memory ring), else None."""
        if not isinstance(sid, str) or not isinstance(call_id, str):
            return None
        s = self.sessions.get((tenant or "default", sid))             # another tenant's session is simply unknown
        if s is None:
            return None
        p = s.pending.get(call_id)
        if p is not None:
            return p.server, p.tool, p.args
        for item in reversed(s.ring):
            if item["call_id"] == call_id:
                return item["server"], item["tool"], item["args"]
        return None

    def _writable_policy(self, principal: Any = None):
        """-> (path, digest_before) when standing rules may be written, "policy_shared" when the file is another tenant's policy too,
        else None. Reads the file: run in a thread."""
        if (os.environ.get("SENTINEL_POLICY_WRITABLE") or "").strip() != "1":
            return None
        path = self._policy_path_for(principal)
        if not path:
            return None
        if self._policy_shared(principal, path):
            return "policy_shared"
        pol = policy_mod.load_policy_file(path)[0]
        return (path, pol.digest()) if pol is not None else None

    async def _rule_result(self, ok: bool, reason: str, rule_id: str | None = None, digest: str | None = None,
                           tenant: str | None = None) -> None:
        await self._broadcast({"event": "inbox_rule_result", "ok": ok, "rule_id": rule_id, "reason": reason,
                               "policy_digest": digest, "applies": "new_sessions"}, tenant)

    async def _rule_request(self, frame: dict, ui: Any = None) -> None:
        principal = getattr(ui, "principal", None)
        tenant = principal.tenant if principal is not None else None
        now = time.monotonic()
        while self._rule_times and now - self._rule_times[0] > RULE_RATE_WINDOW_S:
            self._rule_times.popleft()
        if len(self._rule_times) >= RULE_RATE_LIMIT:
            await self._rule_result(False, "rate_limited", tenant=tenant)
            return
        self._rule_times.append(now)
        try:
            await self._rule_request_inner(frame, principal, ui)
        except Exception:
            logger.exception("inbox: unexpected error while adding a standing rule")
            await self._rule_result(False, "write_failed", tenant=tenant)

    async def _rule_request_inner(self, frame: dict, principal: Any = None, ui: Any = None) -> None:
        tenant = principal.tenant if principal is not None else None
        rr = lambda ok, reason, rid=None, dg=None: self._rule_result(ok, reason, rid, dg, tenant)       # noqa: E731
        async with self._rule_lock:            # one rule write at a time: digest_before is the digest of what we then change
            target = await asyncio.to_thread(self._writable_policy, principal)
            if target is None:
                return await rr(False, "not_writable")
            if target == "policy_shared":          # another tenant loads this file: its admin may not write rules for them (B5)
                return await rr(False, "policy_shared")
            if frame.get("confirm") is not True:
                return await rr(False, "not_confirmed")
            sid, call_id = frame.get("session_id"), frame.get("call_id")
            found = self._find_call(sid, call_id, tenant)
            if found is None:
                return await rr(False, "unknown_call")
            server, tool, args = found
            if principal is not None and not identity_mod.can(principal, "rules", server=server, tenant=tenant):
                return await self._forbidden(ui, "rules", "server")
            path, digest_before = target
            note = f"added from the Inbox (session {sid}, call {safe_text.clean_field(call_id, 64)})"[:200]
            try:
                rule = await asyncio.to_thread(policy_writer.build_rule, frame.get("verdict"), frame.get("scope"),
                                               server, tool, args, note=note)
            except ValueError as exc:
                reason = str(exc) if str(exc) in ("cannot_build", "scope_not_allowed") else "cannot_build"
                return await rr(False, reason)
            if self.identity_mode and not await self._valid_now(ui, "rules"):     # revoked while the rule was being built (D34)
                return
            # write-ahead: the event is on disk BEFORE the policy file changes; no log, no change
            if self.store is not None or self._log_closed:
                res = await self._append("policy_rule_added", (f"{tenant}/{sid}" if principal is not None else sid), call_id,
                                         {"rule": rule, "digest_before": digest_before, "session_id": sid, "call_id": call_id})
                if res != "ok":
                    return await rr(False, "log_unavailable")
                if self.identity_mode and not await self._still_valid(ui, "rules"):       # revoked during the append (D34)
                    return
            try:
                out = await asyncio.to_thread(policy_writer.append_rule, path, rule)
            except policy_writer.PolicyWriteError as exc:
                reason = exc.reason if exc.reason in ("invalid_policy", "write_failed") else "write_failed"
                logger.error("inbox: standing rule not written (%s)", reason)
                return await rr(False, reason)
            logger.info("inbox: standing rule %s added (policy digest %s -> %s); applies to NEW sessions",
                        out.get("rule_id"), out.get("digest_before"), out.get("digest_after"))
            await rr(True, "ok", out.get("rule_id"), out.get("digest_after"))

    async def _forbidden(self, ui: Any, action: str, reason: str) -> None:
        """Answer THAT connection only; nothing changes."""
        if ui is not None:
            await ui.send({"event": "inbox_forbidden", "action": action, "reason": reason})

    async def handle_ui_frame(self, frame: Any, ui: Any = None) -> None:
        """Only inbox_decision / inbox_rule_request do anything. Never raises, never approves anything but the exact string
        'approve'. session_id is REQUIRED: the decision resolves only that session's call. Identity mode: `ui` carries the
        principal (role, tenant, server allowlist); another tenant's call is ignored exactly like an unknown one."""
        principal = getattr(ui, "principal", None)
        if self.identity_mode and principal is None:
            logger.warning("inbox: ignoring a UI frame from an unauthenticated connection")
            return
        if self.identity_mode and isinstance(frame, dict) and frame.get("event") in ("inbox_rule_request", "inbox_decision") \
                and not await self._still_valid(ui, "rules" if frame.get("event") == "inbox_rule_request" else "decide"):
            logger.warning("inbox: refused a %s from an operator whose credential is no longer valid",
                           "rule request" if frame.get("event") == "inbox_rule_request" else "decision")
            return
        if isinstance(frame, dict) and frame.get("event") == "inbox_rule_request":
            if principal is not None and principal.role != "admin":
                return await self._forbidden(ui, "rules", "role")
            await self._rule_request(frame, ui)
            return
        if not isinstance(frame, dict) or frame.get("event") != "inbox_decision":
            logger.warning("inbox: ignoring a UI frame that is not an inbox_decision")
            return
        if principal is not None and principal.role not in ("approver", "admin"):
            return await self._forbidden(ui, "decide", "role")
        sid, call_id, decision = frame.get("session_id"), frame.get("call_id"), frame.get("decision")
        if (not isinstance(sid, str) or not isinstance(call_id, str) or not isinstance(decision, str)
                or decision not in ("approve", "deny")):
            logger.warning("inbox: ignoring an invalid inbox_decision")
            return
        s = self.sessions.get((principal.tenant if principal is not None else "default", sid))    # other tenants: unknown
        p = s.pending.get(call_id) if s is not None else None
        if p is None:
            logger.info("inbox: decision for an unknown or already resolved call ignored")
            return
        if principal is not None and not identity_mod.can(principal, "decide", server=p.server, tenant=s.tenant):
            return await self._forbidden(ui, "decide", "server")
        if self.identity_mode and not await self._valid_now(ui):        # re-checked with NO await before the claim below
            return
        if p.claim(decision, "human"):
            p.operator = principal.id if principal is not None else None
            if decision == "deny":
                p.note = clean_note(frame.get("note"))


# ---------------------------------------------------------------------- socket loops (duck-typed websocket)
async def _recv(ws: Any) -> Any:
    """-> raw text/bytes frame; raises on disconnect."""
    msg = await ws.receive()
    if msg.get("type") == "websocket.disconnect":
        raise ConnectionError("disconnected")
    return msg.get("text") if msg.get("text") is not None else msg.get("bytes")


async def _authenticate(hub: InboxHub, ws: Any, kind: str):
    """Identity mode only. Credential: `Authorization: Bearer ...` header, else a first frame {"event":"auth","token":...} within
    5 s. -> (Principal | None, reason). `?token=` is never looked at. Never raises."""
    try:
        await hub.refresh_identity()                   # hot reload (D34): every sign-in sees the file as it is now
        if hub.identity is None:                       # SENTINEL_IDENTITY_FILE was set but unusable: refuse everyone
            return None, "unauthorized"
        cred = None
        header = ws.headers.get("authorization") if getattr(ws, "headers", None) is not None else None
        if isinstance(header, str) and header[:7].lower() == "bearer ":
            cred = header[7:].strip()
        else:
            try:
                raw = await asyncio.wait_for(_recv(ws), AUTH_FRAME_TIMEOUT_S)
            except Exception:
                return None, "timeout"
            frame = parse_frame(raw)
            if isinstance(frame, dict) and frame.get("event") == "auth" and isinstance(frame.get("token"), str):
                cred = frame["token"]
        client = getattr(ws, "client", None)
        remote = getattr(client, "host", None)
        await hub.refresh_identity()                   # the first-frame wait can take seconds: read the file again
        store = hub.identity
        if store is None:
            return None, "unauthorized"
        principal, reason = await asyncio.to_thread(store.authenticate_ex, kind, cred, remote)
        if principal is None:
            await hub.audit_auth_failure(kind, reason, remote)
            return None, "throttled" if reason == "throttled" else "unauthorized"
        return principal, "ok"
    except Exception:
        logger.exception("inbox: authentication failed unexpectedly")
        return None, "unauthorized"


async def serve_proxy(hub: InboxHub, ws: Any) -> None:
    """Drive an ACCEPTED proxy websocket until it closes. Never raises."""
    session = None
    try:
        principal = None
        if hub.identity_mode:
            principal, why = await _authenticate(hub, ws, "agent")
            if principal is None:
                if why != "timeout":
                    try:
                        await ws.send_json({"event": "hello_reject", "reason": "unauthorized"})
                    except Exception:
                        pass
                try:
                    await ws.close(1008)
                except Exception:
                    pass
                return
        try:
            raw = await asyncio.wait_for(_recv(ws), HELLO_TIMEOUT_S)
        except Exception:
            return
        session = await hub.proxy_hello(ws, parse_frame(raw), principal)
        if session is None:
            return
        while True:
            frame = parse_frame(await _recv(ws))
            if frame is None:
                logger.warning("inbox: proxy %s sent an unparseable or oversize frame; closing", session.session_id)
                break
            if not await hub.handle_proxy_frame(session, frame):
                break
            if session.revoked:
                break
    except Exception:
        logger.info("inbox: proxy socket ended")
    finally:
        if session is not None:
            # cleanup must finish even if this handler is being cancelled (server shutdown, test client teardown)
            cleanup = asyncio.ensure_future(hub.proxy_closed(session))
            try:
                await asyncio.shield(cleanup)
            except BaseException:
                logger.info("inbox: proxy cleanup continues in the background")
        try:
            await ws.close()
        except Exception:
            pass


async def serve_demo(hub: InboxHub, ws: Any, principal: Any, run: Callable[[], Any]) -> None:
    """Identity mode, /ws (the built-in demo agent): run `run()` (the whole session) as a task the hub can stop. Registered with its
    principal while it runs, so a revoked / changed operator or a confirmed unusable identity file stops it like an Inbox socket
    (auth_error {reason: unauthorized}, close 1008, identity_revoked). The caller closes the socket afterwards (a no-op once cut off).
    A cancellation of the caller itself (shutdown) is passed on."""
    demo = await hub.demo_connected(ws, principal)
    if demo is None:
        return
    task = asyncio.ensure_future(run())
    demo.task = task
    try:
        try:
            await task
        except asyncio.CancelledError:
            me = asyncio.current_task()
            if not demo.revoked or (me is not None and me.cancelling()):
                raise
        if demo.revoked:
            # the hub's cut-off sends auth_error + 1008: wait for it, so the caller's own close cannot come first
            try:
                await asyncio.wait_for(demo.cut.wait(), DEMO_STOP_TIMEOUT_S + 5.0)
            except asyncio.TimeoutError:
                pass
    finally:
        hub.demo_disconnected(demo)


async def serve_ui(hub: InboxHub, ws: Any) -> None:
    """Drive an ACCEPTED UI websocket until it closes. Never raises; a UI going away never affects pending calls."""
    ui = None
    try:
        principal = None
        if hub.identity_mode:
            principal, why = await _authenticate(hub, ws, "operator")
            if principal is None:
                if why != "timeout":
                    try:
                        await ws.send_json({"event": "auth_error", "reason": why})
                    except Exception:
                        pass
                try:
                    await ws.close(1008)
                except Exception:
                    pass
                return
            await ws.send_json({"event": "auth_ok", "principal": {"id": principal.id, "tenant": principal.tenant,
                                                                  "role": principal.role}})
        ui = await hub.ui_connected(ws, principal)
        while not ui.revoked:
            frame = parse_frame(await _recv(ws))
            if frame is None:
                logger.warning("inbox: UI sent an unparseable or oversize frame; ignoring")
                continue
            await hub.handle_ui_frame(frame, ui)
            if ui.revoked:
                break
    except Exception:
        logger.info("inbox: UI socket ended")
    finally:
        if ui is not None:
            hub.ui_disconnected(ui)
        try:
            await ws.close()
        except Exception:
            pass
