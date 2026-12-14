"""WebSocket link to the SENTINEL backend hub (/proxy/ws). Fail-closed by construction."""
from __future__ import annotations

import asyncio
import json
import math
import os
import sys
from dataclasses import dataclass
from typing import Any

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from sentinel_proxy.config import MAX_HUB_GATE_TIMEOUT_S, clean_note, send_timeout_s, strip_query

_KNOWN_REASONS = {"human", "auto", "policy", "log_unavailable", "timeout", "invalid", "disconnected", "duplicate"}
_APPROVE_REASONS = frozenset({"human", "auto", "policy"})        # the only reasons the hub approves with (server/inbox_hub.py)
UNREACHABLE = "SENTINEL backend unreachable"
LOST = "SENTINEL backend connection lost"
MAX_FRAME_BYTES = 1_000_000          # the hub refuses (and DROPS the link on) anything larger: server/inbox_hub.py MAX_FRAME_BYTES (a test keeps them equal)
TOO_LARGE = "call arguments are too large for a human to review (limit 1 MB); split the call"


_SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    """Values that must never appear on stderr / in exceptions we print (credentials)."""
    if value:
        _SECRETS.add(value)


def redact(text: str) -> str:
    for v in sorted(_SECRETS, key=len, reverse=True):
        text = text.replace(v, "[REDACTED]")
    return text


def log(msg: str) -> None:
    print(f"[sentinel-proxy] {redact(msg)}", file=sys.stderr, flush=True)


@dataclass(frozen=True)
class Decision:
    approved: bool
    reason: str
    note: str = ""  # sanitised operator note; only ever set on a human deny
    confine: dict | None = None  # a policy approval's {argument: "read" | "list" | "write"}: run it in a kernel-confined worker (D31, D32)


class BackendLink:
    def __init__(self, url: str, hello: dict[str, Any], *, call_timeout_s: float = 330.0, token: str | None = None,
                 margin_s: float = 30.0):
        self._headers = {"Authorization": f"Bearer {token}"} if token else None
        register_secret(token)
        if "?" in url:  # a legacy ?token= in the URL is a credential too
            from urllib.parse import parse_qs
            for v in parse_qs(url.split("?", 1)[1]).get("token", []):
                register_secret(v)
        self._url = url
        self._hello = hello
        self._base_timeout = call_timeout_s      # own SENTINEL_GATE_TIMEOUT_S + margin (config.gate_timeout_s)
        self._margin = margin_s
        self._call_timeout = call_timeout_s      # per connection: raised by the hub's hello_ack gate_timeout_s (_apply_ack)
        self._send_timeout = send_timeout_s()
        self._ws: Any = None
        self._connected = False
        self._ever_connected = False
        self._bg: set[asyncio.Task[Any]] = set()
        self._pending: dict[str, asyncio.Future[Decision]] = {}
        self.ready = asyncio.Event()
        self.fatal = asyncio.Event()
        self.fatal_reason = ""

    @property
    def connected(self) -> bool:
        return self._connected

    # ------------------------------------------------------------ connection
    async def run(self) -> None:
        delay = 0.5
        while not self.fatal.is_set():
            try:
                async with connect(self._url, open_timeout=5, max_size=1 << 20, additional_headers=self._headers) as ws:
                    await ws.send(json.dumps(self._hello))
                    first = _parse(await asyncio.wait_for(ws.recv(), 10))
                    ev = first.get("event") if first else None
                    if ev == "hello_reject":
                        reason = redact(str(first.get("reason", "unknown")))[:80]
                        if reason in ("duplicate_session_id", "log_unavailable") and self._ever_connected:
                            log(f"hello rejected ({reason}) after a reconnect; retrying")
                            raise ConnectionError(f"hello rejected on reconnect: {reason}")
                        self.fatal_reason = f"backend rejected hello: {reason}"
                        self.fatal.set()
                        return
                    if ev != "hello_ack":
                        raise ConnectionError("unexpected first frame from backend")
                    self._apply_ack(first)
                    self._ws, self._connected, self._ever_connected = ws, True, True
                    self.ready.set()
                    delay = 0.5
                    log(f"connected to {strip_query(self._url)}")
                    async for msg in ws:
                        self._on_frame(msg)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # connection refused, dropped, timeout, bad frame...
                if not self._ever_connected and self._is_auth_failure(e):
                    self.fatal_reason = ("backend refused the connection (unauthorized: close code 1008 / HTTP 401-403); "
                                         "check SENTINEL_AGENT_TOKEN and the proxy's allowed origin")
                    self.fatal.set()
                    return
                log(f"backend link down: {type(e).__name__}: {e}")
            finally:
                self._drop()
            await asyncio.sleep(delay)
            delay = min(delay * 2, 10.0)

    @property
    def call_timeout_s(self) -> float:
        return self._call_timeout

    def _apply_ack(self, ack: dict) -> None:
        """The hub's gate timeout for THIS session (a tenant's gate_timeout_s may exceed our SENTINEL_GATE_TIMEOUT_S): the safety net
        waits max(own, hub) + margin, so it never denies "timeout" while an operator can still approve. A missing field (old hub) or
        anything but a finite number in (0, 86400] keeps the own value (D-NEXT robustness)."""
        hub = ack.get("gate_timeout_s")
        self._call_timeout = self._base_timeout
        if hub is None:
            return
        if isinstance(hub, bool) or not isinstance(hub, (int, float)) or not math.isfinite(hub) or not 0 < hub <= MAX_HUB_GATE_TIMEOUT_S:
            log(f"ignoring the hub's gate_timeout_s {str(hub)[:40]!r} (not a number of seconds in (0, {MAX_HUB_GATE_TIMEOUT_S:g}])")
            return
        self._call_timeout = max(self._base_timeout, float(hub) + self._margin)

    @staticmethod
    def _is_auth_failure(e: BaseException) -> bool:
        if isinstance(e, ConnectionClosed):
            rcvd = e.rcvd
            return rcvd is not None and rcvd.code == 1008
        if isinstance(e, InvalidStatus):
            return e.response.status_code in (401, 403)
        return False

    def _drop(self) -> None:
        self._connected = False
        self._ws = None
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_result(Decision(False, LOST))
        self._pending.clear()

    def _on_frame(self, msg: Any) -> None:
        frame = _parse(msg)
        if frame is None:
            log("ignoring malformed backend frame")
            return
        if frame.get("event") != "proxy_decision":
            log(f"ignoring backend event {str(frame.get('event'))[:40]!r}")
            return
        cid = frame.get("call_id")
        fut = self._pending.get(cid) if isinstance(cid, str) else None
        if fut is None or fut.done():
            log("ignoring decision for unknown call_id")
            return
        reason = frame.get("reason")
        reason = reason if isinstance(reason, str) and reason in _KNOWN_REASONS else "invalid"
        # Only the exact string "approve" approves, and only with a reason the hub approves with: an approve whose reason is
        # unknown, missing or a deny reason is MALFORMED, and malformed is a deny (DECISIONS.md D-NEXT robustness, B17).
        approved = frame.get("decision") == "approve"
        if approved and reason not in _APPROVE_REASONS:
            approved, reason = False, "invalid"
        # The note is honoured for human DENIALS only; never logged.
        note = clean_note(frame.get("note")) if (not approved and reason == "human") else ""
        confine = None
        if approved and reason == "policy" and "confine" in frame:
            confine = _confine_map(frame["confine"])
            if confine is None:                       # a malformed map is never run unconfined: deny
                approved, reason = False, "invalid"
        fut.set_result(Decision(approved, reason, note, confine))

    async def wait_started(self, timeout: float) -> None:
        """Wait up to `timeout` for the first hello_ack (or a fatal reject)."""
        waiters = [asyncio.ensure_future(self.ready.wait()), asyncio.ensure_future(self.fatal.wait())]
        try:
            await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for w in waiters:
                w.cancel()

    # ------------------------------------------------------------ calls
    async def decide(self, call: dict[str, Any]) -> Decision:
        ws = self._ws
        if not self._connected or ws is None:
            return Decision(False, UNREACHABLE)
        cid = call["call_id"]
        frame = json.dumps(call)
        if len(frame.encode()) > MAX_FRAME_BYTES:      # deny THIS call only; sending it would make the hub drop the whole link (and every other pending call)
            return Decision(False, TOO_LARGE)
        fut: asyncio.Future[Decision] = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        try:
            if not await self._send(ws, frame):
                return Decision(False, LOST)
            return await asyncio.wait_for(asyncio.shield(fut), self._call_timeout)  # shield: wait_for must not cancel fut
        except asyncio.TimeoutError:
            self._cancel_upstream(ws, cid, fut, "timeout")
            return Decision(False, "timeout")
        except asyncio.CancelledError:
            self._cancel_upstream(ws, cid, fut, "cancelled")
            raise
        finally:
            self._pending.pop(cid, None)

    def _cancel_upstream(self, ws: Any, call_id: str, fut: "asyncio.Future[Decision]", reason: str) -> None:
        """Tell the hub we dropped a call we were still waiting on. Best effort, never raises, never blocks.

        Skipped when a decision/loss already resolved the call or the connection it was sent on is gone.
        """
        if fut.done() or not self._connected or self._ws is not ws:
            return
        frame = json.dumps({"event": "proxy_cancel", "call_id": call_id, "reason": reason})
        task = asyncio.get_running_loop().create_task(self._send(ws, frame))
        self._bg.add(task)
        task.add_done_callback(self._bg.discard)

    async def _send(self, ws: Any, data: str) -> bool:
        """Send with a bound. On failure/timeout kill the socket, deny everything in flight, reconnect."""
        try:
            await asyncio.wait_for(ws.send(data), self._send_timeout)
            return True
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log(f"send to backend failed ({type(e).__name__}); closing connection")
            if self._ws is ws:
                self._drop()  # denies in-flight calls immediately
            try:
                ws.transport.abort()  # do not wait for a graceful close on a half-dead socket
            except Exception:
                pass
            return False

    async def send_result(self, call_id: str, status: str, summary: str, writes: list | None = None) -> None:
        """`writes` (D32): the audit record of each auto-allowed write the call made (path, inode, digests, before-image); omitted when there is none."""
        ws = self._ws
        if ws is None:
            return
        frame = {"event": "proxy_result", "call_id": call_id, "status": status, "summary": summary}
        if writes:
            frame["writes"] = writes
        await self._send(ws, json.dumps(frame))


def _confine_map(v: Any) -> dict[str, str] | None:
    if not isinstance(v, dict) or not 0 < len(v) <= 20:
        return None
    if not all(isinstance(k, str) and 0 < len(k) <= 200 and x in ("read", "list", "write") for k, x in v.items()):
        return None
    return dict(v)


def _parse(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, str):
        return None
    try:
        v = json.loads(msg)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None
