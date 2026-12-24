"""MCP server (toward the agent) + MCP clients (toward downstream servers) with the approval gate."""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import anyio

import mcp_types as types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.lowlevel.server import Server
from mcp.shared.exceptions import MCPError

from sentinel_proxy.backend import BackendLink, log
from sentinel_proxy import confine, sandbox
from sentinel_proxy.config import ConfigError, ProxyConfig, ServerConfig, _env_seconds, build_name_map, is_auto, scrub, summarize


class SandboxRefused(Exception):
    """A sandboxed server cannot be started with the requested boundary (fail closed; exit code 4)."""


INIT_TIMEOUT_ENV = "SENTINEL_PROXY_INIT_TIMEOUT_S"
DEFAULT_INIT_TIMEOUT_S = 30.0


def init_timeout_s() -> float:
    """Startup bound for EACH of a downstream's `initialize` and `tools/list` (SENTINEL_PROXY_INIT_TIMEOUT_S, default 30 s, a finite
    number > 0; anything else => the default, said on stderr). Without it a server that never answers hung startup forever
    (DECISIONS.md D-NEXT robustness, B19)."""
    return _env_seconds(INIT_TIMEOUT_ENV, DEFAULT_INIT_TIMEOUT_S)


class Downstream:
    def __init__(self, name: str):
        self.name = name
        self.session: ClientSession | None = None
        self.tools: list[types.Tool] = []
        self.dead = False
        self.status: dict[str, Any] | None = None  # trampoline status of the startup / session process
        self.confinable, self.confine_why = False, "not started"   # can its auto-allowed path calls be kernel-confined (D31)


_STATUS_PREFIX = "SENTINEL_SANDBOX_STATUS "


def check_feasible(name: str, spec: dict) -> None:
    """Mirror of the trampoline's pre-check, done in the proxy so an impossible boundary never spawns anything."""
    info = sandbox.probe()
    abi, can_unshare = int(info.get("landlock_abi", 0)), bool(info.get("unshare_net", False))
    net, missing = spec["network"], []
    if abi < 1:
        missing.append("landlock_fs")
    if (net == "none" and not can_unshare and abi < 4) or (net == "loopback" and not can_unshare):
        missing.append("netns")
    if missing and spec["require"]:
        raise SandboxRefused(f"server {name!r}: this host cannot enforce {', '.join(missing)} "
                             f"(landlock_abi={abi}, unshare_net={can_unshare}); refusing to start (require=true)")


class StderrTap:
    """Child stderr -> pipe -> (status line captured, everything else forwarded to our stderr with secrets scrubbed)."""

    def __init__(self, label: str, secret_values=()):
        self.label, self.values = label, list(secret_values)
        r, w = os.pipe()
        self._rfile = os.fdopen(r, "rb", buffering=0)
        self.errlog = os.fdopen(w, "w")
        self.status: dict[str, Any] | None = None
        self.tail: list[str] = []
        self.status_seen = asyncio.Event()
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), self._rfile)
        self._task = asyncio.create_task(self._pump(reader))

    def close_write(self) -> None:
        try:
            self.errlog.close()
        except Exception:
            pass

    async def _pump(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                raw = await reader.readline()
                if not raw:
                    return
                line = scrub(raw.decode("utf-8", "replace").rstrip("\n"), self.values)
                if line.startswith(_STATUS_PREFIX) and self.status is None:
                    try:
                        st = json.loads(line[len(_STATUS_PREFIX):])
                        if isinstance(st, dict):
                            self.status = st
                            self.status_seen.set()
                            continue
                    except ValueError:
                        pass
                self.tail = (self.tail + [line[:300]])[-5:]
                print(f"[{self.label}] {line[:1000]}", file=sys.stderr, flush=True)
        except Exception:
            return

    async def wait_status(self, timeout: float = 2.0) -> None:
        try:
            await asyncio.wait_for(self.status_seen.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    async def finish(self) -> None:
        self.close_write()
        if self._task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(self._task), 1.0)
            except Exception:
                self._task.cancel()


def remove_sandbox_home(status: dict[str, Any] | None) -> None:
    """Delete the trampoline's private HOME (status `home`), and nothing else."""
    home = (status or {}).get("home")
    if not isinstance(home, str) or not home:
        return
    try:
        if (os.path.basename(home).startswith("sentinel-sbx-") and not os.path.islink(home) and os.path.isdir(home)
                and os.path.realpath(os.path.dirname(home)) == os.path.realpath(tempfile.gettempdir())):
            shutil.rmtree(home, ignore_errors=True)
    except OSError:
        pass


def _denied(reason: str, note: str = "") -> types.CallToolResult:
    text = f"Denied by SENTINEL: {reason}" + (f" (operator note: {note})" if note else "")
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


def _safe_summary(text: str, values, limit: int = 300) -> str:
    """Scrubbed, THEN one line of at most `limit` characters (a secret cut in two or with its line breaks gone is not recognised any more);
    scrubbed again, because joining lines can complete a value that has a space where the text had a line break."""
    return scrub(summarize(scrub(text, values), limit), values)


def _summary(res: types.CallToolResult, values=()) -> str:
    parts = [c.text for c in res.content if isinstance(c, types.TextContent)]
    return _safe_summary(" ".join(parts) or f"[{len(res.content)} non-text content block(s)]", values)


class Proxy:
    def __init__(self, cfg: ProxyConfig, link: BackendLink | None = None):
        self.cfg = cfg
        self.link = link
        self.downstreams: dict[str, Downstream] = {}
        self.names: dict[str, tuple[str, str]] = {}
        self.exposed_tools: list[types.Tool] = []
        self._by_orig: dict[tuple[str, str], types.Tool] = {}
        self._taps: list[StderrTap] = []  # session servers' taps (for emergency_stop)

    # ------------------------------------------------------------ spawning
    @asynccontextmanager
    async def open_session(self, sc: ServerConfig, *, secrets: dict[str, str] | None = None, label: str = "",
                           spec: dict | None = None):
        """Spawn one (possibly sandboxed) server and yield (ClientSession, StderrTap). Always kills it on exit and
        removes its private HOME. `secrets` ({ENV_NAME: value}) are put in the PROCESS environment only. `spec` replaces the
        server's sandbox (a confined worker's narrowed spec)."""
        secrets = secrets or {}
        tap = StderrTap(label or sc.name, secrets.values())
        try:
            if spec is not None or sc.sandbox is not None:
                spec = dict(spec if spec is not None else sc.sandbox)
                spec["env_allow"] = list(dict.fromkeys([*spec["env_allow"], *secrets]))
                command, args, env = sandbox.sandbox_params(spec, sc.command, list(sc.args), {**sc.env, **secrets})
                params = StdioServerParameters(command=command, args=args, env=env, cwd=sc.cwd)
            else:
                params = StdioServerParameters(command=sc.command, args=list(sc.args), env=sc.env or None, cwd=sc.cwd)
            await tap.start()
            async with stdio_client(params, errlog=tap.errlog) as (r, w):
                tap.close_write()  # the child holds its own copy
                async with ClientSession(r, w) as session:
                    yield session, tap
        finally:
            await tap.finish()
            remove_sandbox_home(tap.status)
            tap.close_write()

    async def _enter_session(self, stack: AsyncExitStack, sc: ServerConfig) -> tuple[ClientSession, StderrTap]:
        session, tap = await stack.enter_async_context(self.open_session(sc))
        self._taps.append(tap)
        return session, tap

    def _check_status(self, sc: ServerConfig, tap: StderrTap) -> None:
        if sc.sandbox is None:
            return
        st = tap.status
        if st is None:
            if sc.sandbox["require"]:
                raise SandboxRefused(f"server {sc.name!r}: the sandbox reported no status; refusing to use it")
            return
        if st.get("missing") and sc.sandbox["require"]:
            raise SandboxRefused(f"server {sc.name!r}: sandbox layers missing: {', '.join(map(str, st['missing']))}")

    async def _discover(self, session: ClientSession) -> list[types.Tool]:
        tools: list[types.Tool] = []
        cursor = None
        while True:
            res = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
            tools.extend(res.tools)
            cursor = res.next_cursor
            if not cursor:
                return tools

    def _startup_failure(self, sc: ServerConfig, tap: StderrTap | None, e: Exception) -> Exception:
        tail = " | ".join(tap.tail) if tap else ""
        if sc.sandbox is not None and "sentinel-sandbox:" in tail and "command not found" not in tail:
            return SandboxRefused(f"server {sc.name!r}: the sandbox refused to start it: {tail[:400]}")
        return DownstreamStartError(f"downstream server {sc.name!r} failed to start: {type(e).__name__}: {e}")

    async def _handshake(self, sc: ServerConfig, session: ClientSession, bound: float) -> list[types.Tool]:
        """`initialize` then `tools/list`, EACH bounded by `bound` seconds: a server that never answers is a startup failure that names
        the server, the step and the variable, never a hang (B19)."""
        tools: list[types.Tool] = []
        for step in ("initialize", "tools/list"):
            with anyio.move_on_after(bound) as scope:     # only OUR bound expiring is "did not answer"; a TimeoutError the session
                if step == "initialize":                    # raises itself propagates as an ordinary startup failure
                    await session.initialize()
                else:
                    tools = await self._discover(session)
            if scope.cancelled_caught:
                raise DownstreamStartError(f"downstream server {sc.name!r} did not answer {step} within {bound:g} s "
                                           f"(raise {INIT_TIMEOUT_ENV} if it is just slow to start)")
        return tools

    async def start_downstreams(self, stack: AsyncExitStack) -> None:
        bound = init_timeout_s()
        for name, sc in self.cfg.servers.items():
            d = Downstream(name)
            if sc.sandbox is not None:
                check_feasible(name, sc.sandbox)
            tap: StderrTap | None = None
            try:
                if sc.lifecycle == "per_call":
                    # keyless worker, only for tools/list; then closed (kills it and removes its HOME)
                    async with self.open_session(sc, label=f"{name}:startup") as (session, tap):
                        d.tools = await self._handshake(sc, session, bound)
                        await tap.wait_status()
                        d.status = tap.status
                        self._check_status(sc, tap)
                else:
                    session, tap = await self._enter_session(stack, sc)
                    d.session = session
                    d.tools = await self._handshake(sc, session, bound)
                    await tap.wait_status()
                    d.status = tap.status
                    self._check_status(sc, tap)
            except (SandboxRefused, DownstreamStartError):
                raise
            except BaseExceptionGroup as eg:          # raised inside the transport's task group (per_call): keep the clear error
                for kind in (SandboxRefused, DownstreamStartError):
                    sub, _ = eg.split(kind)
                    if sub is not None:
                        raise _first_leaf(sub) from eg
                raise self._startup_failure(sc, tap, eg) from eg
            except Exception as e:
                raise self._startup_failure(sc, tap, e) from e
            d.confinable, d.confine_why = confine.server_confinable(sc)
            if not d.confinable:
                log(f"server {name!r}: path allows are asked ({d.confine_why}): auto-allowed path calls need a sandbox with runtime")
            self.downstreams[name] = d
        self.names = build_name_map(
            {n: (self.cfg.servers[n].prefix, [t.name for t in d.tools]) for n, d in self.downstreams.items()}
        )
        for entry in self.cfg.auto_approve:
            srv, _, tool = entry.partition(":")
            if tool != "*" and tool not in {t.name for t in self.downstreams[srv].tools}:
                log(f"WARNING: auto_approve entry {entry!r} matches no tool; it will never match")
        for ex, (srv, orig) in self.names.items():
            tool = next(t for t in self.downstreams[srv].tools if t.name == orig)
            self._by_orig[(srv, orig)] = tool
            self.exposed_tools.append(tool.model_copy(update={"name": ex}))
        for n, b in self.boundary().items():
            log(f"boundary {n}: lifecycle={b['lifecycle']} network={b['network']} layers={b['layers']} "
                f"missing={b['missing']} secrets={b['secrets']}")

    def emergency_stop(self) -> None:
        """Hard stop for a fatal error while serving: SIGKILL our child processes, remove sandbox HOMEs. Best effort."""
        import signal

        try:
            for task in os.listdir("/proc/self/task"):
                with open(f"/proc/self/task/{task}/children") as f:
                    for pid in f.read().split():
                        try:
                            os.kill(int(pid), signal.SIGKILL)
                        except OSError:
                            pass
        except OSError:
            pass
        for tap in self._taps:
            remove_sandbox_home(tap.status)

    def boundary(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for name, sc in self.cfg.servers.items():
            st = self.downstreams[name].status if name in self.downstreams else None
            if sc.sandbox is None:
                layers, missing, network = [], [], "host"
            else:
                layers = [x for x in (st or {}).get("layers", []) if isinstance(x, str)]
                missing = [x for x in (st or {}).get("missing", []) if isinstance(x, str)]
                network = sc.sandbox["network"]
            d = self.downstreams.get(name)
            out[name] = {"lifecycle": sc.lifecycle, "layers": layers, "missing": missing, "network": network,
                         "secrets": list(sc.secrets), "confinable": bool(d and d.confinable),
                         "confine_why": d.confine_why if d else "not started"}
        return out

    def build_server(self) -> Server:
        async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            return types.ListToolsResult(tools=list(self.exposed_tools))

        async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            return await self.call(params.name, params.arguments)

        return Server("sentinel-proxy", on_list_tools=on_list_tools, on_call_tool=on_call_tool)

    # ------------------------------------------------------------ calls
    async def call(self, name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        target = self.names.get(name)
        if target is None:
            raise MCPError(types.INVALID_PARAMS, "Unknown tool")  # no backend contact
        server, orig = target
        sc = self.cfg.servers[server]
        d = self.downstreams[server]
        per_call = sc.lifecycle == "per_call"
        if not per_call and (d.dead or d.session is None):
            return _error(f"Downstream server {server!r} is not running")
        args = arguments or {}
        ro = self._by_orig[(server, orig)].annotations
        auto = is_auto(self.cfg, server, orig, ro.read_only_hint if ro else None)
        secrets_used = sc.secrets_for(orig) if per_call else []
        call_id = uuid.uuid4().hex
        frame = {"event": "proxy_call", "call_id": call_id, "server": server, "tool": orig, "args": args, "auto": auto,
                 "secrets_used": secrets_used}
        frame.update(await _precheck(args, sc, d.confinable, self.cfg.undo_dir))
        decision = await self.link.decide(frame)
        if not decision.approved:
            return _denied(decision.reason, decision.note)
        if decision.reason == "policy" and decision.confine and "write" in decision.confine.values():
            # belt and braces (D32): a write the PROXY did not vouch for itself (an existing plain file with one name, beneath a write directory, a
            # before-image possible) is never run, whatever the hub says: confinable can only make a decision stricter
            if set(decision.confine) != {"path"} or frame.get("write_confinable") is not True or not d.confinable:
                await self.link.send_result(call_id, "error", "write_unsupported")
                return _denied("write_unsupported")
        if decision.reason == "policy" and not decision.confine and confine.has_path_values(args):
            # belt and braces against a hub that auto-allows a path call without a confine map: never run it unconfined
            await self.link.send_result(call_id, "error", "unconfined")
            return _denied("unconfined")
        if per_call or decision.confine:
            return await self._call_worker(sc, call_id, orig, args, secrets_used, decision.confine)
        try:
            res = await d.session.call_tool(orig, args)
        except MCPError as e:
            if _is_closed(e):                                    # the SDK reports a dead pipe as an MCP error: the downstream is gone
                d.dead = True
            await self.link.send_result(call_id, "error", summarize(e.error.message))
            return _error(f"Downstream server {server!r} returned an error: {summarize(e.error.message, 500)}")
        except Exception as e:  # process died / pipe closed
            d.dead = True
            log(f"downstream {server!r} failed: {type(e).__name__}: {e}")
            await self.link.send_result(call_id, "error", f"downstream failed: {type(e).__name__}")
            return _error(f"Downstream server {server!r} failed: {type(e).__name__}")
        await self.link.send_result(call_id, "error" if res.is_error else "ok", _summary(res))
        return res

    async def _call_worker(self, sc: ServerConfig, call_id: str, tool: str, args: dict[str, Any],
                           secret_names: list[str], confine_map: dict | None = None) -> types.CallToolResult:
        """One approved call = one fresh sandboxed worker that holds only this call's secrets and is always killed. With `confine_map`
        (a policy approval, D31) the worker's spec is narrowed to the exact grants, and its status must prove it before `call_tool`. A `write`
        grant (D32) is made only after the proxy has copied the file (the before-image) and the status must name the same inode, one name."""
        spec = None
        snaps: list = []
        if confine_map:
            if not self.downstreams[sc.name].confinable:
                await self.link.send_result(call_id, "error", "confine_failed")
                return _denied("confine_failed")
            grants = confine.grant_specs(args, confine_map, sc)
            write_grants = [g for g in grants if g[2] == "write"]
            if ("write" in confine_map.values()) != bool(write_grants):
                await self.link.send_result(call_id, "error", "write_unsupported")
                return _denied("write_unsupported")
            if write_grants:
                try:
                    snaps = await asyncio.to_thread(self._take_snapshots, write_grants, args, call_id)
                except confine.SnapshotError as e:
                    if os.environ.get(confine.FORCE_ENV) != "force_true":       # test knob: the kernel decides; the status check still holds
                        log(f"no before-image for {sc.name!r} ({e}); call refused")
                        await self.link.send_result(call_id, "error", "confine_failed")
                        return _denied("confine_failed")
            spec = confine.confined_spec(sc.sandbox, grants)
        values: dict[str, str] = {}
        for n in secret_names:  # read NOW, from the proxy's own environment
            v = os.environ.get(sc.secrets[n]["from_env"])
            if not v:
                self._drop_undo(snaps, call_id)
                await self.link.send_result(call_id, "error", "secret_unavailable")
                return _denied("secret_unavailable")
            values[n] = v
        vals = list(values.values())
        timed_out = unconfined = sent = False
        try:
            async with self.open_session(sc, secrets=values, label=f"{sc.name}:call", spec=spec) as (session, tap):
                try:  # caught INSIDE the transport's task group, or it would surface as an ExceptionGroup
                    with anyio.fail_after(sc.call_timeout_s):
                        await session.initialize()
                        if spec is not None:
                            await tap.wait_status()
                            unconfined = not (confine.status_ok(tap.status) and confine.write_status_ok(tap.status, snaps))
                        if not unconfined:
                            sent = True
                            res = await session.call_tool(tool, args)
                except TimeoutError:
                    timed_out = True
        except TimeoutError:
            timed_out = True
        except Exception as exc:
            e = _unwrap(exc)                  # the worker's JSON-RPC error arrives wrapped in the transport's task-group ExceptionGroup
            if isinstance(e, TimeoutError):
                timed_out = True
            elif isinstance(e, MCPError):
                msg = _safe_summary(e.error.message, vals, 500)
                await self._send_result(call_id, "error", msg[:300], snaps, sent)
                return _error(f"Downstream server {sc.name!r} returned an error: {msg}")
            else:
                log(f"worker for {sc.name!r} failed: {type(e).__name__}")
                await self._send_result(call_id, "error", f"worker failed: {type(e).__name__}", snaps, sent)
                return _error(f"Downstream server {sc.name!r} failed: {type(e).__name__}")
        if unconfined:                       # the worker was killed when the session closed; call_tool was never sent
            log(f"worker for {sc.name!r}: its status does not prove the confinement; call refused")
            await self._send_result(call_id, "error", "confine_failed", snaps, False)
            return _denied("confine_failed")
        if timed_out:
            await self._send_result(call_id, "error", "worker timed out", snaps, sent)
            return _error(f"Downstream server {sc.name!r}: worker timed out")
        await self._send_result(call_id, "error" if res.is_error else "ok", _summary(res, vals), snaps, sent)
        return res

    def _take_snapshots(self, write_grants: list, args: dict, call_id: str) -> list:
        """The before-image of every write grant, taken by the proxy before the worker exists (all or nothing)."""
        snaps: list = []
        try:
            confine.prune_undo(self.cfg.undo_dir, protect=call_id)          # only what is past the retention window
            for n, (base, rel, _right) in enumerate(write_grants):
                snaps.append(confine.take_snapshot(base, rel, args.get("path"), self.cfg.undo_dir, call_id, n))
        except confine.SnapshotError:
            self._drop_undo(snaps, call_id)
            raise
        return snaps

    def _drop_undo(self, snaps: list, call_id: str) -> None:
        """The copy of a call that never ran is not an audit record: remove it (only this call's own directory)."""
        if snaps and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", call_id):
            shutil.rmtree(os.path.join(self.cfg.undo_dir, call_id), ignore_errors=True)

    async def _send_result(self, call_id: str, status: str, summary: str, snaps: list, sent: bool) -> None:
        """The result for the hub. After a write grant: `writes`, the record of what the name leads to now, whether or not the call returned (a
        timed out or crashed worker may have written); when `call_tool` was never sent nothing was written and the copy is removed."""
        writes = None
        if snaps and sent:
            writes = await asyncio.to_thread(lambda: [confine.write_record(s, confine.after_image(s)) for s in snaps])
        elif snaps:
            self._drop_undo(snaps, call_id)
        if writes:
            await self.link.send_result(call_id, status, summary, writes=writes)
        else:
            await self.link.send_result(call_id, status, summary)


def _unwrap(exc: BaseException) -> BaseException:
    """The one real exception inside (nested) ExceptionGroups, or the group itself when there is more than one."""
    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    return exc


def _is_closed(e: MCPError) -> bool:
    """The SDK's error for a downstream whose pipe closed (the process died); an ordinary tool error is not this."""
    return e.error.message.strip().lower() == "connection closed"


async def _precheck(args: dict[str, Any], sc: ServerConfig, server_ok: bool, undo_dir: str = "") -> dict[str, Any]:
    """proxy_call fields (D31): `confinable` (the server can be confined and the precheck found no symlink, escape or excess), `links` and
    `links_lexical` (where a symlinked value leads in the kernel's order / with `..` resolved first; display only). A slow filesystem cannot stall the call: past PRECHECK_TIMEOUT_S it is `confinable: false` (a human is asked). The
    thread is not stopped by the timeout; that only costs a thread, never an allow."""
    try:
        ok, links, lexical = await asyncio.wait_for(asyncio.to_thread(confine.precheck, args, sc), PRECHECK_TIMEOUT_S)
    except Exception:
        ok, links, lexical = False, {}, {}
    out = {"confinable": bool(server_ok and ok), **({"links": links} if links else {}),
           **({"links_lexical": lexical} if links and lexical else {})}
    if confine.is_write_shaped(args):                       # D32: can THIS write be an overwrite of one existing plain file with a before-image
        try:
            wok, why = await asyncio.wait_for(asyncio.to_thread(confine.write_check, args, sc, undo_dir), PRECHECK_TIMEOUT_S)
        except Exception:
            wok, why = False, "bad_path"
        out["write_confinable"] = bool(server_ok and wok)
        if not out["write_confinable"]:
            out["write_why"] = why if why in confine.WRITE_WHYS else "unsupported"
    return out


PRECHECK_TIMEOUT_S = 2.0


class DownstreamStartError(Exception):
    pass


def _first_leaf(eg: BaseExceptionGroup) -> BaseException:
    e: BaseException = eg
    while isinstance(e, BaseExceptionGroup):
        e = e.exceptions[0]
    return e


__all__ = ["Proxy", "DownstreamStartError", "SandboxRefused", "ConfigError"]
