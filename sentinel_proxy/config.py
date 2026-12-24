"""Pure config loading / validation and routing logic (no I/O except reading the file)."""
from __future__ import annotations

import json
import math
import os
import re
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any

DEFAULT_BACKEND = "ws://127.0.0.1:8080/proxy/ws"
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_AUTO_RE = re.compile(r"^([A-Za-z0-9._-]{1,40}):(\*|[^:*\s][^:\s]*)$")
_TOP_KEYS = {"session_id", "backend", "servers", "auto_approve", "undo_dir"}
_SERVER_KEYS = {"command", "args", "env", "cwd", "prefix", "trust_read_only_hint", "sandbox", "lifecycle", "secrets",
                "call_timeout_s"}
_SECRET_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_HOST_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
LIFECYCLES = ("session", "per_call")


class ConfigError(Exception):
    """Invalid configuration; message is user-facing (one problem per line)."""


@dataclass(frozen=True)
class ServerConfig:
    name: str
    command: str
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    prefix: str = ""
    trust_read_only_hint: bool = False
    sandbox: dict | None = None  # validated sandbox spec (sandbox.validate_spec) or None = unsandboxed
    lifecycle: str = "session"
    secrets: dict = field(default_factory=dict)  # {ENV_NAME: {"from_env": HOST_VAR, "tools": (tool, ...)}}
    call_timeout_s: float = 60.0

    def secrets_for(self, tool: str) -> list[str]:
        """ENV_NAMEs a call to `tool` (ORIGINAL name) will receive, in config order."""
        return [n for n, s in self.secrets.items() if tool in s["tools"]]


@dataclass(frozen=True)
class ProxyConfig:
    session_id: str
    backend: str
    servers: dict[str, ServerConfig]
    auto_approve: tuple[str, ...] = ()
    undo_dir: str = ""          # where the before-images of auto-allowed writes are kept (D32); outside every confinable server's `sandbox.write`


def posixpath_norm(p: str) -> str:
    import posixpath
    return posixpath.normpath(p)


def default_undo_dir() -> str:
    """`<state>/undo`: $SENTINEL_PROXY_STATE_DIR, else $XDG_STATE_HOME/sentinel-proxy, else ~/.local/state/sentinel-proxy."""
    state = os.environ.get("SENTINEL_PROXY_STATE_DIR")
    if state and os.path.isabs(state):
        return os.path.join(os.path.normpath(state), "undo")
    xdg = os.environ.get("XDG_STATE_HOME")
    base = xdg if xdg and os.path.isabs(xdg) else os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(os.path.normpath(base), "sentinel-proxy", "undo")


def _undo_dir_error(v: Any) -> str:
    if not isinstance(v, str) or not v or not v.startswith("/") or "\x00" in v or ".." in v.split("/") or os.path.normpath(v) == "/":
        return "undo_dir: must be an absolute directory path (not '/', no '..')"
    return ""


def _covers(a: str, b: str) -> bool:
    """`a` equals `b` or is an ancestor of it (normalised absolute paths)."""
    return a == "/" or b == a or b.startswith(a + "/")


def _write_guard(servers: dict, undo_dir: str, config_path: "str | tuple | None", errors: list[str]) -> None:
    """A `sandbox.write` directory of a CONFINABLE server (one with `runtime`: its auto-allowed writes are real) may not be, contain or lie
    inside the undo store, and may not contain the proxy's own config file: an auto-write of either is privilege escalation. A server that
    cannot be confined has no auto-write, so its (possibly broad) write directories are not judged."""
    import posixpath
    undo = posixpath.normpath(undo_dir)
    if isinstance(config_path, str):
        config_path = (config_path,)
    for name, sc in servers.items():
        sb = sc.sandbox
        if not sb or not sb.get("runtime"):
            continue
        for d in sb.get("write") or []:
            n = posixpath.normpath(d)
            if _covers(n, undo) or _covers(undo, n):
                errors.append(f"servers.{name}.sandbox.write: {n!r} is, contains or lies inside the undo store {undo!r} (before-images of auto-allowed "
                              f"writes; this server has `runtime`, so its writes can be auto-allowed). Fix: add \"undo_dir\": \"/some/directory/outside/every/"
                              f"write/directory\" at the top level of proxy.json (or set SENTINEL_PROXY_STATE_DIR to such a directory), or narrow this write "
                              f"directory; a server without `runtime` is not checked")
            if config_path and any(_covers(n, c) for c in config_path):
                errors.append(f"servers.{name}.sandbox.write: {n!r} contains the proxy config file {config_path[0]!r} (an auto-allowed write of it "
                              f"would be privilege escalation; a symlinked config is judged by the file it names too); keep the config outside every write directory")


def valid_session_id(value: Any) -> bool:
    return isinstance(value, str) and _ID_RE.fullmatch(value) is not None


def new_session_id() -> str:
    return "proxy-" + uuid.uuid4().hex[:6]


def valid_backend_url(value: Any) -> bool:
    return isinstance(value, str) and re.match(r"^wss?://[^\s/?#]+(/[^\s?#]*)?(\?[^\s#]*)?$", value) is not None


def with_token(url: str, token: str | None) -> str:
    """Set ?token= (url-quoted) from the env token, replacing any token already in the URL.

    No token => URL returned unchanged.
    """
    if not token:
        return url
    from urllib.parse import quote

    base, _, query = url.partition("?")
    kept = [p for p in query.split("&") if p and p.split("=", 1)[0] != "token"]
    kept.append(f"token={quote(token, safe='')}")
    return base + "?" + "&".join(kept)


def strip_query(url: str) -> str:
    """URL without its query string (safe to log; the query may hold the token)."""
    return url.split("?", 1)[0]


def parse_config(raw: Any, *, session_id_override: str | None = None, backend_override: str | None = None,
                 config_path: str | None = None) -> ProxyConfig:
    errors: list[str] = []
    if not isinstance(raw, dict):
        raise ConfigError("config: top level must be a JSON object")
    for k in sorted(set(raw) - _TOP_KEYS):
        errors.append(f"config: unknown key {k!r}")

    sid = session_id_override if session_id_override is not None else raw.get("session_id")
    if sid is None:
        sid = new_session_id()
    elif not valid_session_id(sid):
        errors.append(f"session_id: {sid!r} must match ^[A-Za-z0-9._-]{{1,40}}$")

    backend = backend_override if backend_override is not None else raw.get("backend", DEFAULT_BACKEND)
    if not valid_backend_url(backend):
        errors.append("backend: must be a ws:// or wss:// URL")

    servers: dict[str, ServerConfig] = {}
    raw_servers = raw.get("servers")
    if not isinstance(raw_servers, dict) or not raw_servers:
        errors.append("servers: must be a non-empty object mapping name -> server config")
    else:
        for name, s in raw_servers.items():
            if not _ID_RE.fullmatch(name):
                errors.append(f"servers.{name}: server name must match ^[A-Za-z0-9._-]{{1,40}}$")
                continue
            sc = _parse_server(name, s, errors)
            if sc is not None:
                servers[name] = sc

    auto: list[str] = []
    raw_auto = raw.get("auto_approve", [])
    if not isinstance(raw_auto, list):
        errors.append("auto_approve: must be a list of 'server:tool' / 'server:*' strings")
    else:
        for e in raw_auto:
            m = _AUTO_RE.fullmatch(e) if isinstance(e, str) else None
            if m is None:
                errors.append(f"auto_approve: {e!r} must look like 'server:tool' or 'server:*'")
            elif isinstance(raw_servers, dict) and m.group(1) not in raw_servers:
                errors.append(f"auto_approve: {e!r} refers to unknown server {m.group(1)!r}")
            else:
                auto.append(e)

    undo_dir = default_undo_dir()
    if "undo_dir" in raw:
        why = _undo_dir_error(raw["undo_dir"])
        if why:
            errors.append(why)
        else:
            undo_dir = os.path.normpath(raw["undo_dir"])
    if not errors:
        _write_guard(servers, undo_dir, tuple(dict.fromkeys(posixpath_norm(x) for x in (os.path.abspath(config_path), os.path.realpath(config_path)))) if config_path else None, errors)
    if errors:
        raise ConfigError("\n".join(errors))
    return ProxyConfig(session_id=sid, backend=backend, servers=servers, auto_approve=tuple(auto), undo_dir=undo_dir)


def _parse_server(name: str, s: Any, errors: list[str]) -> ServerConfig | None:
    where = f"servers.{name}"
    if not isinstance(s, dict):
        errors.append(f"{where}: must be an object")
        return None
    n0 = len(errors)
    for k in sorted(set(s) - _SERVER_KEYS):
        errors.append(f"{where}: unknown key {k!r}")
    command = s.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{where}.command: required non-empty string")
    args = s.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        errors.append(f"{where}.args: must be a list of strings")
    env = s.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        errors.append(f"{where}.env: must be an object of string -> string")
    cwd = s.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        errors.append(f"{where}.cwd: must be a non-empty string")
    prefix = s.get("prefix", "")
    if prefix is None:
        prefix = ""
    if not isinstance(prefix, str) or (prefix and not _PREFIX_RE.fullmatch(prefix)):
        errors.append(f"{where}.prefix: must match ^[A-Za-z0-9._-]{{1,40}}$")
    trust = s.get("trust_read_only_hint", False)
    if not isinstance(trust, bool):
        errors.append(f"{where}.trust_read_only_hint: must be true or false")
    sandbox_spec = None
    if s.get("sandbox") is not None:
        from sentinel_proxy.sandbox import SandboxSpecError, validate_spec

        try:
            sandbox_spec = validate_spec(s["sandbox"])
        except SandboxSpecError as e:
            errors.append(f"{where}.sandbox: {e}")
    lifecycle = s.get("lifecycle", "session")
    if not isinstance(lifecycle, str) or lifecycle not in LIFECYCLES:
        errors.append(f"{where}.lifecycle: must be one of {', '.join(LIFECYCLES)}")
        lifecycle = "session"
    secrets = _parse_secrets(where, s.get("secrets", {}), errors)
    if secrets:
        if lifecycle != "per_call":
            errors.append(f"{where}.secrets: require lifecycle \"per_call\" (a long-lived process would keep them)")
        if sandbox_spec is None:
            errors.append(f"{where}.secrets: require a \"sandbox\"")
    timeout = s.get("call_timeout_s", 60)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (1 <= timeout <= 600):
        errors.append(f"{where}.call_timeout_s: must be a number between 1 and 600")
        timeout = 60
    if len(errors) > n0:
        return None
    return ServerConfig(name, command, tuple(args), dict(env), cwd, prefix, trust, sandbox_spec, lifecycle, secrets,
                        float(timeout))


def _parse_secrets(where: str, raw: Any, errors: list[str]) -> dict:
    if not isinstance(raw, dict):
        errors.append(f"{where}.secrets: must be an object {{ENV_NAME: {{\"from_env\": HOST_VAR, \"tools\": [...]}}}}")
        return {}
    out: dict = {}
    for name, spec in raw.items():
        w = f"{where}.secrets.{str(name)[:64]}"
        if not isinstance(name, str) or not _SECRET_NAME_RE.fullmatch(name):
            errors.append(f"{w}: secret name must match ^[A-Z_][A-Z0-9_]{{0,63}}$")
            continue
        if not isinstance(spec, dict) or set(spec) - {"from_env", "tools"}:
            errors.append(f"{w}: must be an object with exactly the keys from_env and tools")
            continue
        src, tools = spec.get("from_env"), spec.get("tools")
        ok = True
        if not isinstance(src, str) or not _HOST_VAR_RE.fullmatch(src):
            errors.append(f"{w}.from_env: must be a host environment variable name")
            ok = False
        if (not isinstance(tools, list) or not tools
                or not all(isinstance(t, str) and t.strip() for t in tools)):
            errors.append(f"{w}.tools: must be a non-empty list of non-empty strings")
            ok = False
        if ok:
            out[name] = {"from_env": src, "tools": tuple(dict.fromkeys(tools))}
    return out


MIN_SECRET_LINE = 4      # a line of a multi-line secret this long or longer is secret on its own ("}" is not)


def scrub(text: str, values) -> str:
    """Replace every secret VALUE in `text` (longest first) so it can be logged / sent to the hub. Each line of a multi-line value (a PEM key)
    is replaced on its own too: stderr arrives line by line, and a text may show the value with other line ends. Scrub BEFORE cutting a
    text: what is left of a value that was cut in two is not recognised (D45)."""
    parts = {v for v in values if v}
    parts |= {x.strip() for v in parts for x in v.splitlines() if len(x.strip()) >= MIN_SECRET_LINE and x.strip() != v}
    for v in sorted(parts, key=len, reverse=True):
        text = text.replace(v, "[REDACTED]")
    return text


def _no_duplicate_keys(pairs: list) -> dict:
    """json's default keeps the LAST of two equal keys, silently: a second "sandbox": null would drop the first one."""
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ConfigError(f"duplicate key {k!r}")
        out[k] = v
    return out


def load_config_file(path: str, **overrides: Any) -> ProxyConfig:
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f, object_pairs_hook=_no_duplicate_keys)
    except ConfigError as e:
        raise ConfigError(f"config {path!r}: {e}") from None
    except OSError as e:
        raise ConfigError(f"cannot read config {path!r}: {e.strerror or e}") from None
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"config {path!r} is not valid JSON: {e}") from None
    return parse_config(raw, config_path=path, **overrides)


# ---------------------------------------------------------------- routing


def is_auto_listed(auto_approve: tuple[str, ...] | list[str], server: str, tool: str) -> bool:
    """Exact 'server:tool' or 'server:*' match on the ORIGINAL tool name."""
    return f"{server}:{tool}" in auto_approve or f"{server}:*" in auto_approve


def is_auto(cfg: ProxyConfig, server: str, tool: str, read_only_hint: bool | None) -> bool:
    if is_auto_listed(cfg.auto_approve, server, tool):
        return True
    sc = cfg.servers.get(server)
    return bool(sc is not None and sc.trust_read_only_hint and read_only_hint is True)


def exposed_name(prefix: str, tool: str) -> str:
    return f"{prefix}{tool}"


def build_name_map(tools_by_server: dict[str, tuple[str, list[str]]]) -> dict[str, tuple[str, str]]:
    """{server: (prefix, [tool names])} -> {exposed: (server, original)}. Collisions raise ConfigError."""
    out: dict[str, tuple[str, str]] = {}
    for server, (prefix, names) in tools_by_server.items():
        for t in names:
            ex = exposed_name(prefix, t)
            if ex in out:
                other = out[ex][0]
                raise ConfigError(
                    f"tool name collision: {ex!r} is exposed by both server {other!r} and server {server!r} "
                    "(set a distinct \"prefix\" on one of them)"
                )
            out[ex] = (server, t)
    return out


def clean_note(value: object, limit: int = 200) -> str:
    """Operator note -> single safe line (<= limit chars, ellipsis if cut). Non-str / empty => ""."""
    import unicodedata

    if not isinstance(value, str):
        return ""
    out = []
    for ch in value:
        if ch.isspace():
            out.append(" ")  # includes \n, \t, U+2028/2029, NBSP...
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            continue  # control, format (bidi, ZWJ...), surrogate, private, unassigned
        else:
            out.append(ch)
    text = " ".join("".join(out).split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "\u2026"
    return text


_CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def summarize(text: str, limit: int = 300) -> str:
    return _CTRL.sub(" ", text).strip()[:limit]


def _env_seconds(name: str, default: float, *, at_least: "float | None" = None) -> float:
    """A finite number of seconds from the environment: > 0, or >= `at_least` when given; anything else => `default`, said on stderr."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        v = float(raw)
    except ValueError:
        v = math.nan
    if not math.isfinite(v) or (v <= 0 if at_least is None else v < at_least):
        rule = "> 0" if at_least is None else f">= {at_least:g}"
        print(f"sentinel-proxy: {name}={raw[:40]!r} is not a finite number of seconds {rule}; using {default:g}", file=sys.stderr, flush=True)
        return default
    return v


MAX_HUB_GATE_TIMEOUT_S = 86400.0      # the largest gate timeout a tenant may set (server/identity.py gate_timeout_s): a bigger hub value is ignored


def gate_margin_s() -> float:
    """SENTINEL_PROXY_GATE_MARGIN_S (default 30): how long after the hub's deadline the proxy's own safety net fires. At least 1 s, so the
    hub always decides "timeout" first (D-NEXT robustness)."""
    return _env_seconds("SENTINEL_PROXY_GATE_MARGIN_S", 30.0, at_least=1.0)


def gate_timeout_s() -> float:
    """Proxy safety net before the hub says anything: SENTINEL_GATE_TIMEOUT_S + margin, both validated like the hub's
    server/gate.py gate_timeout_from_env (a nan / inf safety net would hold a call forever; DECISIONS.md D-NEXT robustness, B18). The
    hub's hello_ack may RAISE it for the session (BackendLink._apply_ack), never lower it."""
    return _env_seconds("SENTINEL_GATE_TIMEOUT_S", 300.0) + gate_margin_s()


def connect_wait_s() -> float:
    """SENTINEL_PROXY_CONNECT_WAIT_S (default 3): how long startup waits for the first hello_ack; a finite number > 0."""
    return _env_seconds("SENTINEL_PROXY_CONNECT_WAIT_S", 3.0)


def send_timeout_s() -> float:
    """SENTINEL_SEND_TIMEOUT_S (default 10): bound of one frame send to the hub; a finite number > 0."""
    return _env_seconds("SENTINEL_SEND_TIMEOUT_S", 10.0)
