"""Durable, tamper-evident event log (docs/plans/EVENT-LOG.md, tickets EL1).

An append-only, hash-chained SQLite log.  Pure library (sync, thread-safe: one connection per store, every call under one
lock); callers use ``asyncio.to_thread``.  No web imports.

    store = EventStore("/var/lib/sentinel/events.db", key=load_key(os.environ))
    info = store.open()                    # verifies the chain, appends log_open, resolves unresolved calls as "restart"
    store.append("call_proposed", session_id="s", call_id="c", payload={...})
    store.verify()                         # VerifyReport
    store.close()                          # final checkpoint

What it detects (honest threat model; see also VerifyReport.notes):
  * KEYED (schema v2): every record carries `mac = HMAC(key, "sentinel-event-v2\n<seq>\n<hash>")`; the hash chains every
    earlier record, so a valid MAC on a record authenticates the whole prefix.  Keyed verify (and so the hub's open())
    requires a valid MAC on EVERY record: an edit, delete, reorder or insert, a chain rebuilt without the key (review B9:
    flip a deny, drop checkpoints and anchor, recompute the public hashes), a forged record appended at the tail and any
    record without a MAC (an unkeyed segment) all fail.  Checkpoints (HMAC'd) and the anchor file (fsync'd, one line per
    checkpoint) additionally detect truncation of the tail back past an anchored checkpoint.
  * it does NOT detect: an attacker holding the key; truncation of the tail (whole records removed from the end, plus the
    matching anchor lines), or a rollback of both files to an older copy - every remaining record still carries a valid MAC,
    so only an anchor copy kept OFF this host would show it; and, WITHOUT a key, a chain (and anchor file) rebuilt
    consistently - the hashes are public, so an unkeyed log only proves internal consistency plus agreement with the anchor.
  * logs written before per-record MACs (schema v1) fail keyed verify.  open() migrates one AUTOMATICALLY (one WARNING line)
    only when `migrate_file`'s rules say it is safe: it verifies under the v1 rules, and either it is unkeyed, or it is keyed,
    the key matches and its LAST record is a checkpoint with a valid MAC (a clean shutdown; a v1 checkpoint MAC is the only
    thing in it that an attacker without the key cannot forge).  Every other v1 log is refused, unchanged, with the hint to
    run `eventlog_cli migrate` (where `--accept-unsealed-tail` adopts records after the last checkpoint on the operator's word).
Anchor lines are `seq head_hash mac` (`-` when unkeyed); `seq`/`head_hash` are the checkpoint's `upto_seq`/`head_hash`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping

try:
    import fcntl
except ImportError:                                     # not a POSIX system: no log lock
    fcntl = None

log = logging.getLogger("sentinel.eventlog")

SCHEMA_VERSION = 2                                      # v2: per-record HMAC column `mac` (review finding B9)
LEGACY_SCHEMA_VERSION = 1                               # readable (verify / show / export / migrate); the hub refuses to append to it
GENESIS = "0" * 64
KINDS = ("log_open", "proxy_hello", "proxy_close", "call_proposed", "decision", "call_result", "checkpoint",
         "policy_rule_added", "auth_failed", "notification", "log_continues", "identity_revoked")
_RESERVED = ("log_open", "checkpoint")                  # written by the store itself, never by callers
_NEEDS_CALL = ("call_proposed", "decision", "call_result")
SECRET_KEY_PARTS = ("password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "cookie",
                    "credential", "private_key", "access_key")
REDACTED = "[REDACTED]"
MAX_STRING = 8192
MAX_DEPTH = 20
MAX_ITEMS = 2000
MAX_NODES = 100_000
MAX_ID = 200
MIN_KEY_LEN = 16
MAX_ANCHOR_BYTES = 16_000_000
MAX_PROBLEMS = 200
KEY_ENV = "SENTINEL_LOG_KEY"

_HEX64 = re.compile(r"[0-9a-f]{64}")

_SQL_EVENTS_V1 = ("CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, session_id TEXT, call_id TEXT, "
                  "kind TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
_SQL_EVENTS = _SQL_EVENTS_V1[:-1] + ", mac TEXT)"      # exactly what `ALTER TABLE events ADD COLUMN mac TEXT` leaves (migrate)
_SQL_HEAD = "CREATE TABLE head(id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, hash TEXT NOT NULL)"
_SQL_UX_PROPOSED = "CREATE UNIQUE INDEX ux_events_proposed ON events(session_id, call_id) WHERE kind = 'call_proposed'"
_SQL_UX_DECISION = "CREATE UNIQUE INDEX ux_events_decision ON events(session_id, call_id) WHERE kind = 'decision'"
_SQL_IX_SESSION = "CREATE INDEX ix_events_session ON events(session_id, seq)"
_EXPECTED_SCHEMA = {
    ("table", "events"): _SQL_EVENTS, ("table", "head"): _SQL_HEAD, ("index", "ux_events_proposed"): _SQL_UX_PROPOSED,
    ("index", "ux_events_decision"): _SQL_UX_DECISION, ("index", "ix_events_session"): _SQL_IX_SESSION,
}
_EXPECTED_SCHEMAS = {SCHEMA_VERSION: _EXPECTED_SCHEMA,
                     LEGACY_SCHEMA_VERSION: {**_EXPECTED_SCHEMA, ("table", "events"): _SQL_EVENTS_V1}}
MIGRATE_HINT = "run `python -m eventlog_cli migrate <db>` with the hub stopped (docs/eventlog.md)"


class EventLogError(Exception):
    pass


class LogInUse(EventLogError):
    """Another process has the log open for writing (`lock_log`)."""


class DuplicateEvent(EventLogError):
    """A second call_proposed / decision for the same (session_id, call_id)."""


@dataclass(frozen=True)
class Event:
    seq: int
    ts: float
    session_id: "str | None"
    call_id: "str | None"
    kind: str
    payload: dict
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class VerifyReport:
    ok: bool
    n_events: int
    first_bad_seq: "int | None"
    problems: list
    checkpoints_ok: bool
    anchor: str                     # ok | missing | mismatch | n/a
    keyed: bool
    notes: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# canonical form, hashing, redaction
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_hash(prev_hash: str, seq: int, ts: float, session_id, call_id, kind: str, payload: Any) -> str:
    body = canonical_json({"seq": seq, "ts": ts, "session_id": session_id, "call_id": call_id, "kind": kind, "payload": payload})
    return hashlib.sha256((prev_hash + "\n" + body).encode("utf-8")).hexdigest()


def _mac(key: bytes, seq: int, head_hash: str) -> str:
    return hmac.new(key, f"{seq}\n{head_hash}".encode("utf-8"), hashlib.sha256).hexdigest()


def _mac_equal(expected: str, got: Any) -> bool:
    """Constant-time comparison of two hex digests that never raises: hmac.compare_digest raises TypeError on a non-ASCII str,
    so a hostile value in the file (non-ASCII text, bytes, a number) would otherwise crash verify / open() / the CLI."""
    if not isinstance(got, str) or not isinstance(expected, str) or not got.isascii() or not expected.isascii():
        return False
    return hmac.compare_digest(expected.encode("ascii"), got.encode("ascii"))


def record_mac(key: bytes, seq: int, h: str) -> str:
    """The per-record MAC (schema v2).  Domain-separated from the checkpoint / anchor MAC."""
    return hmac.new(key, f"sentinel-event-v2\n{seq}\n{h}".encode("utf-8"), hashlib.sha256).hexdigest()


class _Budget:
    __slots__ = ("n", "per_field")

    def __init__(self, n, per_field=False):
        self.n = n
        self.per_field = per_field


def _cut(s: str) -> str:
    return s if len(s) <= MAX_STRING else s[:MAX_STRING] + f"...[truncated {len(s) - MAX_STRING} chars]"


def _secret_key(k: str) -> bool:
    kl = k.lower()
    return any(p in kl for p in SECRET_KEY_PARTS)


def _clean(v: Any, b: _Budget, depth: int) -> Any:
    """JSON-safe, redacted, bounded copy of v (never raises for ordinary objects; hostile ones raise and are rejected)."""
    b.n -= 1
    if b.n < 0:
        return "[TRUNCATED]"
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v if v.bit_length() <= 63 else f"[int:{v.bit_length()} bits]"
    if isinstance(v, float):
        return v if math.isfinite(v) else repr(v)
    if isinstance(v, str):
        return _cut(v)
    if isinstance(v, (bytes, bytearray)):
        return f"[bytes:{len(v)}]"
    if depth >= MAX_DEPTH:
        return "[DEPTH]"
    if isinstance(v, Mapping):
        out: dict = {}
        for i, (k, val) in enumerate(v.items()):
            if i >= MAX_ITEMS:
                out["_truncated_items"] = len(v) - MAX_ITEMS
                break
            key = k if isinstance(k, str) else str(k)
            key = key[:256]
            if depth == 0 and b.per_field:
                b = _Budget(MAX_NODES, True)                      # per payload field: huge args never use up the tenant's or the alerts' share
            out[key] = REDACTED if _secret_key(key) else _clean(val, b, depth + 1)
        return out
    if isinstance(v, (list, tuple)):
        items = [_clean(x, b, depth + 1) for x in v[:MAX_ITEMS]]
        if len(v) > MAX_ITEMS:
            items.append(f"[+{len(v) - MAX_ITEMS} more]")
        return items
    return _cut(f"[{type(v).__name__}]")


def secret_values(obj: Any, max_items: int = 2000) -> frozenset:
    """String values (>= 4 chars) found under secret-looking keys anywhere in obj.  Used to scrub FREE TEXT (alert messages, tool output) that may echo them:
    key-name redaction cannot see a secret inside a sentence."""
    out: set = set()
    stack, seen = [(obj, False)], 0
    while stack and seen < max_items:
        v, secret = stack.pop()
        seen += 1
        if isinstance(v, str):
            if secret and len(v) >= 4:
                out.add(v)
        elif isinstance(v, Mapping):
            for k, val in list(v.items())[:max_items]:
                stack.append((val, secret or (isinstance(k, str) and _secret_key(k))))
        elif isinstance(v, (list, tuple)):
            for val in list(v)[:max_items]:
                stack.append((val, secret))
    return frozenset(out)


def scrub(text: Any, secrets) -> Any:
    """Replace every occurrence of a known secret value in text by [REDACTED] (longest first, so a secret containing another is fully removed)."""
    if not isinstance(text, str) or not secrets:
        return text
    for sec in sorted(secrets, key=len, reverse=True):
        if sec and sec in text:
            text = text.replace(sec, REDACTED)
    return text


def _stub(raw: bytes) -> dict:
    return {"_truncated": True, "_orig_bytes": len(raw), "_orig_sha256": hashlib.sha256(raw).hexdigest()}


def _stub_largest(cleaned: dict, size: int, max_bytes: int) -> "dict | None":
    """Replace the largest top-level fields by digest stubs, one at a time, until the payload fits: the bulk (args, writes, links ...) goes,
    the small fields that say WHICH call it was (server, tool, tenant, policy, alerts) stay.  `_truncated` lists the replaced fields.
    None when even that does not fit (thousands of small fields)."""
    texts = {k: canonical_json(v).encode("ascii") for k, v in cleaned.items()}
    out, cut = dict(cleaned), []
    for k in sorted(texts, key=lambda k: (-len(texts[k]), k)):
        stub = _stub(texts[k])
        size -= len(texts[k]) - len(canonical_json(stub))
        out[k] = stub
        cut.append(k)
        if size + len(canonical_json({"_truncated": cut})) <= max_bytes:
            out["_truncated"] = sorted(cut)
            return out if len(canonical_json(out)) <= max_bytes else None
    return None


def field_truncated(payload: Any, name: str) -> bool:
    """Is payload[name] a digest stub written by sanitize_payload (not the value itself)?"""
    cut = payload.get("_truncated") if isinstance(payload, Mapping) else None
    return isinstance(cut, list) and name in cut


def sanitize_payload(payload: Any, max_bytes: int = 65536, *, record: bool = True) -> dict:
    """Redact secret-looking keys, cut long strings, replace the bulky fields of an oversize payload by digest stubs (the whole payload only
    when that is not enough).  Applied BEFORE hashing.  record=False: `payload` is one agent-supplied value for a preview, not a record with
    fields of ours: one node budget for all of it, and an oversize one is replaced whole."""
    if payload is None:
        payload = {}
    if not isinstance(payload, Mapping):
        raise EventLogError("payload must be an object (dict) or None")
    try:
        cleaned = _clean(payload, _Budget(MAX_NODES, record), 0)
        text = canonical_json(cleaned)
    except EventLogError:
        raise
    except Exception as e:                                   # hostile __iter__/__len__, etc.
        raise EventLogError(f"payload cannot be serialised ({type(e).__name__})") from None
    raw = text.encode("utf-8")
    if len(raw) > max_bytes:
        return (_stub_largest(cleaned, len(raw), max_bytes) if record else None) or _stub(raw)
    return cleaned


def load_key(env: Any, name: str = KEY_ENV) -> "bytes | None":
    """SENTINEL_LOG_KEY from a mapping (os.environ); None when unset/empty; EventLogError when set but shorter than 16 chars."""
    if not isinstance(env, Mapping):
        raise EventLogError("env must be a mapping")
    raw = env.get(name)
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise EventLogError(f"{name} must be a string")
    if len(raw) < MIN_KEY_LEN:
        raise EventLogError(f"{name} must be at least {MIN_KEY_LEN} characters")
    return raw.encode("utf-8")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _fspath(p: Any, what: str) -> str:
    """str path only: NEVER hand a non-path (an int is a file descriptor!) to open()/os.stat()."""
    if not isinstance(p, (str, os.PathLike)):
        raise EventLogError(f"{what} must be a path (str or PathLike), not {type(p).__name__}")
    try:
        s = os.fspath(p)
    except TypeError:
        raise EventLogError(f"{what} must be a path") from None
    if not isinstance(s, str) or not s or "\x00" in s:
        raise EventLogError(f"{what} must be a non-empty string without NUL")
    return s


def _check_id(name: str, v: Any) -> "str | None":
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > MAX_ID:
        raise ValueError(f"{name} must be a string of at most {MAX_ID} characters or None")
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{name} contains lone surrogates") from None
    return v


def _loads_obj(text: Any) -> dict:
    """Lenient parse for READING: a damaged payload becomes a marker (verify() reports the damage)."""
    try:
        v = json.loads(text)
        if isinstance(v, dict):
            return v
    except (ValueError, TypeError, RecursionError):
        pass
    return {"_invalid_json": True}


def _no_const(name):
    raise ValueError(name)


def _norm_sql(s: Any) -> str:
    return " ".join(str(s).split()).replace(" (", "(").replace("( ", "(").replace(" )", ")")


def lock_log(path: str) -> Any:
    """Take the log's writer lock (`<db>.lock`, flock) without waiting and return the open file that holds it; close it to unlock.  Raises
    EventLogError when another process, or another store in this one, holds it.  The kernel drops it when the holder dies, so a crash leaves
    no stale lock (the empty file stays; never delete it while a hub runs).  Its own file, NOT the database: closing any descriptor of the
    database would drop SQLite's own locks in this process.  Read-only commands never take it.  None where flock does not exist."""
    if fcntl is None:
        return None
    lp = os.path.realpath(path) + ".lock"
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        try:
            fd = os.open(lp, flags | os.O_CREAT | os.O_EXCL, 0o600)
            if os.geteuid() == 0 and os.path.exists(path):      # a CLI run as root must not lock the hub's own user out
                st = os.stat(path)
                os.fchown(fd, st.st_uid, st.st_gid)
        except FileExistsError:
            fd = os.open(lp, flags)
    except OSError as e:
        raise EventLogError(f"cannot open the lock file {lp}: {e}") from None
    fh = os.fdopen(fd, "r+b", buffering=0)                  # a file object: a store that is dropped unclosed unlocks too
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        raise LogInUse(f"event log {path} is in use by another process (a running hub?): stop it first") from None
    except OSError as e:
        fh.close()
        raise EventLogError(f"cannot lock {lp}: {e} (the event log needs a local disk)") from None
    return fh


def _connect(path: str, readonly: bool) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(os.path.abspath(path), safe="/") + ("?mode=ro" if readonly else "?mode=rw")
    try:
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None, timeout=30)
    except sqlite3.Error as e:
        raise EventLogError(f"cannot open {path}: {e}") from None
    return conn


def _check_schema(conn: sqlite3.Connection, create: bool, allow_legacy: bool = False) -> list:
    """-> drift problems (strings) against the schema of the file's version.  Raises EventLogError for an unknown / foreign /
    empty database, and for a legacy (v1) log unless `allow_legacy` (read-only paths: verify, show, export, migrate)."""
    try:
        uv = conn.execute("PRAGMA user_version").fetchone()[0]
        objs = conn.execute("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'").fetchall()
        if uv == 0 and not objs:
            if not create:
                raise EventLogError("database is empty: not a sentinel event log")
            conn.execute("BEGIN IMMEDIATE")
            try:
                for sql in (_SQL_EVENTS, _SQL_HEAD, _SQL_UX_PROPOSED, _SQL_UX_DECISION, _SQL_IX_SESSION):
                    conn.execute(sql)
                conn.execute("INSERT INTO head(id, seq, hash) VALUES (1, 0, ?)", (GENESIS,))
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            return []
        if uv == LEGACY_SCHEMA_VERSION and not allow_legacy:
            raise EventLogError(f"event log schema v{uv} was written before per-record MACs; the hub does not append to it: "
                                f"{MIGRATE_HINT}")
        if uv not in _EXPECTED_SCHEMAS:
            raise EventLogError(f"unknown database schema (user_version {uv}, expected {SCHEMA_VERSION}"
                                f"{'; not a sentinel event log' if objs and uv == 0 else ''})")
    except sqlite3.Error as e:
        raise EventLogError(f"cannot read database: {e}") from None
    problems = []
    expected = _EXPECTED_SCHEMAS[uv]
    got = {(t, n): s for t, n, s in objs}
    for k in sorted(set(got) - set(expected)):
        problems.append(f"unexpected schema object {k[0]} {k[1]!r}")
    for k, sql in expected.items():
        if k not in got:
            problems.append(f"schema object {k[0]} {k[1]!r} is missing")
        elif _norm_sql(got[k]) != _norm_sql(sql):
            problems.append(f"schema object {k[0]} {k[1]!r} was altered")
    return problems


# ---------------------------------------------------------------------------
# verification (shared by EventStore.verify and the read-only CLI path)
# ---------------------------------------------------------------------------

def _read_anchor(path: str) -> "tuple[list | None, list]":
    """-> (lines | None if the file does not exist, notes).  Each line is (lineno, text)."""
    notes: list = []
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_ANCHOR_BYTES + 1)
    except FileNotFoundError:
        return None, notes
    except OSError as e:
        raise EventLogError(f"cannot read anchor file {path}: {e}") from None
    if len(raw) > MAX_ANCHOR_BYTES:
        raise EventLogError(f"anchor file {path} is larger than {MAX_ANCHOR_BYTES} bytes")
    text = raw.decode("utf-8", errors="replace")
    parts = text.split("\n")
    if parts and parts[-1] != "":                           # unterminated last line = torn write from a crash
        notes.append(f"ignored an unterminated last line in the anchor file ({len(parts[-1])} bytes; crash during write?)")
    lines = [(i + 1, p) for i, p in enumerate(parts[:-1])]
    return lines, notes


def _verify_conn(conn: sqlite3.Connection, key: "bytes | None", anchor_path: str, schema_problems=None, *,
                 migrating: bool = False) -> VerifyReport:
    """`migrating`: the v1 rules only (migrate_file checks the v1-specific condition itself); never set on a verify / open path."""
    problems: list = []
    notes: list = []
    bad: list = []                                          # seqs that carry a problem
    keyed = key is not None
    cp_bad = False
    extra = 0

    def prob(msg: str, seq: "int | None" = None):
        nonlocal extra
        if len(problems) < MAX_PROBLEMS:
            problems.append(msg)
        else:
            extra += 1
        if seq is not None:
            bad.append(seq)

    for m in (schema_problems or []):
        prob(f"schema: {m}")
    n = 0
    last_seq, last_hash = 0, GENESIS
    prev_seen_hash = GENESIS
    expected = 1
    n_cp = 0
    unverified_macs = 0
    unverified_rec_macs = 0
    run: list = []                                          # [reason, first seq, last seq] of consecutive records with a bad MAC

    def flush_run():
        if run:
            reason, a, b = run
            prob(f"seq {a}..{b}: record MAC is {reason}" if a != b else f"seq {a}: record MAC is {reason}", a)
            run.clear()

    def rec_mac_bad(seq: int, reason: "str | None"):
        if run and (reason != run[0] or seq != run[2] + 1):
            flush_run()
        if reason is not None:
            if run:
                run[2] = seq
            else:
                run.extend([reason, seq, seq])

    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    except sqlite3.Error as e:
        prob(f"cannot read the schema version: {e}")
        return _report(problems, extra, bad, 0, False, "n/a", keyed, notes)
    has_mac = version >= SCHEMA_VERSION
    if version == LEGACY_SCHEMA_VERSION and not migrating:
        if keyed:
            prob(f"schema v{version} log (written before per-record MACs): its records cannot be authenticated with the key, and a "
                 f"chain rebuilt without the key passes the v1 checks; {MIGRATE_HINT}")
        else:
            notes.append(f"schema v{version} log (written before per-record MACs); {MIGRATE_HINT}")
    try:
        cur = conn.execute("SELECT seq, ts, session_id, call_id, kind, payload, prev_hash, hash, "
                           + ("mac" if has_mac else "NULL") + " FROM events ORDER BY seq")
        for seq, ts, sid, cid, kind, ptext, prev, h, rmac in cur:
            n += 1
            where = f"seq {seq}"
            if not isinstance(seq, int) or isinstance(seq, bool):
                prob(f"{where}: seq is not an integer")
                continue
            if has_mac and keyed:
                if rmac is None:
                    rec_mac_bad(seq, "missing (unkeyed segment in a keyed log, or a record forged without the key)")
                elif not isinstance(h, str) or not _mac_equal(record_mac(key, seq, h), rmac):
                    rec_mac_bad(seq, "invalid (forged, rebuilt without the key, or key mismatch)")
                else:
                    rec_mac_bad(seq, None)
            elif rmac is not None:
                unverified_rec_macs += 1
            if seq != expected:
                if seq > expected:
                    prob(f"{where}: events {expected}..{seq - 1} are missing (sequence gap)", expected)
                else:
                    prob(f"{where}: sequence out of order or duplicated (expected {expected})", seq)
            expected = seq + 1
            if not isinstance(prev, str) or not isinstance(h, str):
                prob(f"{where}: hash fields are not text", seq)
                prev_seen_hash = h if isinstance(h, str) else ""
                last_seq, last_hash = seq, prev_seen_hash
                continue
            if prev != prev_seen_hash:
                prob(f"{where}: prev_hash does not match the hash of the previous event (chain broken)", seq)
            if kind not in KINDS:
                prob(f"{where}: unknown kind {str(kind)[:40]!r}", seq)
            if not (isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(ts)):
                prob(f"{where}: ts is not a finite number", seq)
                ts_ok = False
            else:
                ts_ok = True
            for nm, v in (("session_id", sid), ("call_id", cid)):
                if v is not None and not isinstance(v, str):
                    prob(f"{where}: {nm} is not text", seq)
            payload = None
            try:
                payload = json.loads(ptext, parse_constant=_no_const)
                if not isinstance(payload, dict):
                    raise ValueError("payload is not an object")
                if canonical_json(payload) != ptext:
                    prob(f"{where}: payload is not in canonical form", seq)
            except (ValueError, TypeError, RecursionError) as e:
                prob(f"{where}: payload is not valid JSON ({type(e).__name__})", seq)
                payload = None
            if payload is not None and ts_ok and kind in KINDS:
                try:
                    exp = compute_hash(prev, seq, float(ts), sid, cid, kind, payload)
                except (ValueError, TypeError, RecursionError):
                    exp = None
                if exp is None or not _mac_equal(exp, h):
                    prob(f"{where}: hash mismatch (event content was modified)", seq)
            elif payload is None or not ts_ok:
                pass
            if kind in _NEEDS_CALL and (not isinstance(sid, str) or not isinstance(cid, str)):
                prob(f"{where}: {kind} without session_id/call_id", seq)
            if kind == "decision" and isinstance(payload, dict) and payload.get("decision") not in ("approve", "deny"):
                prob(f"{where}: decision payload has an invalid decision value", seq)
            if kind == "checkpoint":
                n_cp += 1
                ok_cp = isinstance(payload, dict) and set(payload) == {"upto_seq", "head_hash", "mac"}
                if not ok_cp:
                    prob(f"{where}: malformed checkpoint payload", seq)
                    cp_bad = True
                else:
                    if payload["upto_seq"] != seq - 1 or payload["head_hash"] != prev_seen_hash:
                        prob(f"{where}: checkpoint does not cover the event before it", seq)
                        cp_bad = True
                    mac = payload["mac"]
                    if keyed:
                        if not _mac_equal(_mac(key, seq - 1, prev_seen_hash), mac):
                            prob(f"{where}: checkpoint MAC is {'missing' if mac is None else 'invalid'} (forged or key mismatch)", seq)
                            cp_bad = True
                    elif mac is not None:
                        unverified_macs += 1
            prev_seen_hash = h
            last_seq, last_hash = seq, h
    except sqlite3.Error as e:
        flush_run()
        prob(f"cannot read events: {e}")
        return _report(problems, extra, bad, n, False, "n/a", keyed, notes)
    flush_run()

    # head record
    try:
        row = conn.execute("SELECT seq, hash FROM head WHERE id = 1").fetchone()
    except sqlite3.Error as e:
        row = None
        prob(f"cannot read head record: {e}")
    else:
        if row is None:
            prob("head record is missing")
        elif row[0] != last_seq or row[1] != last_hash:
            prob(f"head record (seq {row[0]}) does not match the last event (seq {last_seq}): events were removed or "
                 f"appended outside the store", (min(row[0], last_seq) + 1) if isinstance(row[0], int) else last_seq)

    # anchor
    anchor = "n/a"
    try:
        lines, anotes = _read_anchor(anchor_path)
    except EventLogError as e:
        lines, anotes = [], []
        prob(str(e))
        anchor = "mismatch"
    notes.extend(anotes)
    if anchor != "mismatch":
        if not lines:
            if n_cp:
                anchor = "missing"
                prob(f"anchor file {anchor_path} is missing or empty but the log has {n_cp} checkpoint(s): it was removed")
        else:
            anchor = "ok"
            for lineno, text in lines:
                parts = text.split(" ")
                if len(parts) != 3 or not parts[0].isascii() or not parts[0].isdigit() or int(parts[0]) < 1 or \
                        not _HEX64.fullmatch(parts[1]) or not (parts[2] == "-" or _HEX64.fullmatch(parts[2])):
                    prob(f"anchor line {lineno}: malformed")
                    anchor = "mismatch"
                    continue
                aseq, ahash, amac = int(parts[0]), parts[1], parts[2]
                if aseq > last_seq:
                    prob(f"anchor line {lineno}: seq {aseq} is not in the log (the log ends at seq {last_seq}: truncated or rolled back)",
                         last_seq + 1)
                    anchor = "mismatch"
                    continue
                try:
                    r = conn.execute("SELECT hash FROM events WHERE seq = ?", (aseq,)).fetchone()
                except sqlite3.Error as e:
                    prob(f"anchor line {lineno}: cannot read event {aseq}: {e}")
                    anchor = "mismatch"
                    continue
                if r is None or r[0] != ahash:
                    prob(f"anchor line {lineno}: head hash of seq {aseq} differs from the anchored one (log rewritten)", aseq)
                    anchor = "mismatch"
                    continue
                if keyed:
                    if amac == "-" or not _mac_equal(_mac(key, aseq, ahash), amac):
                        prob(f"anchor line {lineno}: MAC is {'missing' if amac == '-' else 'invalid'}", aseq)
                        anchor = "mismatch"
    if not keyed:
        notes.append("no key configured: edits, deletes, reorders and inserts are detected, but a truncated tail, a forged record "
                     "appended at the end, or a chain rebuilt consistently (together with the anchor file) is NOT detectable")
    if unverified_rec_macs:
        notes.append(f"{unverified_rec_macs} record MAC(s) were not verified (no key given)")
    if unverified_macs:
        notes.append(f"{unverified_macs} checkpoint MAC(s) were not verified (no key given)")
    notes.append("events appended after the last checkpoint can be truncated undetectably; truncating whole records from the end "
                 "together with the matching anchor lines, or restoring an older copy of both files, is detectable only with an "
                 "anchor copy kept off this host")
    return _report(problems, extra, bad, n, not cp_bad, anchor, keyed, notes)


def _report(problems, extra, bad, n, cp_ok, anchor, keyed, notes) -> VerifyReport:
    if extra:
        problems.append(f"... and {extra} more problem(s)")
    return VerifyReport(ok=not problems, n_events=n, first_bad_seq=min(bad) if bad else None, problems=problems,
                        checkpoints_ok=cp_ok, anchor=anchor, keyed=keyed, notes=notes)


def verify_file(path: Any, *, key: "bytes | None" = None, anchor_path: Any = None) -> VerifyReport:
    """Read-only verification of an event log file (never creates or modifies anything).  Raises EventLogError if the file
    cannot be read or is not a sentinel event log."""
    p = _fspath(path, "path")
    ap = _fspath(anchor_path, "anchor_path") if anchor_path is not None else p + ".anchor"
    if not os.path.isfile(p):
        raise EventLogError(f"cannot read {p}: no such file")
    conn = _connect(p, readonly=True)
    try:
        sp = _check_schema(conn, create=False, allow_legacy=True)
        return _verify_conn(conn, key, ap, sp)
    finally:
        conn.close()


def migrate_file(path: Any, *, key: "bytes | None" = None, anchor_path: Any = None, accept_unsealed_tail: bool = False,
                 lock: Any = None) -> dict:
    """Upgrade a schema v1 log (written before per-record MACs) to v2 IN PLACE, explicitly (CLI `migrate`, hub stopped).

    Adds the `mac` column and, when keyed, stamps every record with its MAC.  Hashes, seqs and the head do not change, so an
    archive's link from `log_continues` still matches.  Refuses (EventLogError, nothing changed) when: the log does not verify
    under the v1 rules; it is in use (`lock_log`; `lock`: the caller already holds it); keyed and its last record is not a checkpoint with a valid MAC (records after the last
    v1 checkpoint - or the whole log when it has none - were authenticated by nothing and could have been rebuilt without the
    key, review B9) unless `accept_unsealed_tail` (the operator vouches for them; the count is returned and logged); the key
    does not match the log (a keyed v1 log needs the key; an unkeyed one cannot be adopted with a key).
    -> {"from": 1, "to": 2, "events": n, "keyed": bool, "unsealed_tail": k, "ok": True}, or {"from": 2, "to": 2, ..., "ok": <does it
    verify>} when it is already current (nothing changed)."""
    p = _fspath(path, "path")
    ap = _fspath(anchor_path, "anchor_path") if anchor_path is not None else p + ".anchor"
    if key is not None and (not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_LEN):
        raise EventLogError(f"key must be bytes of at least {MIN_KEY_LEN} bytes")
    if not os.path.isfile(p):
        raise EventLogError(f"cannot read {p}: no such file")
    if lock is None:
        try:
            held = lock_log(p)
        except EventLogError as e:
            raise EventLogError(f"{e}; nothing was changed") from None
        if held is not None:
            with held:
                return migrate_file(p, key=key, anchor_path=ap, accept_unsealed_tail=accept_unsealed_tail, lock=held)
    conn = _connect(p, readonly=False)
    try:
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as e:
            raise EventLogError(f"the log looks in use ({e}); stop the hub first; nothing was changed") from None
        except sqlite3.DatabaseError as e:
            raise EventLogError(f"{p} is not a readable log ({e}); nothing was changed") from None
        try:
            drift = _check_schema(conn, create=False, allow_legacy=True)
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == SCHEMA_VERSION:
                rep = _verify_conn(conn, key, ap, drift)
                conn.execute("ROLLBACK")
                return {"from": version, "to": version, "events": rep.n_events, "keyed": key is not None, "unsealed_tail": 0,
                        "ok": rep.ok}
            rep = _verify_conn(conn, key, ap, drift, migrating=True)
            if not rep.ok:
                raise EventLogError(f"{p} does not verify under the v{version} rules (first bad seq {rep.first_bad_seq}): "
                                    f"{'; '.join(rep.problems[:3])}; nothing was changed")
            cps = [_loads_obj(t) for (t,) in conn.execute("SELECT payload FROM events WHERE kind = 'checkpoint' ORDER BY seq")]
            if key is None and any(c.get("mac") is not None for c in cps):
                raise EventLogError("the log is keyed (its checkpoints carry MACs) but no key was given; nothing was changed")
            last = conn.execute("SELECT seq, kind FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            last_cp = conn.execute("SELECT MAX(seq) FROM events WHERE kind = 'checkpoint'").fetchone()[0] or 0
            unsealed = (last[0] - last_cp) if last else 0
            if key is not None and unsealed and not accept_unsealed_tail:
                raise EventLogError(
                    f"the last {unsealed} record(s) (seq {last_cp + 1}..{last[0]}) come after the last checkpoint, so no MAC "
                    f"vouches for them and they could have been rewritten without the key; nothing was changed. A log closed "
                    f"cleanly ends with a checkpoint. If you trust these records, re-run with --accept-unsealed-tail")
            conn.execute("ALTER TABLE events ADD COLUMN mac TEXT")
            if key is not None:
                for seq, h in conn.execute("SELECT seq, hash FROM events ORDER BY seq").fetchall():
                    conn.execute("UPDATE events SET mac = ? WHERE seq = ?", (record_mac(bytes(key), seq, h), seq))
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            after = _verify_conn(conn, key, ap, _check_schema(conn, create=False))
            if not after.ok:
                raise EventLogError(f"the migrated log does not verify ({'; '.join(after.problems[:3])}); rolled back, nothing was changed")
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        if unsealed and key is not None:
            log.warning("event log %s: migrated with %d unsealed record(s) accepted by the operator", p, unsealed)
        return {"from": version, "to": SCHEMA_VERSION, "events": rep.n_events, "keyed": key is not None,
                "unsealed_tail": unsealed if key is not None else 0, "ok": True}
    except sqlite3.Error as e:
        raise EventLogError(f"cannot migrate {p}: {e}; nothing was changed") from None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# the store
# ---------------------------------------------------------------------------

class EventStore:
    def __init__(self, path, *, key: "bytes | None" = None, anchor_path=None, checkpoint_every: int = 100,
                 checkpoint_seconds: float = 60, max_payload_bytes: int = 65536, clock=time.time):
        self._path = _fspath(path, "path")
        self._anchor_path = _fspath(anchor_path, "anchor_path") if anchor_path is not None else self._path + ".anchor"
        if os.path.abspath(self._anchor_path) == os.path.abspath(self._path):
            raise EventLogError("anchor_path must differ from the database path")
        if key is not None and (not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_LEN):
            raise EventLogError(f"key must be bytes of at least {MIN_KEY_LEN} bytes")
        self._key = bytes(key) if key is not None else None
        for nm, v in (("checkpoint_every", checkpoint_every), ("checkpoint_seconds", checkpoint_seconds),
                      ("max_payload_bytes", max_payload_bytes)):
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not v > 0:
                raise EventLogError(f"{nm} must be a positive number")
        self._every = checkpoint_every
        self._seconds = checkpoint_seconds
        self._max_payload = int(max_payload_bytes)
        if not callable(clock):
            raise EventLogError("clock must be callable")
        self._clock = clock
        self._lock = threading.RLock()
        self._conn: "sqlite3.Connection | None" = None
        self._ro = False
        self._closed = False
        self._log_lock: Any = None              # lock_log(): held from open() to close()
        self._since_cp = 0
        self._last_cp_time = 0.0

    # ---- lifecycle ----------------------------------------------------------
    @classmethod
    def open_readonly(cls, path, *, key: "bytes | None" = None, anchor_path=None) -> "EventStore":
        """A read-only view (verify / events / recent_resolved ...); never writes, never creates the file."""
        s = cls(path, key=key, anchor_path=anchor_path)
        if not os.path.isfile(s._path):
            raise EventLogError(f"cannot read {s._path}: no such file")
        conn = _connect(s._path, readonly=True)
        try:
            s._schema_problems = _check_schema(conn, create=False, allow_legacy=True)
            conn.execute("PRAGMA query_only = ON")
        except BaseException:
            conn.close()
            raise
        s._conn, s._ro = conn, True
        return s

    _schema_problems: list = []

    def open(self, *, lock: Any = None) -> dict:
        """Open for writing, holding the log's writer lock (`lock_log`) until close().  `lock`: one the caller already holds (rotate);
        the store owns it from here on."""
        with self._lock:
            if self._conn is not None or self._closed:
                raise EventLogError("event log already opened or closed")
            self._log_lock = lock if lock is not None else lock_log(self._path)
            try:
                return self._open_locked()
            except BaseException:
                if self._conn is None:
                    self._unlock()
                raise

    def _unlock(self) -> None:
        fh, self._log_lock = self._log_lock, None
        if fh is not None:
            fh.close()

    def _open_locked(self) -> dict:
        with self._lock:
            p = self._path
            try:
                if not os.path.exists(p):
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)
                    os.close(fd)
            except OSError as e:
                raise EventLogError(f"cannot create {p}: {e}") from None
            self._upgrade_legacy()
            conn = _connect(p, readonly=False)
            try:
                try:
                    mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                    conn.execute("PRAGMA synchronous = FULL")
                    sync = conn.execute("PRAGMA synchronous").fetchone()[0]
                    conn.execute("PRAGMA trusted_schema = OFF")
                except sqlite3.Error as e:
                    raise EventLogError(f"cannot configure {p}: {e}") from None
                if str(mode).lower() != "wal" or sync != 2:
                    raise EventLogError(f"cannot enable WAL / synchronous=FULL on {p} (got {mode}, {sync})")
                drift = _check_schema(conn, create=True)
                rep = _verify_conn(conn, self._key, self._anchor_path, drift)
                if not rep.ok:
                    head = "; ".join(rep.problems[:5])
                    raise EventLogError(f"event log {p} does not verify (first bad seq {rep.first_bad_seq}): {head}")
                if self._key is None and conn.execute("SELECT 1 FROM events WHERE mac IS NOT NULL LIMIT 1").fetchone():
                    raise EventLogError(f"event log {p} is keyed (its records carry MACs) but no key is configured: appending "
                                        f"unkeyed records would break it; set {KEY_ENV}")
                self._repair_anchor_tail()
            except BaseException:
                conn.close()
                raise
            self._conn = conn
            if os.stat(p).st_nlink > 1:                     # not refused: a `cp -al` backup must not take the hub down
                log.warning("event log %s has another name (a hard link): a hub or rotate / migrate started on THAT name is not kept out by "
                            "the lock, and would damage this log", p)
            if self._key is None:
                log.warning("event log %s is UNKEYED: truncation and a rebuilt chain are undetectable (set SENTINEL_LOG_KEY)", p)
            self._since_cp, self._last_cp_time = self._events_since_checkpoint(), float(self._clock())
            self._append_raw("log_open", None, None, {"keyed": self._key is not None, "schema": SCHEMA_VERSION})
            recovered = []
            for u in self._unresolved():
                body = {"decision": "deny", "reason": "restart", "actor": "system", "rule_id": None, "policy_digest": None}
                if isinstance(u["tenant"], str) and u["tenant"]:          # identity mode: the proposal names its tenant (B21)
                    body["operator"], body["tenant"] = None, u["tenant"]
                try:
                    self._append_raw("decision", u["session_id"], u["call_id"], body)
                except DuplicateEvent:
                    continue
                recovered.append({"session_id": u["session_id"], "call_id": u["call_id"]})
            self._maybe_checkpoint()
            seq, h = self._head()
            return {"seq": seq, "head": h, "recovered": recovered}

    def _upgrade_legacy(self) -> None:
        """A schema v1 log (written before per-record MACs) is migrated HERE, automatically, only when `migrate_file`'s own
        rules say it is safe (it verifies under the v1 rules; keyed: the key matches and the last record is a checkpoint with a
        valid MAC, i.e. a clean shutdown; or it is unkeyed).  Otherwise open() refuses with the CLI hint: an upgrade never takes
        a cleanly stopped deployment down, and never adopts records no MAC vouches for."""
        try:
            peek = _connect(self._path, readonly=True)
            try:
                version = peek.execute("PRAGMA user_version").fetchone()[0]
            finally:
                peek.close()
        except (EventLogError, sqlite3.Error):
            return                                          # open() itself reports an unreadable file
        if version != LEGACY_SCHEMA_VERSION:
            return
        try:
            out = migrate_file(self._path, key=self._key, anchor_path=self._anchor_path, accept_unsealed_tail=False,
                               lock=self._log_lock)
        except EventLogError as e:
            raise EventLogError(f"event log {self._path} is schema v{version} (written before per-record MACs) and cannot be "
                                f"migrated automatically: {e}. {MIGRATE_HINT}; add --accept-unsealed-tail only if you trust "
                                f"the records after the last checkpoint") from None
        log.warning("event log %s: migrated automatically from schema v%s to v%s (%d events, %s); it verified under the v%s rules%s",
                    self._path, out["from"], out["to"], out["events"], "keyed: every record now carries a MAC" if out["keyed"]
                    else "unkeyed", version, " and ended with a checkpoint whose MAC is valid" if out["keyed"] else "")

    def close(self) -> None:
        with self._lock:
            if self._conn is None:
                self._closed = True
                return
            try:
                if not self._ro:
                    seq, _ = self._head()
                    last = self._conn.execute("SELECT kind FROM events WHERE seq = ?", (seq,)).fetchone()
                    if seq and not (last and last[0] == "checkpoint"):
                        self._checkpoint()
                    try:
                        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    except sqlite3.Error:
                        pass
            except (EventLogError, sqlite3.Error) as e:
                log.error("event log %s: final checkpoint failed: %s", self._path, e)
            finally:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
                    self._closed = True
                    self._unlock()

    def _require(self) -> sqlite3.Connection:
        if self._conn is None:
            raise EventLogError("event log is not open" if not self._closed else "event log is closed")
        return self._conn

    # ---- writing --------------------------------------------------------------
    def append(self, kind, *, session_id=None, call_id=None, payload=None) -> Event:
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError(f"unknown event kind {str(kind)[:40]!r}")
        if kind in _RESERVED:
            raise ValueError(f"kind {kind!r} is written by the store itself")
        sid, cid = _check_id("session_id", session_id), _check_id("call_id", call_id)
        if kind in _NEEDS_CALL and (sid is None or cid is None):
            raise ValueError(f"{kind} requires session_id and call_id")
        body = sanitize_payload(payload, self._max_payload)
        if kind == "decision" and body.get("decision") not in ("approve", "deny"):
            raise ValueError("decision payload needs decision = approve|deny")
        with self._lock:
            conn = self._require()
            if self._ro:
                raise EventLogError("event log is read-only")
            ev = self._append_raw(kind, sid, cid, body)
            self._maybe_checkpoint()
            return ev

    def _head(self) -> tuple:
        row = self._require().execute("SELECT seq, hash FROM head WHERE id = 1").fetchone()
        if row is None:
            raise EventLogError("head record is missing")
        return row[0], row[1]

    def _append_raw(self, kind: str, sid, cid, body: dict) -> Event:
        conn = self._require()
        try:
            ts = float(self._clock())
        except Exception as e:
            raise EventLogError(f"clock failed: {type(e).__name__}") from None
        if not math.isfinite(ts):
            raise EventLogError("clock returned a non-finite time")
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as e:
            raise EventLogError(f"cannot write to the event log: {e}") from None
        try:
            row = conn.execute("SELECT seq, hash FROM head WHERE id = 1").fetchone()
            seq, prev = row[0] + 1, row[1]
            h = compute_hash(prev, seq, ts, sid, cid, kind, body)
            mac = record_mac(self._key, seq, h) if self._key is not None else None
            conn.execute("INSERT INTO events(seq, ts, session_id, call_id, kind, payload, prev_hash, hash, mac) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (seq, ts, sid, cid, kind, canonical_json(body), prev, h, mac))
            conn.execute("UPDATE head SET seq = ?, hash = ? WHERE id = 1", (seq, h))
            conn.execute("COMMIT")
        except BaseException as e:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if isinstance(e, sqlite3.IntegrityError) and "events.call_id" in str(e):
                raise DuplicateEvent(f"{kind} already recorded for session {sid!r} call {cid!r}") from None
            if isinstance(e, sqlite3.Error):
                raise EventLogError(f"cannot write to the event log: {e}") from None
            raise
        if kind != "checkpoint":
            self._since_cp += 1
        return Event(seq, ts, sid, cid, kind, body, prev, h)

    def _maybe_checkpoint(self) -> None:
        if self._since_cp <= 0:
            return
        due = self._since_cp >= self._every
        if not due:
            try:
                due = float(self._clock()) - self._last_cp_time >= self._seconds
            except Exception:
                due = False
        if due:
            try:
                self._checkpoint()
            except EventLogError as e:                       # the triggering event IS durable; retry at the next append
                log.error("event log %s: automatic checkpoint failed: %s", self._path, e)

    def _checkpoint(self) -> Event:
        seq, h = self._head()
        mac = _mac(self._key, seq, h) if self._key is not None else None
        ev = self._append_raw("checkpoint", None, None, {"upto_seq": seq, "head_hash": h, "mac": mac})
        self._since_cp = 0
        try:
            self._last_cp_time = float(self._clock())
        except Exception:
            pass
        self._write_anchor(seq, h, mac)
        return ev

    def _write_anchor(self, seq: int, h: str, mac: "str | None") -> None:
        line = f"{seq} {h} {mac or '-'}\n".encode("ascii")
        try:
            existed = os.path.exists(self._anchor_path)
            fd = os.open(self._anchor_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                view = memoryview(line)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            if not existed:
                dfd = os.open(os.path.dirname(os.path.abspath(self._anchor_path)) or ".", os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except OSError as e:
            raise EventLogError(f"cannot write the anchor file {self._anchor_path}: {e}") from None

    def _repair_anchor_tail(self) -> None:
        """Drop a torn (unterminated) last anchor line left by a crash, so the next line starts clean."""
        try:
            with open(self._anchor_path, "rb+") as fh:
                data = fh.read(MAX_ANCHOR_BYTES + 1)
                if data and not data.endswith(b"\n") and len(data) <= MAX_ANCHOR_BYTES:
                    fh.truncate(data.rfind(b"\n") + 1)
                    fh.flush()
                    os.fsync(fh.fileno())
        except FileNotFoundError:
            pass
        except OSError as e:
            raise EventLogError(f"cannot repair the anchor file: {e}") from None

    def _events_since_checkpoint(self) -> int:
        conn = self._require()
        seq, _ = self._head()
        r = conn.execute("SELECT MAX(seq) FROM events WHERE kind = 'checkpoint'").fetchone()[0] or 0
        return max(0, seq - r)

    # ---- reading ---------------------------------------------------------------
    def _unresolved(self) -> list:
        rows = self._require().execute(
            "SELECT p.session_id, p.call_id, p.payload, p.ts FROM events p WHERE p.kind = 'call_proposed' AND NOT EXISTS "
            "(SELECT 1 FROM events d WHERE d.kind = 'decision' AND d.session_id = p.session_id AND d.call_id = p.call_id) "
            "ORDER BY p.seq").fetchall()
        out = []
        for sid, cid, ptext, ts in rows:
            pl = _loads_obj(ptext)
            out.append({"session_id": sid, "call_id": cid, "server": pl.get("server"), "tool": pl.get("tool"), "ts": ts,
                        "tenant": pl.get("tenant")})
        return out

    def unresolved_calls(self) -> list:
        with self._lock:
            try:
                return self._unresolved()
            except sqlite3.Error as e:
                raise EventLogError(f"cannot read the event log: {e}") from None

    def recent_resolved(self, n: int = 50, tenant: "str | None" = None) -> list:
        """Newest-first resolved calls. With `tenant` (identity mode), only decisions whose payload carries that tenant AND whose session id
        is '<tenant>/...' (the hub's log_sid). A decision without a tenant (legacy mode, or a restart denial written before B21) is never
        shown to a tenant: only the unfiltered read (legacy hub, eventlog_cli) sees it."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 0:
            raise ValueError("n must be a non-negative integer")
        if tenant is not None and not isinstance(tenant, str):
            raise ValueError("tenant must be a string or None")
        n = min(n, 10000)
        where, params = ("", (n,)) if tenant is None else (
            " AND json_extract(d.payload, '$.tenant') = ? AND substr(d.session_id, 1, ?) = ?",
            (tenant, len(tenant) + 1, tenant + "/", n))
        with self._lock:
            try:
                rows = self._require().execute(
                    "SELECT d.session_id, d.call_id, d.payload, d.ts, (SELECT p.payload FROM events p WHERE "
                    "p.kind = 'call_proposed' AND p.session_id = d.session_id AND p.call_id = d.call_id) "
                    "FROM events d WHERE d.kind = 'decision'" + where + " ORDER BY d.seq DESC LIMIT ?", params).fetchall()
            except sqlite3.Error as e:
                raise EventLogError(f"cannot read the event log: {e}") from None
        out = []
        for sid, cid, dtext, ts, ptext in rows:
            d = _loads_obj(dtext)
            p = _loads_obj(ptext) if ptext is not None else {}
            out.append({"session_id": sid, "call_id": cid, "server": p.get("server"), "tool": p.get("tool"),
                        "decision": d.get("decision"), "reason": d.get("reason"), "rule_id": d.get("rule_id"), "ts": ts})
        return out

    def events(self, *, session_id=None, after_seq: int = 0, limit: "int | None" = None) -> Iterator[Event]:
        if session_id is not None and not isinstance(session_id, str):
            raise ValueError("session_id must be a string or None")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
            raise ValueError("limit must be a non-negative integer or None")
        return self._iter_events(session_id, after_seq, limit)

    def _iter_events(self, session_id, after_seq, limit) -> Iterator[Event]:
        left = limit
        cursor = after_seq
        while left is None or left > 0:
            size = 500 if left is None else min(500, left)
            with self._lock:
                conn = self._require()
                try:
                    if session_id is None:
                        rows = conn.execute("SELECT seq, ts, session_id, call_id, kind, payload, prev_hash, hash FROM events "
                                            "WHERE seq > ? ORDER BY seq LIMIT ?", (cursor, size)).fetchall()
                    else:
                        rows = conn.execute("SELECT seq, ts, session_id, call_id, kind, payload, prev_hash, hash FROM events "
                                            "WHERE session_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                                            (session_id, cursor, size)).fetchall()
                except sqlite3.Error as e:
                    raise EventLogError(f"cannot read the event log: {e}") from None
            if not rows:
                return
            for r in rows:
                yield Event(r[0], r[1], r[2], r[3], r[4], _loads_obj(r[5]), r[6], r[7])
            cursor = rows[-1][0]
            if left is not None:
                left -= len(rows)

    def verify(self) -> VerifyReport:
        with self._lock:
            conn = self._require()
            try:
                drift = _check_schema(conn, create=False, allow_legacy=self._ro)
            except EventLogError as e:
                return VerifyReport(False, 0, None, [f"schema: {e}"], False, "n/a", self._key is not None, [])
            return _verify_conn(conn, self._key, self._anchor_path, drift)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
