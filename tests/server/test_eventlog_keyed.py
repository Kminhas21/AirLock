"""A keyed event log must be authenticated by the key end to end (review finding B9).

Before this fix only checkpoints carried an HMAC: an attacker WITHOUT the key could flip a denial to an approval, drop every
checkpoint and the anchor file, recompute the (public) SHA-256 chain, and a keyed `verify` still said OK and the hub reopened
the log.  Now every record carries an HMAC over (seq, hash) (schema v2), so any rebuilt, edited, appended or unkeyed record
fails keyed verification and the hub refuses the log.  Logs written before the fix (schema v1) are refused by the hub until an
operator runs `eventlog_cli migrate`, which only adopts a keyed v1 log whose last record is a checkpoint with a valid MAC.

Every attack here edits the files with raw sqlite3 (no store code) and uses an independent re-implementation of the hash rule.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import sys

import pytest

import eventlog as EL
from eventlog import EventLogError, EventStore, verify_file
from inbox_hub import InboxHub

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER_DIR = os.path.join(ROOT, "server")
KEY = b"keyed-test-key-0123456789"
GENESIS = "0" * 64


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        self.t += 1.0
        return self.t


def ref_hash(prev, seq, ts, sid, cid, kind, payload):
    body = json.dumps({"seq": seq, "ts": ts, "session_id": sid, "call_id": cid, "kind": kind, "payload": payload},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev + "\n" + body).encode()).hexdigest()


def ref_record_mac(key, seq, h):
    return hmac.new(key, f"sentinel-event-v2\n{seq}\n{h}".encode(), hashlib.sha256).hexdigest()


def canon(p):
    return json.dumps(p, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def build(tmp_path, key=KEY, name="e.db", every=4, close=True):
    """A log with a human DENY of c1 (the attacker's target) and several checkpoints."""
    path = str(tmp_path / name)
    s = EventStore(path, key=key, checkpoint_every=every, clock=Clock())
    s.open()
    s.append("proxy_hello", session_id="s1", payload={"servers": ["fs"]})
    for i, d in enumerate(["approve", "deny", "approve", "deny"]):
        s.append("call_proposed", session_id="s1", call_id=f"c{i}", payload={"server": "fs", "tool": "write_file", "args": {"path": f"/p/{i}"}})
        s.append("decision", session_id="s1", call_id=f"c{i}", payload={"decision": d, "reason": "human", "actor": "human"})
    if close:
        s.close()
        return path
    return path, s


def raw(path):
    return sqlite3.connect(path, isolation_level=None)


def rows(path):
    c = raw(path)
    try:
        return [list(r) for r in c.execute("SELECT seq, ts, session_id, call_id, kind, payload, prev_hash, hash FROM events ORDER BY seq")]
    finally:
        c.close()


def macs(path):
    c = raw(path)
    try:
        return dict(c.execute("SELECT seq, mac FROM events"))
    finally:
        c.close()


def has_mac_column(path):
    c = raw(path)
    try:
        return any(r[1] == "mac" for r in c.execute("PRAGMA table_info(events)"))
    finally:
        c.close()


def rebuild(path, mutate, *, keep_macs=False):
    """The B9 attack: rewrite the chain consistently WITHOUT the key (the hash rule is public)."""
    rs = mutate(rows(path))
    old = macs(path) if keep_macs and has_mac_column(path) else {}
    c = raw(path)
    try:
        c.execute("BEGIN")
        c.execute("DELETE FROM events")
        prev = GENESIS
        for i, r in enumerate(rs, 1):
            payload = json.loads(r[5])
            h = ref_hash(prev, i, r[1], r[2], r[3], r[4], payload)
            if old:
                c.execute("INSERT INTO events(seq, ts, session_id, call_id, kind, payload, prev_hash, hash, mac) VALUES (?,?,?,?,?,?,?,?,?)",
                          (i, r[1], r[2], r[3], r[4], canon(payload), prev, h, old.get(r[0])))
            else:
                c.execute("INSERT INTO events(seq, ts, session_id, call_id, kind, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                          (i, r[1], r[2], r[3], r[4], canon(payload), prev, h))
            prev = h
        c.execute("UPDATE head SET seq = ?, hash = ?", (len(rs), prev))
        c.execute("COMMIT")
    finally:
        c.close()


def flip_denials_drop_checkpoints(rs):
    out = []
    for r in rs:
        if r[4] == "checkpoint":
            continue
        if r[4] == "decision":
            p = json.loads(r[5])
            p["decision"] = "approve"
            r[5] = canon(p)
        out.append(r)
    return out


def drop_anchor(path):
    if os.path.exists(path + ".anchor"):
        os.remove(path + ".anchor")


def decisions(path):
    return [json.loads(r[5])["decision"] for r in rows(path) if r[4] == "decision"]


def problems(rep):
    return "\n".join(rep.problems)


# ---------------------------------------------------------------------------
# the B9 attack and its variants
# ---------------------------------------------------------------------------

class TestRebuiltChainWithoutTheKey:
    def test_flip_denials_drop_checkpoints_and_anchor_fails_keyed_verify(self, tmp_path):
        path = build(tmp_path)
        assert verify_file(path, key=KEY).ok
        rebuild(path, flip_denials_drop_checkpoints)
        drop_anchor(path)
        assert decisions(path) == ["approve"] * 4                         # the attack did what it set out to do
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == 1, r.problems
        assert "MAC" in problems(r)

    def test_flip_denials_drop_checkpoints_and_anchor_hub_store_refuses_to_reopen(self, tmp_path):
        path = build(tmp_path)
        rebuild(path, flip_denials_drop_checkpoints)
        drop_anchor(path)
        n = len(rows(path))
        with pytest.raises(EventLogError, match="does not verify"):
            EventStore(path, key=KEY).open()
        assert len(rows(path)) == n                                       # nothing appended to the forged log

    async def test_flip_denials_drop_checkpoints_and_anchor_hub_refuses_every_session(self, tmp_path):
        path = build(tmp_path)
        rebuild(path, flip_denials_drop_checkpoints)
        drop_anchor(path)
        hub = InboxHub()
        await hub.open_log_from_env({"SENTINEL_EVENT_LOG": path, "SENTINEL_LOG_KEY": KEY.decode()})
        assert hub.log_unusable and hub.store is None and hub.event_log_info()["ok"] is False

    def test_rebuilt_chain_that_keeps_the_old_macs_fails(self, tmp_path):
        path = build(tmp_path)
        rebuild(path, flip_denials_drop_checkpoints, keep_macs=True)
        drop_anchor(path)
        r = verify_file(path, key=KEY)
        assert not r.ok and "MAC" in problems(r)

    def test_editing_the_unsealed_tail_after_the_last_checkpoint_fails(self, tmp_path):
        """Before the fix, records after the last checkpoint were authenticated by nothing: flip the last denial there."""
        path, s = build(tmp_path, every=1000, close=False)              # no automatic checkpoint: the whole log is a tail
        s._conn.close()                                                  # crash: no final checkpoint
        s._unlock()                                                       # (the kernel drops a dead process's lock)
        assert not any(r[4] == "checkpoint" for r in rows(path))
        rebuild(path, flip_denials_drop_checkpoints, keep_macs=True)
        r = verify_file(path, key=KEY)
        assert not r.ok and "MAC" in problems(r)
        with pytest.raises(EventLogError, match="does not verify"):
            EventStore(path, key=KEY).open()

    def test_a_forged_record_appended_with_a_valid_hash_fails_keyed_but_not_unkeyed(self, tmp_path):
        path = build(tmp_path)
        last = rows(path)[-1]
        payload = {"decision": "approve", "reason": "human", "actor": "human"}
        h = ref_hash(last[7], last[0] + 1, 7.0, "s1", "c9", "decision", payload)
        c = raw(path)
        c.execute("INSERT INTO events(seq, ts, session_id, call_id, kind, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                  (last[0] + 1, 7.0, "s1", "c9", "decision", canon(payload), last[7], h))
        c.execute("UPDATE head SET seq = ?, hash = ?", (last[0] + 1, h))
        c.close()
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == last[0] + 1 and "MAC is missing" in problems(r)
        assert verify_file(path).ok                                      # honest limit: without the key this is undetectable


# ---------------------------------------------------------------------------
# what a keyed v2 log carries
# ---------------------------------------------------------------------------

class TestRecordMacs:
    def test_every_record_carries_the_reference_mac(self, tmp_path):
        path = build(tmp_path)
        m = macs(path)
        assert m and all(m[r[0]] == ref_record_mac(KEY, r[0], r[7]) for r in rows(path))

    def test_unkeyed_records_carry_no_mac(self, tmp_path):
        path = build(tmp_path, key=None)
        assert set(macs(path).values()) == {None}

    def test_schema_version_is_2(self, tmp_path):
        c = raw(build(tmp_path))
        try:
            assert c.execute("PRAGMA user_version").fetchone()[0] == EL.SCHEMA_VERSION == 2
        finally:
            c.close()

    def test_a_wrong_mac_on_one_record_is_reported_at_that_seq(self, tmp_path):
        path = build(tmp_path)
        c = raw(path)
        c.execute("UPDATE events SET mac = ? WHERE seq = 5", ("00" * 32,))
        c.close()
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == 5 and "MAC is invalid" in problems(r)

    def test_wrong_key_fails_on_the_first_record(self, tmp_path):
        r = verify_file(build(tmp_path), key=b"another-key-another-key")
        assert not r.ok and r.first_bad_seq == 1

    def test_missing_macs_are_grouped_into_one_problem_per_run(self, tmp_path):
        path = build(tmp_path)
        c = raw(path)
        c.execute("UPDATE events SET mac = NULL")
        c.close()
        r = verify_file(path, key=KEY)
        n = len(rows(path))
        assert not r.ok and f"seq 1..{n}: record MAC is missing" in problems(r) and len(r.problems) <= 3, r.problems

    def test_unkeyed_segment_appended_to_a_keyed_log_fails(self, tmp_path):
        """A hub run WITHOUT the key on a keyed log must not be able to append (it refuses), and if records without a MAC appear
        anyway, keyed verify names them."""
        path = build(tmp_path)
        with pytest.raises(EventLogError, match="keyed"):
            EventStore(path).open()
        n = len(rows(path))
        c = raw(path)
        last = rows(path)[-1]
        payload = {"servers": ["x"]}
        h = ref_hash(last[7], n + 1, 9.0, "s2", None, "proxy_hello", payload)
        c.execute("INSERT INTO events(seq, ts, session_id, call_id, kind, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                  (n + 1, 9.0, "s2", None, "proxy_hello", canon(payload), last[7], h))
        c.execute("UPDATE head SET seq = ?, hash = ?", (n + 1, h))
        c.close()
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == n + 1 and "unkeyed segment" in problems(r)

    def test_keyed_log_verified_without_the_key_says_the_macs_were_not_checked(self, tmp_path):
        r = verify_file(build(tmp_path))
        assert r.ok and not r.keyed and any("record MAC(s) were not verified" in n for n in r.notes)

    def test_truncation_to_the_last_checkpoint_is_still_not_detectable(self, tmp_path):
        """Documented limit: removing whole records from the END (back to a checkpoint whose anchor line is still there)
        leaves a log whose every remaining record carries a valid MAC."""
        path, s = build(tmp_path, close=False)
        s.append("proxy_hello", session_id="tail")
        s._conn.close()
        rs = rows(path)
        last_cp = max(r[0] for r in rs if r[4] == "checkpoint")
        assert rs[-1][0] > last_cp
        c = raw(path)
        c.execute("DELETE FROM events WHERE seq > ?", (last_cp,))
        c.execute("UPDATE head SET seq = ?, hash = ?", (last_cp, [r for r in rs if r[0] == last_cp][0][7]))
        c.close()
        r = verify_file(path, key=KEY)
        assert r.ok and any("truncat" in n for n in r.notes)


# ---------------------------------------------------------------------------
# logs written before the fix (schema v1) and their explicit migration
# ---------------------------------------------------------------------------

V1_SQL = (
    "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, session_id TEXT, call_id TEXT, "
    "kind TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)",
    "CREATE TABLE head(id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, hash TEXT NOT NULL)",
    "CREATE UNIQUE INDEX ux_events_proposed ON events(session_id, call_id) WHERE kind = 'call_proposed'",
    "CREATE UNIQUE INDEX ux_events_decision ON events(session_id, call_id) WHERE kind = 'decision'",
    "CREATE INDEX ix_events_session ON events(session_id, seq)",
)


def as_v1(src, dst):
    """Rewrite a log as the pre-fix code wrote it (schema v1, no mac column; same hashes, checkpoints and anchor)."""
    rs = rows(src)
    c = raw(dst)
    try:
        for st in V1_SQL:
            c.execute(st)
        for r in rs:
            c.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)", tuple(r))
        c.execute("INSERT INTO head(id, seq, hash) VALUES (1, ?, ?)", (rs[-1][0], rs[-1][7]) if rs else (0, GENESIS))
        c.execute("PRAGMA user_version = 1")
    finally:
        c.close()
    if os.path.exists(src + ".anchor"):
        with open(src + ".anchor", "rb") as a, open(dst + ".anchor", "wb") as b:
            b.write(a.read())
    return dst


def v1_log(tmp_path, key=KEY, crash=False, name="v1.db"):
    if crash:
        src, s = build(tmp_path, key=key, name="src.db", close=False)
        s._conn.close()
    else:
        src = build(tmp_path, key=key, name="src.db")
    return as_v1(src, str(tmp_path / name))


def user_version(path):
    c = raw(path)
    try:
        return c.execute("PRAGMA user_version").fetchone()[0]
    finally:
        c.close()


def cli(*argv, key=KEY):
    e = dict(os.environ, PYTHONPATH=SERVER_DIR)
    e.pop("SENTINEL_LOG_KEY", None)
    if key is not None:
        e["SENTINEL_LOG_KEY"] = key.decode()
    return subprocess.run([sys.executable, "-m", "eventlog_cli", *argv], capture_output=True, text=True, env=e, cwd=SERVER_DIR, timeout=120)


class TestLegacyLogs:
    # an upgrade must not take a running deployment down when nothing is wrong: open() migrates a v1 log automatically when
    # migrate's own rules say it is safe, and refuses (with the CLI hint) in every other case
    def test_open_auto_migrates_a_cleanly_shut_down_keyed_v1_log(self, tmp_path, caplog):
        import logging
        path = v1_log(tmp_path)
        before = rows(path)
        assert before[-1][4] == "checkpoint"                              # a clean shutdown left a sealed log
        with caplog.at_level(logging.INFO, logger="sentinel.eventlog"):
            s = EventStore(path, key=KEY)
            s.open()
            s.close()
        assert user_version(path) == 2 and rows(path)[:len(before)] == before
        assert all(m == ref_record_mac(KEY, seq, h) for seq, m, h in
                   ((r[0], macs(path)[r[0]], r[7]) for r in rows(path)))
        assert verify_file(path, key=KEY).ok
        assert [r for r in caplog.records if "migrated" in r.getMessage() and r.levelno >= logging.INFO]

    def test_open_auto_migrates_an_unkeyed_v1_log(self, tmp_path):
        path = v1_log(tmp_path, key=None)
        s = EventStore(path)
        s.open()
        s.close()
        assert user_version(path) == 2 and set(macs(path).values()) == {None} and verify_file(path).ok

    def test_open_refuses_a_keyed_v1_log_with_an_unsealed_tail(self, tmp_path):
        path = v1_log(tmp_path, crash=True)
        before = rows(path)
        with pytest.raises(EventLogError, match="accept-unsealed-tail") as ei:
            EventStore(path, key=KEY).open()
        assert "eventlog_cli migrate" in str(ei.value)
        assert rows(path) == before and user_version(path) == 1 and not has_mac_column(path)

    def test_open_refuses_the_b9_rebuild_of_a_v1_log(self, tmp_path):
        path = v1_log(tmp_path)
        rebuild(path, flip_denials_drop_checkpoints)
        drop_anchor(path)
        with pytest.raises(EventLogError, match="eventlog_cli migrate"):
            EventStore(path, key=KEY).open()
        assert user_version(path) == 1 and not has_mac_column(path)

    def test_open_refuses_a_keyed_v1_log_without_its_key(self, tmp_path):
        path = v1_log(tmp_path)
        with pytest.raises(EventLogError, match="eventlog_cli migrate"):
            EventStore(path).open()
        assert user_version(path) == 1 and not has_mac_column(path)

    def test_open_refuses_a_v1_log_with_the_wrong_key(self, tmp_path):
        path = v1_log(tmp_path)
        with pytest.raises(EventLogError, match="eventlog_cli migrate"):
            EventStore(path, key=b"another-key-another-key").open()
        assert user_version(path) == 1

    def test_the_writable_schema_check_still_refuses_v1(self, tmp_path):
        """Defence in depth behind the automatic migration: a writer never runs on a v1 schema (e.g. one swapped in after the check)."""
        path = v1_log(tmp_path)
        c = raw(path)
        try:
            with pytest.raises(EventLogError, match="eventlog_cli migrate"):
                EL._check_schema(c, create=True)
            assert EL._check_schema(c, create=False, allow_legacy=True) == []
        finally:
            c.close()

    async def test_the_hub_starts_on_a_clean_v1_log(self, tmp_path):
        hub = InboxHub()
        await hub.open_log_from_env({"SENTINEL_EVENT_LOG": v1_log(tmp_path), "SENTINEL_LOG_KEY": KEY.decode()})
        try:
            assert not hub.log_unusable and hub.event_log_info()["ok"] is True
        finally:
            await hub.close_log()

    async def test_the_hub_reports_an_unsafe_v1_log_as_unusable(self, tmp_path):
        hub = InboxHub()
        await hub.open_log_from_env({"SENTINEL_EVENT_LOG": v1_log(tmp_path, crash=True), "SENTINEL_LOG_KEY": KEY.decode()})
        assert hub.log_unusable and hub.event_log_info()["ok"] is False

    async def test_the_hub_seals_the_log_at_clean_shutdown(self, tmp_path):
        """What makes a normally stopped hub's log qualify for the automatic migration: the last record is a checkpoint."""
        path = str(tmp_path / "e.db")
        hub = InboxHub()
        await hub.open_log_from_env({"SENTINEL_EVENT_LOG": path, "SENTINEL_LOG_KEY": KEY.decode()})
        hub.store.append("proxy_hello", session_id="s1", payload={"servers": ["fs"]})
        await hub.close_log()
        last = rows(path)[-1]
        assert last[4] == "checkpoint" and json.loads(last[5])["mac"] is not None

    def test_keyed_verify_of_a_v1_log_fails_unkeyed_notes_it(self, tmp_path):
        path = v1_log(tmp_path)
        r = verify_file(path, key=KEY)
        assert not r.ok and "schema v1" in problems(r) and "migrate" in problems(r)
        r = verify_file(path)
        assert r.ok and any("schema v1" in n for n in r.notes)

    def test_the_b9_attack_on_a_v1_log_passes_v1_rules_but_migrate_refuses_it(self, tmp_path):
        """The v1 rules cannot see the rebuilt chain (that is the bug), so migrate must not trust them alone: it requires the
        last record to be a checkpoint with a valid MAC, which the attacker cannot forge."""
        path = v1_log(tmp_path)
        rebuild(path, flip_denials_drop_checkpoints)
        drop_anchor(path)
        before = rows(path)
        with pytest.raises(EventLogError, match="after the last checkpoint"):
            EL.migrate_file(path, key=KEY)
        assert rows(path) == before and user_version(path) == 1 and not has_mac_column(path)

    def test_migrate_a_clean_keyed_v1_log(self, tmp_path):
        path = v1_log(tmp_path)
        before = rows(path)
        out = EL.migrate_file(path, key=KEY)
        assert out == {"from": 1, "to": 2, "events": len(before), "keyed": True, "unsealed_tail": 0, "ok": True}
        assert rows(path) == before and user_version(path) == 2                  # hashes, seqs and head unchanged
        assert all(macs(path)[r[0]] == ref_record_mac(KEY, r[0], r[7]) for r in before)
        assert verify_file(path, key=KEY).ok
        s = EventStore(path, key=KEY)
        s.open()
        s.close()
        assert verify_file(path, key=KEY).ok

    def test_migrate_is_idempotent(self, tmp_path):
        path = v1_log(tmp_path)
        EL.migrate_file(path, key=KEY)
        before = rows(path)
        out = EL.migrate_file(path, key=KEY)
        assert out["from"] == out["to"] == 2 and out["ok"] and rows(path) == before

    def test_migrate_refuses_an_unsealed_tail_unless_accepted(self, tmp_path):
        path = v1_log(tmp_path, crash=True)                    # killed: no final checkpoint
        with pytest.raises(EventLogError, match="accept-unsealed-tail"):
            EL.migrate_file(path, key=KEY)
        assert user_version(path) == 1
        out = EL.migrate_file(path, key=KEY, accept_unsealed_tail=True)
        assert out["unsealed_tail"] > 0 and verify_file(path, key=KEY).ok

    def test_migrate_refuses_a_v1_log_that_does_not_verify(self, tmp_path):
        path = v1_log(tmp_path)
        c = raw(path)
        c.execute("UPDATE events SET payload = REPLACE(payload, 'deny', 'approve') WHERE kind = 'decision'")
        c.close()
        with pytest.raises(EventLogError, match="does not verify under the v1 rules"):   # refused BEFORE anything is altered
            EL.migrate_file(path, key=KEY)
        assert user_version(path) == 1 and not has_mac_column(path)

    def test_migrate_refuses_key_mismatches(self, tmp_path):
        keyed = v1_log(tmp_path, name="k.db")
        with pytest.raises(EventLogError, match="keyed"):
            EL.migrate_file(keyed)                                               # keyed log, no key
        with pytest.raises(EventLogError):
            EL.migrate_file(keyed, key=b"another-key-another-key")                # wrong key
        (tmp_path / "u").mkdir()
        unkeyed = v1_log(tmp_path / "u", key=None, name="u.db")
        with pytest.raises(EventLogError):
            EL.migrate_file(unkeyed, key=KEY)                                    # a key cannot be added to an unkeyed log
        assert user_version(keyed) == user_version(unkeyed) == 1

    def test_migrate_an_unkeyed_v1_log(self, tmp_path):
        path = v1_log(tmp_path, key=None)
        out = EL.migrate_file(path)
        assert out["to"] == 2 and not out["keyed"] and set(macs(path).values()) == {None}
        s = EventStore(path)
        s.open()
        s.close()
        assert verify_file(path).ok

    def test_cli_migrate(self, tmp_path):
        path = v1_log(tmp_path)
        bad = cli("verify", path)
        assert bad.returncode == 1 and "migrate" in bad.stdout
        r = cli("migrate", path, key=None)
        assert r.returncode == 1 and "REFUSED" in r.stderr and user_version(path) == 1
        r = cli("migrate", path)
        assert r.returncode == 0 and "every record now carries a MAC" in r.stdout, r.stderr
        assert cli("verify", path).returncode == 0
        r = cli("migrate", path)
        assert r.returncode == 0 and "nothing to do" in r.stdout
        assert cli("migrate", str(tmp_path / "nope.db")).returncode == 2

    def test_cli_migrate_unsealed_tail_flag(self, tmp_path):
        path = v1_log(tmp_path, crash=True)
        r = cli("migrate", path)
        assert r.returncode == 1 and "--accept-unsealed-tail" in r.stderr
        r = cli("migrate", path, "--accept-unsealed-tail")
        assert r.returncode == 0 and "WARNING" in r.stdout and cli("verify", path).returncode == 0

    def test_a_migrated_archive_still_links_to_the_log_that_continues_it(self, tmp_path):
        """A v1 log rotated before the fix: migrating the archive keeps its head, so `verify --previous` passes."""
        v1 = v1_log(tmp_path, name="old.db")
        assert EL.migrate_file(v1, key=KEY)["to"] == 2
        head = rows(v1)[-1]
        new = str(tmp_path / "new.db")
        s = EventStore(new, key=KEY)
        s.open()
        s.append("log_continues", payload={"previous_file": "old.db", "head_seq": head[0], "head_hash": head[7]})
        s.close()
        r = cli("verify", new, "--previous", v1)
        assert r.returncode == 0, r.stdout + r.stderr


# ---------------------------------------------------------------------------
# hostile MAC / hash values never crash verify, open() or the CLI (review: hmac.compare_digest raises TypeError on non-ASCII str)
# ---------------------------------------------------------------------------

ODD = ["é" * 64, "☃", b"\x00" * 32, 12345, 1.5]


def set_record_mac(path, seq, value):
    c = raw(path)
    c.execute("UPDATE events SET mac = ? WHERE seq = ?", (value, seq))
    c.close()


def set_checkpoint_mac(path, value):
    """Rewrite the first checkpoint's payload mac and recompute that record's hash only (the chain after it breaks, which is fine:
    the point is that verify must REPORT, not crash)."""
    rs = rows(path)
    cp = [r for r in rs if r[4] == "checkpoint"][0]
    p = json.loads(cp[5])
    p["mac"] = value
    c = raw(path)
    c.execute("UPDATE events SET payload = ? WHERE seq = ?", (canon(p), cp[0]))
    c.close()
    return cp[0]


class TestOddMacValues:
    @pytest.mark.parametrize("value", ODD, ids=["non_ascii_64", "snowman", "bytes", "int", "float"])
    def test_record_mac(self, tmp_path, value):
        path = build(tmp_path)
        set_record_mac(path, 5, value)
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == 5 and "record MAC is invalid" in problems(r)
        with pytest.raises(EventLogError, match="does not verify"):
            EventStore(path, key=KEY).open()

    @pytest.mark.parametrize("value", ["é" * 64, "☃", 12345, ["x"]], ids=["non_ascii_64", "snowman", "int", "list"])
    def test_checkpoint_mac(self, tmp_path, value):
        path = build(tmp_path)
        seq = set_checkpoint_mac(path, value)
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == seq and "checkpoint MAC" in problems(r)

    def test_non_ascii_record_hash(self, tmp_path):
        path = build(tmp_path)
        c = raw(path)
        c.execute("UPDATE events SET hash = ? WHERE seq = 4", ("é" * 64,))
        c.close()
        r = verify_file(path, key=KEY)
        assert not r.ok and r.first_bad_seq == 4

    @pytest.mark.parametrize("line", ["é" * 64, "☃", "12"], ids=["non_ascii_64", "snowman", "short"])
    def test_anchor_mac(self, tmp_path, line):
        path = build(tmp_path)
        first = open(path + ".anchor").read().splitlines()[0].split(" ")
        with open(path + ".anchor", "a", encoding="utf-8") as fh:
            fh.write(f"{first[0]} {first[1]} {line}\n")
        r = verify_file(path, key=KEY)
        assert not r.ok and r.anchor == "mismatch"

    @pytest.mark.parametrize("value", ["é" * 64, b"\x01\x02"], ids=["non_ascii_64", "bytes"])
    def test_cli_reports_a_normal_failure(self, tmp_path, value):
        path = build(tmp_path)
        set_record_mac(path, 5, value)
        r = cli("verify", path)
        assert r.returncode == 1 and "Traceback" not in r.stderr and "FIRST BAD SEQ: 5" in r.stdout, r.stdout + r.stderr

    def test_mac_equal_helper(self):
        assert EL._mac_equal("ab" * 32, "ab" * 32)
        for bad in ("é" * 64, b"ab" * 32, None, 7, "AB" * 32):
            assert not EL._mac_equal("ab" * 32, bad)
