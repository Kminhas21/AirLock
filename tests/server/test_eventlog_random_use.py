"""The event log against the simplest possible model (a Python list) under random use: appends, repeated ids, clean restarts, crashes, a second writer.
Afterwards the file is changed behind its back, and verify must notice."""
import json
import os
import random
import sqlite3

import pytest

import eventlog
from eventlog import DuplicateEvent, EventStore, LogInUse, verify_file

KEY = b"k" * 32
SEEDS = range(int(os.environ.get("RANDOM_ORDER_SEEDS", "25")))


def crash(store):
    """What a killed process leaves: nothing sealed, the lock gone."""
    store._conn.close()
    store._conn = None
    store._unlock()


def restart(model):
    """The next start denies every call that was still open, once, in the order the calls came."""
    done = {(s, c) for k, s, c, _p in model if k == "decision"}
    model += [("decision", s, c, "deny") for k, s, c, _p in list(model) if k == "call_proposed" and (s, c) not in done]


@pytest.mark.parametrize("seed", SEEDS)
def test_the_log_equals_a_plain_list_whatever_happens(seed, tmp_path):
    rng = random.Random(seed)
    key = KEY if seed % 3 else None
    path = str(tmp_path / "e.db")

    def start():
        s = EventStore(path, key=key, checkpoint_every=rng.randrange(1, 9))
        s.open()
        return s
    store, model = start(), []
    for _ in range(40):
        op = rng.choices(["propose", "decide", "result", "close", "crash", "second"], [12, 10, 6, 2, 2, 2])[0]
        sid, cid = rng.choice(["s1", "s2"]), f"c{rng.randrange(8)}"
        if op == "propose":
            entry = ("call_proposed", sid, cid, None)
        elif op == "decide":
            entry = ("decision", sid, cid, rng.choice(["approve", "deny"]))
        elif op == "result":
            entry = ("call_result", sid, cid, None)
        elif op == "second":
            with pytest.raises(LogInUse):
                EventStore(path, key=key).open()
            continue
        else:
            store.close() if op == "close" else crash(store)
            assert verify_file(path, key=key).ok, (seed, op)
            restart(model)
            store = start()
            continue
        repeated = entry[0] != "call_result" and any(e[:3] == entry[:3] for e in model)
        payload = {"decision": entry[3]} if entry[3] else {"text": rng.choice(["a", "\u00e9", "\U0001f600", "x\x00y"]), "n": rng.choice([0, -1, 2 ** 60, 1.5])}
        if repeated:
            with pytest.raises(DuplicateEvent):
                store.append(entry[0], session_id=sid, call_id=cid, payload=payload)
        else:
            store.append(entry[0], session_id=sid, call_id=cid, payload=payload)
            model.append(entry)
    stored = [(e.kind, e.session_id, e.call_id, e.payload.get("decision")) for e in store.events() if e.call_id is not None]
    assert stored == model, seed
    store.close()
    assert verify_file(path, key=key).ok, seed

    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT seq, ts, session_id, call_id, payload FROM events").fetchall()
    seq, ts, session_id, call_id, payload = rng.choice(rows)
    column, value = rng.choice([("ts", ts + 1), ("session_id", "sX"), ("call_id", "cX"), ("payload", json.dumps({**json.loads(payload), "more": 1}, sort_keys=True, separators=(",", ":")))])
    conn.execute(f"UPDATE events SET {column} = ? WHERE seq = ?", (value, seq))      # noqa: S608
    conn.commit()
    conn.close()
    assert not verify_file(path, key=key).ok, (seed, column, seq)


def build(path, key):
    s = EventStore(path, key=key, checkpoint_every=5)
    s.open()
    for i in range(12):
        s.append("call_proposed", session_id="s1", call_id=f"c{i}", payload={"n": i})
        s.append("decision", session_id="s1", call_id=f"c{i}", payload={"decision": "deny"})
    s.close()


def rechain(conn, start, mac=False):
    """What someone without the key can do: make every public hash after a change right again."""
    prev = conn.execute("SELECT hash FROM events WHERE seq = ?", (start - 1,)).fetchone()[0] if start > 1 else eventlog.GENESIS
    for seq, ts, sid, cid, kind, payload in conn.execute("SELECT seq, ts, session_id, call_id, kind, payload FROM events WHERE seq >= ? ORDER BY seq", (start,)).fetchall():
        h = eventlog.compute_hash(prev, seq, ts, sid, cid, kind, json.loads(payload))
        conn.execute("UPDATE events SET prev_hash = ?, hash = ? WHERE seq = ?", (prev, h, seq))
        prev = h
    conn.execute("UPDATE head SET seq = (SELECT MAX(seq) FROM events), hash = ?", (prev,))


def attack(conn, how, rng):
    last = conn.execute("SELECT MAX(seq) FROM events").fetchone()[0]
    seq = rng.randrange(3, last - 2)
    if how == "delete":
        conn.execute("DELETE FROM events WHERE seq = ?", (seq,))
    elif how == "cut the end":
        conn.execute("DELETE FROM events WHERE seq > ?", (seq,))
    elif how == "cut the end, fix the head":
        conn.execute("DELETE FROM events WHERE seq > ?", (seq,))
        rechain(conn, seq)
    elif how == "swap":
        a, b = (conn.execute("SELECT kind, call_id, payload FROM events WHERE seq = ?", (x,)).fetchone() for x in (2, 4))
        for x, row in ((2, ("log_open", None, "{}")), (4, a), (2, b)):
            conn.execute("UPDATE events SET kind = ?, call_id = ?, payload = ? WHERE seq = ?", (*row, x))
    elif how == "change the kind":
        conn.execute("UPDATE events SET kind = 'proxy_close' WHERE seq = ?", (conn.execute("SELECT seq FROM events WHERE kind = 'decision' AND seq > ?", (seq - 2,)).fetchone()[0],))
    else:                                                     # deny -> approve, every public hash recomputed
        at = conn.execute("SELECT seq FROM events WHERE kind = 'decision' AND seq > ?", (seq - 2,)).fetchone()[0]
        conn.execute("UPDATE events SET payload = ? WHERE seq = ?", ('{"decision":"approve"}', at))
        rechain(conn, at)


@pytest.mark.parametrize("how", ["delete", "cut the end", "swap", "change the kind", "cut the end, fix the head", "rewrite and rehash"])
def test_a_change_behind_the_logs_back_is_noticed(how, tmp_path):
    """The last two need the key: without one anybody can rebuild the chain (docs/eventlog.md)."""
    rng = random.Random(how)
    for i in range(8):
        for key in (KEY, None):
            path = str(tmp_path / f"{i}{key is None}.db")
            build(path, key)
            conn = sqlite3.connect(path)
            attack(conn, how, rng)
            conn.commit()
            conn.close()
            if key or how not in ("cut the end, fix the head", "rewrite and rehash"):
                assert not verify_file(path, key=key).ok, (how, i, key)
