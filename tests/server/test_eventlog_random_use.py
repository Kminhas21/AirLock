"""The event log against the simplest possible model (a Python list) under random use: appends, repeated ids, clean restarts, crashes, a second writer.
Afterwards one random stored value is changed, and verify must notice."""
import json
import os
import random
import sqlite3

import pytest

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
    column, value = rng.choice([("ts", ts + 1), ("session_id", "sX"), ("call_id", "cX"), ("payload", json.dumps({**json.loads(payload), "more": 1}))])
    conn.execute(f"UPDATE events SET {column} = ? WHERE seq = ?", (value, seq))      # noqa: S608
    conn.commit()
    conn.close()
    assert not verify_file(path, key=key).ok, (seed, column, seq)
