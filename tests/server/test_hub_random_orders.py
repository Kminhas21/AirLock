"""The Inbox hub and the event log under random orders of events, each checked against rules that must hold in EVERY order.

A seed decides everything: the steps, and how often each background step (worker thread, network send) lets others run first, so a failure
replays exactly (the assertion names the seed and the steps).  Two tenants use the SAME session id and call ids on purpose."""
import asyncio
import json
import os
import random

import pytest

import inbox_hub
from eventlog import EventStore, verify_file
from test_inbox_hub import FakeMonitor, FakePeer, call, hello
from test_inbox_identity import World, _clean  # noqa: F401  (autouse fixture: a clean environment)

SEEDS = range(int(os.environ.get("RANDOM_ORDER_SEEDS", "60")))      # more by hand: RANDOM_ORDER_SEEDS=3000
AGENT = {"acme": "ci", "globex": "gbot"}
OPERATOR = {"acme": "alice", "globex": "dave"}
CALLS = ["c1", "c2", "c3", "c4"]


class Peer(FakePeer):
    """A peer whose sends take a random number of turns."""

    def __init__(self, pause):
        super().__init__()
        self.pause = pause

    async def send_json(self, payload):
        await self.pause()
        await super().send_json(payload)


class Run:
    def __init__(self, seed, monkeypatch, tmp_path):
        self.rng = rng = random.Random(seed)
        self.steps, self.tasks, self.n = [], [], 0

        async def pause(most=6):
            for _ in range(rng.randrange(most)):
                await asyncio.sleep(0)

        async def to_thread(fn, *a, **kw):
            await pause()
            out = fn(*a, **kw)
            await pause()
            return out
        monkeypatch.setattr(asyncio, "to_thread", to_thread)
        self.first = first = {}      # (tenant, call id) -> the first answer a waiting call got
        claim = inbox_hub._Pending.claim

        def noted(p, decision, reason):
            first.setdefault((p.session.tenant, p.call_id), (decision, reason))
            return claim(p, decision, reason)
        monkeypatch.setattr(inbox_hub._Pending, "claim", noted)
        self.pause = pause
        self.path = str(tmp_path / f"{seed}.db")
        self.store = EventStore(self.path, checkpoint_every=7)
        self.store.open()
        self.world = World(store=self.store, timeout=30.0)
        self.hub = self.world.hub
        self.conn = {}               # tenant -> (connection number, session, proxy peer)
        self.proxies = []            # (tenant, connection number, peer)
        self.ui = {}
        self.sent = {}               # (tenant, connection, call id) -> {"approve"/"deny"/"cancel": [(started, finished)]}, only what could count

    def tick(self):
        self.n += 1
        return self.n

    async def connect(self, tenant):
        if tenant in self.conn:
            return
        peer = Peer(self.pause)
        s = await self.hub.proxy_hello(peer, hello("s1"), self.world.principal("agent", AGENT[tenant]))
        assert s is not None, peer.sent
        self.proxies.append((tenant, len(self.proxies), peer))
        self.conn[tenant] = (len(self.proxies) - 1, s, peer)

    async def timed(self, key, kind, session, coro):
        """Note a click or a cancel with when it started and finished, if the hub knew the call then (before that it means nothing)."""
        counts = key[2] in session.pending or kind == "cancel" and key[2] in session.starting
        t0 = self.tick()
        await coro
        if counts or kind == "approve":
            self.sent.setdefault(key, {}).setdefault(kind, []).append((t0, self.tick()))

    async def step(self):
        rng, tenant = self.rng, self.rng.choice(["acme", "globex"])
        op = rng.choices(["call", "auto", "approve", "deny", "cancel", "drop", "wait", "both"], [30, 6, 26, 8, 12, 3, 15, 8])[0]
        cid = rng.choice(CALLS)
        self.steps.append((op, tenant, cid))
        if op == "wait":
            await self.pause(40)
            return
        if op == "drop":
            _n, s, _peer = self.conn.pop(tenant)
            await self.hub.proxy_closed(s)
            await self.connect(tenant)
            return
        number, s, _peer = self.conn[tenant]
        key = (tenant, number, cid)
        if op in ("call", "auto"):
            await self.hub.handle_proxy_frame(s, call(cid, args={"who": f"{tenant}-only"}, auto=op == "auto"))
        elif op == "cancel":
            await self.timed(key, "cancel", s, self.hub.handle_proxy_frame(s, {"event": "proxy_cancel", "call_id": cid}))
        elif op == "both":                                 # two operators' windows, or a click and a cancel, at the same moment
            for decision in rng.sample(["approve", "deny"], 2):
                self.tasks.append(asyncio.create_task(self.timed(key, decision, s, self.hub.handle_ui_frame(
                    {"event": "inbox_decision", "session_id": "s1", "call_id": cid, "decision": decision}, self.ui[tenant]))))
        else:
            job = self.timed(key, op, s, self.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": cid, "decision": op}, self.ui[tenant]))
            if rng.random() < 0.5:                       # an operator's click does not wait for the last one
                self.tasks.append(asyncio.create_task(job))
            else:
                await job

    async def play(self, steps=60):
        for tenant, name in OPERATOR.items():
            self.ui[tenant] = await self.hub.ui_connected(Peer(self.pause), self.world.principal("operator", name))
            await self.connect(tenant)
        for _ in range(steps):
            await self.step()
        await asyncio.gather(*self.tasks)
        for _n, s, _p in self.conn.values():
            await self.hub.proxy_closed(s)
        for _ in range(400):
            await asyncio.sleep(0)
        self.events = list(self.store.events())
        self.store.close()

    def problems(self):
        out = []
        decided, proposed = {}, {}
        for e in self.events:
            if e.kind in ("call_proposed", "decision"):
                (decided if e.kind == "decision" else proposed).setdefault((e.session_id.split("/")[0], e.call_id), []).append(e)
        for key in proposed:
            if len(proposed[key]) != 1 or len(decided.get(key, [])) != 1:
                out.append(f"{key}: {len(proposed[key])} proposals, {len(decided.get(key, []))} decisions in the log")
            elif decided[key][0].seq < proposed[key][0].seq:
                out.append(f"{key}: decided before it was proposed")
            if proposed[key][0].payload["args"] != {"who": f"{key[0]}-only"}:
                out.append(f"{key}: another tenant's call in the log")
        for key, answer in self.first.items():
            got = decided[key][0].payload
            if (got["decision"], got["reason"]) != answer:
                out.append(f"{key}: the first answer was {answer}, the log says {got['decision']}, {got['reason']}")
        if set(decided) - set(proposed):
            out.append("a decision without a proposal")
        approvals = {}
        for tenant, number, peer in self.proxies:
            for m in peer.events("proxy_decision"):
                key = (tenant, m["call_id"])
                if m["decision"] != "approve":
                    continue
                approvals[key] = approvals.get(key, 0) + 1
                rec = decided.get(key, [None])[0]
                if rec is None or rec.payload["decision"] != "approve":
                    out.append(f"{key}: approved to the agent, not in the log")
                    continue
                if m["reason"] == "auto":
                    continue
                done = self.sent.get((tenant, number, m["call_id"]), {})
                if rec.payload.get("operator") != OPERATOR[tenant] or not done.get("approve"):
                    out.append(f"{key}: approved, but no operator of {tenant} approved it on this connection")
                for earlier in ("cancel", "deny"):
                    if any(all(end < a0 for a0, _a1 in done.get("approve", [])) for _start, end in done.get(earlier, [])):
                        out.append(f"{key}: approved, though a {earlier} came before every approve")
        out += [f"{k}: approved {n} times" for k, n in approvals.items() if n > 1]
        other = {"acme": "globex", "globex": "acme"}
        for tenant, peer in [*((t, u.peer) for t, u in self.ui.items()), *((t, p) for t, _n, p in self.proxies)]:
            if f"{other[tenant]}-only" in json.dumps(peer.sent):
                out.append(f"{tenant} saw a call of {other[tenant]}")
            shown = {m["call_id"] for m in peer.sent if m["event"] == "inbox_pending"}
            human = {c for (t, c), es in decided.items() if t == tenant and es[0].payload["reason"] == "human"}
            if tenant in self.ui and peer is self.ui[tenant].peer and human - shown:
                out.append(f"{tenant}: decided by a person who was never shown it: {sorted(human - shown)}")
            open_calls = set()
            for m in peer.sent:
                if m["event"] == "inbox_pending":
                    open_calls.add(m["call_id"])
                elif m["event"] == "inbox_resolved":
                    open_calls.discard(m["call_id"])
            if open_calls:
                out.append(f"{tenant}: still shown as waiting: {sorted(open_calls)}")
        if self.hub.pending_count():
            out.append("calls still pending after every agent left")
        rep = verify_file(self.path)
        if not rep.ok:
            out.append(f"the log does not verify: {rep.problems[:3]}")
        return out


@pytest.mark.parametrize("seed", SEEDS)
async def test_the_rules_hold_in_every_order_of_events(seed, monkeypatch, tmp_path):
    run = Run(seed, monkeypatch, tmp_path)
    await asyncio.wait_for(run.play(), 30)
    assert run.problems() == [], (seed, run.steps)


async def test_the_random_runs_reach_the_cases_that_matter(monkeypatch, tmp_path):
    """Rules nobody exercises prove nothing: together the first seeds must approve, deny, cancel, repeat an id and drop connections with calls waiting."""
    seen = {}
    for seed in range(12):
        run = Run(seed, monkeypatch, tmp_path)
        await asyncio.wait_for(run.play(), 30)
        for e in run.events:
            if e.kind == "decision":
                k = (e.payload["decision"], e.payload["reason"])
                seen[k] = seen.get(k, 0) + 1
        for _t, _n, p in run.proxies:
            for m in p.events("proxy_decision"):
                if m["reason"] == "duplicate":
                    seen["duplicate"] = seen.get("duplicate", 0) + 1
    assert {("approve", "human"), ("approve", "auto"), ("deny", "human"), ("deny", "cancelled"), ("deny", "disconnected"), "duplicate"} <= set(seen), seen
