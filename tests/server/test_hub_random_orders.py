"""The Inbox hub and the event log under random orders of events, each checked against rules that must hold in EVERY order.

A seed decides everything: the steps, and how often each background step (worker thread, network send) lets others run first, so a failure
replays with the same PYTHONHASHSEED (the assertion names the seed and the steps).  Two tenants use the SAME session id and call ids on purpose.
Not covered: policy mode, gate timeouts, identity reloads (their own tests), real threads and sockets (tests/load)."""
import asyncio
import json
import os
import random

import pytest

import inbox_hub
from eventlog import EventLogError, EventStore, verify_file
from test_inbox_hub import ALERT, FakeMonitor, FakePeer, call, hello
from test_inbox_identity import World, _clean  # noqa: F401  (autouse fixture: a clean environment)

SEEDS = range(int(os.environ.get("RANDOM_ORDER_SEEDS", "60")))      # more by hand: RANDOM_ORDER_SEEDS=3000
AGENT = {"acme": "ci", "globex": "gbot"}
OPERATOR = {"acme": "alice", "globex": "dave"}
CALLS = [f"c{i}" for i in range(14)]
KINDS = {"call": {}, "auto": {"auto": True}, "auto-alert": {"auto": True}, "auto-secret": {"auto": True, "secrets_used": ["TOKEN"]}}


class Monitor(FakeMonitor):
    def on_proposal(self, agent_text, tool, args, node_id):
        super().on_proposal(agent_text, tool, args, node_id)
        return [{**ALERT, "linked_node_id": node_id}] if args.get("alert") else []


class Store(EventStore):
    """The real log; `fails` says which decisions a full disk refuses."""
    fails = staticmethod(lambda: False)

    def append(self, kind, **kw):
        if kind == "decision" and self.fails():
            self.refused.add((kw["session_id"].split("/")[0], kw["call_id"]))
            raise EventLogError("no space left on device")
        return super().append(kind, **kw)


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
        self.store = Store(self.path, checkpoint_every=7)
        self.store.refused = set()
        if seed % 4 == 3:                                     # every fourth run: a log that sometimes cannot be written
            self.store.fails = lambda: rng.random() < 0.3
        self.store.open()
        self.world = World(store=self.store, timeout=30.0)
        self.hub = self.world.hub
        self.hub._monitor_factory = Monitor
        self.conn = {}               # tenant -> (connection number, session, proxy peer)
        self.left = {}               # tenant -> the connection it hung up last
        self.proxies = []            # (tenant, connection number, peer)
        self.ui = {}
        self.asked = {}              # (tenant, call id) -> (connection number, kind) of its first proxy_call
        self.kinds = {}              # the same per connection: a call cancelled before it was recorded may be asked again after a reconnect
        self.sent = {}               # (tenant, connection, call id) -> {"approve"/"deny"/"cancel": [(started, finished)]}, only what could count

    def tick(self):
        self.n += 1
        return self.n

    async def connect(self, tenant):
        if tenant in self.conn:
            return
        for _ in range(200):                                  # refused while the old connection of this session id is still being closed
            peer = Peer(self.pause)
            s = await self.hub.proxy_hello(peer, hello("s1"), self.world.principal("agent", AGENT[tenant]))
            if s is not None:
                break
            assert peer.sent == [{"event": "hello_reject", "reason": "duplicate_session_id"}], peer.sent
            await self.pause()
        assert s is not None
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
        op = rng.choices(["call", "auto", "auto-alert", "auto-secret", "approve", "deny", "cancel", "result", "drop", "leave", "wait", "both", "intruder"],
                         [30, 5, 4, 4, 26, 8, 10, 8, 2, 1, 15, 8, 2])[0]
        waiting = [c for (t, _n, c) in self.open_calls() if t == tenant]
        cid = rng.choice(waiting) if waiting and op not in KINDS and rng.random() < 0.7 else rng.choice(CALLS)
        self.steps.append((op, tenant, cid))
        if op == "wait":
            await self.pause(40)
            return
        if op in ("drop", "leave") and tenant in self.conn:
            _n, s, _peer = self.left[tenant] = self.conn.pop(tenant)
            closing = asyncio.create_task(self.hub.proxy_closed(s))
            self.tasks.append(closing)
            if rng.random() < 0.5:                           # else the agent is back while its old connection is still being closed
                await closing
            if op == "drop":
                await self.connect(tenant)
            return
        if tenant not in self.conn:
            if rng.random() < 0.3:
                await self.connect(tenant)
            else:                                             # nobody of this tenant is connected: the other tenant's same-named call must not feel it
                decision, (number, s, _peer) = rng.choice(["approve", "deny"]), self.left[tenant]
                await self.timed((tenant, number, cid), decision, s, self.click(tenant, cid, decision))      # its hang-up may not have reached the hub yet: then it counts
            return
        number, s, _peer = self.conn[tenant]
        key = (tenant, number, cid)
        if op == "intruder":
            peer = Peer(self.pause)
            assert await self.hub.proxy_hello(peer, hello("s1"), self.world.principal("agent", AGENT[tenant])) is None      # a live session is not taken over
        elif op in KINDS:
            self.asked.setdefault((tenant, cid), (number, op))
            self.kinds.setdefault((tenant, number, cid), op)
            await self.hub.handle_proxy_frame(s, call(cid, args={"who": f"{tenant}-only", "alert": op == "auto-alert"}, **KINDS[op]))
        elif op == "result":
            await self.hub.handle_proxy_frame(s, {"event": "proxy_result", "call_id": cid, "status": "ok", "summary": f"{tenant}-only"})
        elif op == "cancel":
            await self.timed(key, "cancel", s, self.hub.handle_proxy_frame(s, {"event": "proxy_cancel", "call_id": cid}))
        elif op == "both":                                 # two operators' windows, or a click and a cancel, at the same moment
            for decision in rng.sample(["approve", "deny"], 2):
                self.tasks.append(asyncio.create_task(self.timed(key, decision, s, self.click(tenant, cid, decision))))
        else:
            job = self.timed(key, op, s, self.click(tenant, cid, op))
            if rng.random() < 0.5:                       # an operator's click does not wait for the last one
                self.tasks.append(asyncio.create_task(job))
            else:
                await job

    def open_calls(self):
        return [(t, n, c) for t, (n, s, _p) in self.conn.items() for c in [*s.pending, *s.starting]]

    async def click(self, tenant, cid, decision):
        frame = {"event": "inbox_decision", "session_id": "s1", "call_id": cid, "decision": decision}
        await self.hub.handle_ui_frame({**frame, "note": f"{tenant}-only"} if decision == "deny" else frame, self.ui[tenant])

    async def play(self, steps=60):
        for tenant, name in OPERATOR.items():
            self.ui[tenant] = await self.hub.ui_connected(Peer(self.pause), self.world.principal("operator", name))
            await self.connect(tenant)
        for _ in range(steps):
            await self.step()
        await asyncio.gather(*self.tasks)
        for _ in range(400):
            await asyncio.sleep(0)
        self.stayed = {t: n for t, (n, _s, _p) in self.conn.items()}
        self.lost = [t for t, (_n, s, _p) in self.conn.items() if self.hub.sessions.get((t, "s1")) is not s]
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
            if key in self.store.refused and not decided.get(key):
                continue                                      # the disk refused it: what the agent was told is checked below
            if len(proposed[key]) != 1 or len(decided.get(key, [])) != 1:
                out.append(f"{key}: {len(proposed[key])} proposals, {len(decided.get(key, []))} decisions in the log")
            elif decided[key][0].seq < proposed[key][0].seq:
                out.append(f"{key}: decided before it was proposed")
            if proposed[key][0].payload["args"]["who"] != f"{key[0]}-only":
                out.append(f"{key}: another tenant's call in the log")
        out += [f"{t}: a live session was forgotten" for t in self.lost]
        for key, answer in self.first.items():
            if key in self.store.refused:
                continue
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
                    kind = self.kinds[tenant, number, m["call_id"]]
                    if kind != "auto":
                        out.append(f"{key}: approved by itself although it was a {kind}")
                    continue
                done = self.sent.get((tenant, number, m["call_id"]), {})
                if rec.payload.get("operator") != OPERATOR[tenant] or not done.get("approve"):
                    out.append(f"{key}: approved, but no operator of {tenant} approved it on this connection")
                for earlier in ("cancel", "deny"):
                    if any(all(end < a0 for a0, _a1 in done.get("approve", [])) for _start, end in done.get(earlier, [])):
                        out.append(f"{key}: approved, though a {earlier} came before every approve")
        for key, es in decided.items():                      # a call decided while its agent stayed connected: told once, and the same as the log
            number, _kind = self.asked[key]
            if self.stayed.get(key[0]) != number or es[0].payload["reason"] in ("cancelled", "timeout", "disconnected"):
                continue
            told = [m["decision"] for m in self.proxies[number][2].events("proxy_decision") if m["call_id"] == key[1] and m["reason"] != "duplicate"]
            if told != [es[0].payload["decision"]]:
                out.append(f"{key}: the log says {es[0].payload['decision']}, the agent was told {told}")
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
    assert run.problems() == [], (f"seed {seed}; to replay it, try PYTHONHASHSEED=0, 1, 2 ... (it also changes the order; now: {os.environ.get('PYTHONHASHSEED', 'random')})", run.steps)


async def test_the_random_runs_reach_the_cases_that_matter(monkeypatch, tmp_path):
    """Rules nobody exercises prove nothing: together the first seeds must approve, deny, cancel, repeat an id and drop connections with calls waiting."""
    seen = {}
    for seed in range(24):
        run = Run(seed, monkeypatch, tmp_path)
        await asyncio.wait_for(run.play(), 30)
        for e in run.events:
            if e.kind == "decision":
                k = (e.payload["decision"], e.payload["reason"])
                seen[k] = seen.get(k, 0) + 1
        for _t, _n, p in run.proxies:
            for m in p.events("proxy_decision"):
                if m["reason"] in ("duplicate", "log_unavailable"):
                    seen[m["reason"]] = seen.get(m["reason"], 0) + 1
        for name, n in (("result", sum(len(u.peer.events("inbox_result")) for u in run.ui.values())), ("alert", sum(k == "auto-alert" for _c, k in run.asked.values())),
                        ("secret", sum(k == "auto-secret" for _c, k in run.asked.values())), ("waiting", len(run.first))):
            seen[name] = seen.get(name, 0) + n
    assert {("approve", "human"), ("approve", "auto"), ("deny", "human"), ("deny", "cancelled"), ("deny", "disconnected"), "duplicate", "log_unavailable", "result", "alert", "secret"} <= {k for k, n in seen.items() if n >= 3}, seen
