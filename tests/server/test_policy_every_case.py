"""The verdict logic of the policy engine, checked for EVERY combination of what it depends on, against a second statement of the rules
(docs/policy.md) written as plain conditions.  Rule matching itself is not covered here: each fact is switched on by a rule or flag that surely holds."""
import itertools

import pytest

import policy as P

RANK = {"deny": 0, "ask": 1, "allow": 2}
RULES = {
    "deny": {"id": "d", "verdict": "deny", "when": {"tool": "t"}},
    "ask": {"id": "a", "verdict": "ask", "when": {"tool": "t"}},
    "allow": {"id": "ok", "verdict": "allow", "when": {"tool": "t"}},
    "error": {"id": "err", "verdict": "ask", "when": {"tool": "t"}},
}
BOOL = (False, True)
FACTS = list(itertools.product(("allow", "ask", "deny"), BOOL, BOOL, BOOL, BOOL, BOOL, BOOL, BOOL, BOOL))      # 768


def decide(monkeypatch, default, deny, ask, allow, error, unusable, alerts, secrets, secrets_ok):
    allow_rule = {**RULES["allow"], "when": {**RULES["allow"]["when"], "secrets": True}} if secrets_ok else RULES["allow"]
    rules = [r for on, r in ((deny, RULES["deny"]), (ask, RULES["ask"]), (allow, allow_rule), (error, RULES["error"])) if on]
    policy = P.load_policy({"version": 1, "default": default, "rules": rules})
    real = P._rule_matches

    def matches(rule, ctx):
        if rule.id == "err":
            raise RuntimeError("a rule that cannot be judged")
        return real(rule, ctx)
    monkeypatch.setattr(P, "_rule_matches", matches)
    return policy.evaluate("s", "t", {}, registry=P.REGISTRY_UNUSABLE if unusable else None, alerts_present=alerts, secrets_used=secrets)


def expected(default, deny, ask, allow, error, unusable, alerts, secrets, secrets_ok):
    allow = allow and (secrets or not secrets_ok)                # a rule with `secrets: true` is for calls that use credentials
    if deny:
        return "deny"
    if error or ask:
        return "ask"
    if not allow and default != "allow":
        return default
    covered = allow and secrets_ok
    return "ask" if unusable or alerts or (secrets and not covered) else "allow"


def test_every_combination_of_facts_gets_the_documented_verdict(monkeypatch):
    assert len(FACTS) == 768
    wrong = [(f, got) for f in FACTS if (got := decide(monkeypatch, *f).verdict) != expected(*f)]
    assert wrong == []


def test_the_reason_the_rule_and_the_confinement_go_with_the_verdict(monkeypatch):
    monkeypatch.setitem(RULES, "allow", {**RULES["allow"], "when": {"tool": "t", "arg_keys": ["path"]}, "confine": {"path": "read"}})
    for f in FACTS:
        default, deny, ask, allow, error, unusable, alerts, secrets, secrets_ok = f
        d = decide(monkeypatch, *f)
        allow = allow and (secrets or not secrets_ok)
        if deny:
            want = ("d", "rule:d")
        elif error:
            want = ("a" if ask else None, "rule_error:err")
        elif ask:
            want = ("a", "rule:a")
        elif allow or default == "allow":
            rid = "ok" if allow else None
            want = (("registry_unusable",) * 2 if unusable else (rid, "alert") if alerts else (rid, "secrets") if secrets and not (allow and secrets_ok)
                    else (rid, "rule:ok" if allow else "default"))
        else:
            want = (None, "default")
        assert (d.rule_id, d.reason) == want, f
        assert d.confine == ({"path": "read"} if d.verdict == "allow" and allow else None), f
        assert d.escalated == (not deny and not error and not ask and (allow or default == "allow") and d.verdict == "ask"), f


@pytest.mark.parametrize("fact", ["deny", "ask", "error", "unusable", "alerts"])
def test_one_more_reason_for_care_never_loosens_a_decision(monkeypatch, fact):
    names = ["default", "deny", "ask", "allow", "error", "unusable", "alerts", "secrets", "secrets_ok"]
    i = names.index(fact)
    looser = [f for f in FACTS if not f[i]
              if RANK[decide(monkeypatch, *f[:i], True, *f[i + 1:]).verdict] > RANK[decide(monkeypatch, *f).verdict]
              if not (fact in ("ask", "error") and f[0] == "deny" and decide(monkeypatch, *f).reason == "default")]      # a rule that asks speaks before a default deny, on purpose
    assert looser == []


ARGS = {"none": {}, "plain": {"n": 1}, "path": {"path": "/a"}, "two": {"path": "/a", "dest": "/b"}, "list": {"paths": ["/a", "/b"]},
        "object": {"path": {"path": "/a"}}, "nested": {"opts": {"path": "/a"}}, "deep": {"path": [["/a"]]}, "too-big": {f"k{i}": 1 for i in range(P.MAX_PATH_WALK + 1)}}
CONFINE = (None, {}, {"path": "read"}, {"path": "write"}, {"path": "read", "dest": "write"}, {"paths": "read"})


def test_the_confinement_floor_never_loosens_and_lets_through_only_what_can_be_confined():
    seen = set()
    for verdict, rid, confine, (name, args), conf, wconf in itertools.product(
            ("allow", "ask", "deny"), (None, "r"), CONFINE, ARGS.items(), (True, False, None, "yes"), (True, False, None, 1)):
        d = P.Decision(verdict, rid, (), "x", False, confine)
        got = P.confinement_floor(d, args, conf, wconf)
        assert RANK[got.verdict] <= RANK[verdict]
        if verdict != "allow":
            assert got is d
            continue
        paths = {"path": {"path"}, "two": {"path", "dest"}, "list": {"paths"}, "none": set(), "plain": set()}.get(name)
        if confine is None:
            ok = rid is None and paths == set()
        else:
            ok = paths is not None and paths <= set(confine) and (not confine or conf is True) and ("write" not in confine.values() or wconf is True)
        assert got.verdict == ("allow" if ok else "ask"), (rid, confine, name, conf, wconf)
        seen.add((name, got.verdict))
    assert {v for _n, v in seen} == {"allow", "ask"}
