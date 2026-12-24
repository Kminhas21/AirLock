"""Generated arguments (fixed seeds) for the places where two parts must agree or a rule must hold for any input: file paths, the policy and the
proxy finding the same path arguments, one more deny rule, and secrets in text."""
import json
import os
import random

import pytest

import eventlog
import policy as P
from sentinel_proxy import config as C
from sentinel_proxy import confine

N = int(os.environ.get("GENERATED_CASES", "1500"))
SEGMENTS = ["a", "b", "..", ".", "", "a b", "...", "\u00e9", "..a", "team", "teamevil", "~", "%2e%2e", "\\", "-"]
KEYS = ["path", "paths", "file_path", "filePath", "targetDir", "dest", "src_1", "path2", "url", "note", "opts", "items", "folder", "include_folders", "mail_folder", "URLPath",
        "fileName", "max_file_names", "0", "", "PATH", "x.path", "\u00e9_path", "outputFiles", "xpath", "cwd"]
LEAVES = ["/a/b", "a", "", "INBOX", True, False, None, 0, 7, 1.5, "../x", "/a\x00b", "~/x"]


def path(rng):
    return rng.choice(["/", "//", "///", "", "./", "../"]) + "/".join(rng.choice(SEGMENTS) for _ in range(rng.randrange(7)))


def tree(rng, depth=0):
    r = rng.random()
    if depth > 5 or r < 0.5:
        return rng.choice(LEAVES)
    if r < 0.8:
        return {rng.choice(KEYS): tree(rng, depth + 1) for _ in range(rng.randrange(4))}
    return [tree(rng, depth + 1) for _ in range(rng.randrange(4))]


def args(rng):
    a = {rng.choice(KEYS): tree(rng) for _ in range(rng.randrange(1, 5))}
    if rng.random() < 0.05:                                   # deeper than the walk goes
        v = "/a"
        for _ in range(rng.randrange(P.MAX_DEPTH - 2, P.MAX_DEPTH + 3)):
            v = {"path": v} if rng.random() < 0.5 else [v]
        a["deep"] = v
    return a


def walked(s):
    """Where an absolute path without symlinks ends, one segment at a time, as the kernel walks it."""
    at = []
    for seg in s.split("/"):
        if seg == "..":
            del at[-1:]
        elif seg not in ("", "."):
            at.append(seg)
    return at


def test_a_normalised_path_leads_where_the_kernel_goes_and_stays_put():
    rng = random.Random(1)
    for _ in range(N * 4):
        s = path(rng)
        n = P.normalize_path(s)
        assert P.normalize_path(n) == n, s
        if s.startswith("/"):
            assert n == "/" + "/".join(walked(s)), s
        else:
            assert not n.startswith("/"), s


@pytest.mark.parametrize("prefix", ["/", "/team", "/team/a b", "/a/b"])
def test_under_is_true_exactly_for_what_lies_below(prefix):
    rng = random.Random(2)
    base = walked(prefix)
    hits = 0
    for _ in range(N * 2):
        s = (prefix if rng.random() < 0.6 else "") + rng.choice(["/", "", "//"]) + path(rng)
        got = P._under(s, prefix)
        if not s.startswith("/"):
            assert got is None, s
            continue
        assert got == (walked(s)[:len(base)] == base), s
        hits += bool(got)
    assert hits > N / 5


def test_the_policy_and_the_proxy_find_the_same_path_arguments():
    rng = random.Random(3)
    cut = found = 0
    for _ in range(N * 2):
        a = args(rng)
        got = P.path_values(a)
        assert got == confine.path_values(a), a
        cut += not got[1]
        found += bool(got[0])
    assert cut > 10 and found > N / 2


def rule(rng, i, verdict):
    when = {}
    if rng.random() < 0.6:
        when["tool"] = rng.choice(["t", "u", ["t", "u"], "t*"])
    if rng.random() < 0.3:
        when["server"] = rng.choice(["s", "z"])
    if rng.random() < 0.6 or not when:
        op = rng.choice(["exists", "not_exists", "equals", "under", "not_under", "contains", "glob"])
        cond = {"path": rng.choice(["path", "note", "opts.path", "url"]), "op": op}
        if op not in ("exists", "not_exists"):
            cond["value"] = rng.choice(["/a", "/team", "/a/b"])
        when["args"] = [cond]
    return {"id": f"r{i}", "verdict": verdict, "when": when}


def test_one_more_deny_or_ask_rule_never_loosens_a_decision():
    rng = random.Random(4)
    rank = {"deny": 0, "ask": 1, "allow": 2}
    changed = 0
    for _ in range(N):
        rules = [rule(rng, i, rng.choice(["allow", "ask", "deny"])) for i in range(rng.randrange(4))]
        extra = rule(rng, 9, rng.choice(["deny", "ask"]))
        default = rng.choice(["ask", "allow"])                # an ask rule speaks before a default deny, on purpose
        call = ("s", rng.choice(["t", "u", "v"]), args(rng))
        before = P.load_policy({"version": 1, "default": default, "rules": rules}).evaluate(*call).verdict
        at = rng.randrange(len(rules) + 1)
        after = P.load_policy({"version": 1, "default": default, "rules": rules[:at] + [extra] + rules[at:]}).evaluate(*call).verdict
        assert rank[after] <= rank[before], (rules, extra, default, call)
        changed += after != before
    assert changed > N / 20


ALPHABET = ["a", "b", "ab", "aba", "\n", " ", "$", ".*", "\u00e9", "[", "]", "tok-", "\\1"]


@pytest.mark.parametrize("scrub", [C.scrub, eventlog.scrub], ids=["proxy", "event-log"])
def test_no_secret_is_left_in_scrubbed_text(scrub):
    rng = random.Random(5)
    marker = "[REDACTED]"
    hidden = 0
    for _ in range(N * 2):
        secrets = {"".join(rng.choice(ALPHABET) for _ in range(rng.randrange(2, 7))) for _ in range(rng.randrange(1, 4))}
        text = "".join(rng.choice([*secrets, *ALPHABET]) for _ in range(rng.randrange(10)))
        out = scrub(text, secrets)
        for s in secrets:
            left = out.replace(marker, "\x00")                # the marker itself may hold a secret such as "["
            assert s not in left, (text, secrets, out)
        if not any(s in text for s in secrets) and scrub is eventlog.scrub:
            assert out == text
        hidden += out != text
        whole = rng.choice(sorted(secrets))                   # no piece of a secret that contains a shorter one stays readable
        secrets.add(whole[:-1] if len(whole) > 2 else whole)
        assert scrub(f"<{whole}>", secrets) == f"<{marker}>", (whole, secrets)
    assert hidden > N / 4


def test_what_the_event_log_stores_is_json_and_storing_it_again_changes_nothing():
    rng = random.Random(6)
    for _ in range(N):
        a = {**args(rng), rng.choice(["api_key", "Password", "note"]): "v-" + str(rng.random())}
        once = eventlog.sanitize_payload({"args": a})
        json.loads(json.dumps(once, allow_nan=False))
        assert eventlog.sanitize_payload(once) == once, a
        for k in ("api_key", "Password"):
            assert once["args"].get(k, eventlog.REDACTED) == eventlog.REDACTED
        deep = {"token": "v-hidden"}
        for _i in range(rng.randrange(6)):
            deep = rng.choice([{"x": deep}, [deep]])
        assert "v-hidden" not in json.dumps(eventlog.sanitize_payload({"args": deep})), deep


def test_a_line_of_a_multi_line_secret_is_not_left_either():
    key = "-----BEGIN KEY-----\nMIIabcdefghijklmnop\r\nqrstuvwxyz0123456789\n-----END KEY-----"
    out = C.scrub("line 1: MIIabcdefghijklmnop\nqrstuvwxyz0123456789 end", [key])
    assert out == "line 1: [REDACTED]\n[REDACTED] end"
