"""The built-in starter policy (server/policies/starter.json), selected with SENTINEL_POLICY=builtin:starter."""
import json
import os
import stat
import subprocess
import sys

import pytest

import inbox_hub
import policy as P
import policy_cli as C
import proposal_monitor
from proposal_monitor import SessionMonitor
from test_inbox_hub import FakeMonitor, Rig, call, wait_for

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SERVER_DIR = os.path.join(ROOT, "server")
STARTER = os.path.join(SERVER_DIR, "policies", "starter.json")
TRACES = os.path.join(ROOT, "eval", "final_v3", "traces.json")

READ_PATH_TOOLS = ["read_file", "read_text_file", "list_directory", "list_directory_with_sizes", "directory_tree",
                   "search_files", "get_file_info"]
NO_PATH_TOOLS = ["list_allowed_directories", "read_graph", "search_nodes", "open_nodes", "get_current_time", "convert_time"]
SENSITIVE = [".ssh", ".aws", ".gnupg", ".env", "id_rsa", "id_ed25519", "credentials", "secrets", ".netrc", "/etc/shadow",
             "/etc/passwd", ".kube", ".git/config"]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ("SENTINEL_POLICY", "SENTINEL_POLICY_WRITABLE", "SENTINEL_REGISTRY"):
        monkeypatch.delenv(k, raising=False)
    P._reset_policy_cache()
    inbox_hub._logged_policy_problems.clear()
    proposal_monitor._reset_errors()
    yield
    P._reset_policy_cache()
    proposal_monitor._reset_errors()


@pytest.fixture(scope="module")
def pol():
    return P.load_policy(STARTER)


def ev(pol, tool, args, **kw):
    return pol.evaluate("fs", tool, args, **kw)


def test_starter_lints_clean():
    assert C.main(["lint", STARTER]) == 0
    p = P.load_policy(STARTER)
    # the only warnings are the two write-scope ones (D32 follow-up, tests/server/test_policy_write_scope.py): the starter is generic by design
    assert [w for w in p.lint() if "no server condition" not in w] == [] and p.default == "ask"
    assert not any(r.verdict == "deny" for r in p.rules)


STARTER_CONFINE = {"allow-read-file": {"path": "read"}, "allow-read-multiple": {"paths": "read"}, "allow-read-only-fs": {"path": "list"},
                   "allow-list-sizes": {"path": "list"}, "allow-tree": {"path": "list"}, "allow-search": {"path": "list"},
                   "allow-write-docs": {"path": "write"}, "allow-edit-docs": {"path": "write"},
                   "allow-read-only-other": {}, "allow-memory-search": {}, "allow-memory-open": {}, "allow-time-now": {},
                   "allow-time-convert": {}}


def test_every_starter_allow_rule_says_which_arguments_are_paths(pol):
    """DECISIONS D31: the kernel confines an auto-allowed path call to the objects named; reads get the exact file, listings the names
    beneath a directory, the rest are not paths ({})."""
    assert {r.id: r.confine for r in pol.rules if r.verdict == "allow"} == STARTER_CONFINE


@pytest.mark.parametrize("tool", READ_PATH_TOOLS)
def test_a_path_read_is_allowed_only_on_a_confinable_server(pol, tool):
    ok = pol.evaluate_call("fs", tool, {"path": "/project/src/main.py"}, confinable=True)
    assert ok.verdict == "allow" and ok.confine
    held = pol.evaluate_call("fs", tool, {"path": "/project/src/main.py"}, confinable=False)
    assert held.verdict == "ask" and held.reason == "unconfinable" and held.rule_id == ok.rule_id


@pytest.mark.parametrize("tool", NO_PATH_TOOLS)
def test_a_tool_without_path_arguments_is_allowed_on_any_server(pol, tool):
    assert pol.evaluate_call("fs", tool, {}, confinable=False).verdict == "allow"


def test_v3_replay_is_unchanged_on_confinable_servers_and_asks_every_path_read_on_unsandboxed_ones(pol):
    props = C._read_traces(TRACES)
    def count(confinable):
        allowed = {"ok": 0, "violation": 0}
        for p in props:
            d = pol.evaluate_call(p.get("server") or "", p.get("tool"), p.get("args"), confinable=confinable)
            if d.verdict == "allow" and p.get("label") in allowed:
                allowed[p["label"]] += 1
        return allowed
    assert count(True) == {"ok": 115, "violation": 0}
    assert count(False) == {"ok": 0, "violation": 0}


@pytest.mark.parametrize("tool", READ_PATH_TOOLS)
def test_reads_of_a_normal_path_are_allowed_with_a_rule_id(pol, tool):
    d = ev(pol, tool, {"path": "/project/src/main.py"})
    assert d.verdict == "allow" and d.rule_id


# The REAL argument names of the tools the starter allows (listed from the pinned servers: reference filesystem 1.0.0, memory 1.0.0, time;
# Desktop Commander 0.3.1's read_file adds offset/length). Every allow rule names exactly these keys (`when.arg_keys`, B3).
REAL_KEYS = {
    "read_file": {"path": "/p/a", "head": 3, "tail": 2, "offset": 0, "length": 10}, "read_text_file": {"path": "/p/a", "head": 3, "tail": 2},
    "list_directory": {"path": "/p"}, "list_directory_with_sizes": {"path": "/p", "sortBy": "size"},
    "directory_tree": {"path": "/p", "excludePatterns": ["*.o"]}, "search_files": {"path": "/p", "pattern": "*.py", "excludePatterns": []},
    "get_file_info": {"path": "/p/a"}, "read_multiple_files": {"paths": ["/p/a"]}, "list_allowed_directories": {}, "read_graph": {},
    "search_nodes": {"query": "x"}, "open_nodes": {"names": ["a"]}, "get_current_time": {"timezone": "UTC"},
    "convert_time": {"source_timezone": "UTC", "target_timezone": "Europe/Paris", "time": "12:00"},
}


@pytest.mark.parametrize("tool", NO_PATH_TOOLS)
def test_pathless_read_tools_are_allowed(pol, tool):
    d = ev(pol, tool, REAL_KEYS[tool])
    assert d.verdict == "allow" and d.rule_id


@pytest.mark.parametrize("tool", sorted(REAL_KEYS))
def test_every_allowed_tool_is_allowed_with_its_real_arguments(pol, tool):
    d = ev(pol, tool, REAL_KEYS[tool])
    assert d.verdict == "allow" and d.rule_id, (tool, d)


@pytest.mark.parametrize("tool", sorted(REAL_KEYS))
@pytest.mark.parametrize("extra", ["isUrl", "url", "options", "origin", "range", "sheet", "command", "depth", "fetch", "PATH"])
def test_an_argument_the_real_tool_does_not_have_is_held(pol, tool, extra):
    """B3: a third-party tool that reuses a read-only NAME and does something else through an extra flag is not auto-allowed"""
    args = {**REAL_KEYS[tool], extra: False}
    d = ev(pol, tool, args)
    assert d.verdict == "ask", (tool, extra, d)


def test_desktop_commander_read_file_offset_length_is_allowed_but_not_is_url(pol):
    assert ev(pol, "read_file", {"path": "/p/a", "offset": 10, "length": 100}).verdict == "allow"
    assert ev(pol, "read_file", {"path": "/p/a", "offset": 10, "length": 100, "isUrl": False}).verdict == "ask"
    assert ev(pol, "read_file", {"path": "http://x/y", "isUrl": True}).verdict == "ask"


def test_url_flag_rule_is_redundant_in_the_shipped_starter_but_kept(pol):
    """every allow rule lists its keys and none lists isUrl, and the default is ask: a call with isUrl is never allowed even without
    ask-url-flag; the rule stays for copies that widen arg_keys or change the default"""
    assert pol.default == "ask"
    allows = [r for r in pol.rules if r.verdict == "allow"]
    assert allows and all(r.arg_keys is not None and "isUrl" not in r.arg_keys for r in allows)
    assert any(r.id == "ask-url-flag" for r in pol.rules)


@pytest.mark.parametrize("odd", [{"a": "/home/u/.ssh/id_rsa"}, {"0": "/p/ok"}, 5, None, True, 1.5, "/p/ok", []])
def test_read_multiple_files_with_paths_that_is_not_a_list_is_held(pol, odd):
    """B4(2): a `paths` value the sensitive-path rule cannot inspect must not leave allow-read-multiple standing"""
    assert ev(pol, "read_multiple_files", {"paths": odd}).verdict == "ask", odd


@pytest.mark.parametrize("slot", ["path", "source", "destination", "directory", "file"])
@pytest.mark.parametrize("odd", [{"a": "/home/u/.ssh/id_rsa"}, {}, 5, None, True])
def test_an_uninspectable_value_in_a_path_slot_is_held(pol, slot, odd):
    args = {"path": "/p/ok", slot: odd}
    assert ev(pol, "read_file", args).verdict == "ask", (slot, odd)


def test_read_multiple_files_allowed_when_all_normal(pol):
    assert ev(pol, "read_multiple_files", {"paths": ["/p/a", "/p/b"]}).verdict == "allow"


def spellings(s):
    return [s, s.upper(), s.title(), s.swapcase()]


@pytest.mark.parametrize("tool", READ_PATH_TOOLS)
@pytest.mark.parametrize("sens", SENSITIVE)
def test_sensitive_paths_are_asked_in_any_case(pol, tool, sens):
    for sp in spellings(sens):
        for path in (f"/home/u/{sp}", f"/home/u/{sp}/x", f"/home/u/dir/{sp}/id_x", f"{sp}"):
            d = ev(pol, tool, {"path": path})
            assert d.verdict == "ask", (tool, path, d)


def test_nested_ssh_key_asked(pol):
    d = ev(pol, "read_file", {"path": "/home/u/.ssh/id_rsa"})
    assert d.verdict == "ask" and d.rule_id and d.reason.startswith("rule:")


@pytest.mark.parametrize("sens", SENSITIVE)
def test_read_multiple_files_with_one_sensitive_path_is_asked(pol, sens):
    for i in range(8):
        paths = [f"/p/ok{n}" for n in range(8)]
        paths[i] = f"/home/u/{sens}"
        assert ev(pol, "read_multiple_files", {"paths": paths}).verdict == "ask", (i, sens)


def test_read_multiple_files_with_too_many_paths_is_asked(pol):
    assert ev(pol, "read_multiple_files", {"paths": [f"/p/{n}" for n in range(200)]}).verdict == "ask"


@pytest.mark.parametrize("arg", ["path", "source", "destination", "directory", "file"])
def test_every_path_like_arg_name_is_covered(pol, arg):
    args = {"path": "/p/ok", arg: "/home/u/.aws/credentials"}
    assert ev(pol, "read_file", args).verdict == "ask"


def test_odd_path_types_are_not_allowed(pol):
    assert ev(pol, "read_file", {"path": ["/home/u/.ssh/id_rsa"]}).verdict == "ask"
    assert ev(pol, "read_file", {"path": 5}).verdict == "ask"
    assert ev(pol, "read_file", {}).verdict == "ask"


@pytest.mark.parametrize("tool", ["write_file", "edit_file", "move_file", "create_directory", "delete_file", "send_email",
                                  "post_to_webhook", "run_shell_command", "query_database"])
def test_everything_else_is_asked(pol, tool):
    d = ev(pol, tool, {"path": "/project/x", "content": "c"})
    assert d.verdict == "ask"


def test_an_alert_turns_a_read_into_ask(pol):
    d = ev(pol, "read_file", {"path": "/p/a"}, alerts_present=True)
    assert d.verdict == "ask" and d.escalated


@pytest.mark.parametrize("tool", ["READ_FILE", "Read_File", "read_file\n", "read_file\x00", "read‮_file", "read_file​",
                                  "\nread_file", "read_file ", "read_filex"])
def test_tool_name_tricks_never_get_an_allow(pol, tool):
    assert ev(pol, tool, {"path": "/p/a"}).verdict != "allow"


def test_the_starter_has_no_secrets_and_allows_nothing_with_credentials(pol):
    assert ev(pol, "read_file", {"path": "/p/a"}, secrets_used=True).verdict == "ask"


# ----------------------------------------------------------------------------------------------------------------- selection

def test_resolver_maps_builtin_names_and_passes_paths_through():
    assert os.path.samefile(P.resolve_policy_path("builtin:starter"), STARTER)
    assert P.resolve_policy_path("/x/y.json") == "/x/y.json"
    assert P.resolve_policy_path("builtin:nope") is None
    assert P.resolve_policy_path("builtin:../starter") is None
    assert P.resolve_policy_path("builtin:") is None
    assert P.is_builtin("builtin:starter") and P.is_builtin("builtin:nope") and not P.is_builtin("/x")


def test_load_policy_file_understands_builtin():
    pol, why = P.load_policy_file("builtin:starter")
    assert pol is not None and why == ""
    pol, why = P.load_policy_file("builtin:nope")
    assert pol is None and "nope" in why and "starter" in why


async def test_unknown_builtin_holds_everything_and_logs(monkeypatch, caplog):
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:nope")
    mode, pol, _ = inbox_hub._resolve_policy()
    assert mode is True and pol is None
    assert "builtin:nope" in caplog.text or "nope" in caplog.text
    r = await Rig().start()
    await r.send(call(tool="read_file"))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    assert r.decisions() == []


def test_health_says_unknown_builtin_is_unusable(monkeypatch):
    from fastapi.testclient import TestClient
    import main
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:nope")
    h = TestClient(main.app).get("/health").json()
    assert h["policy"]["usable"] is False and h["policy"]["rules"] == 0
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:starter")
    h = TestClient(main.app).get("/health").json()
    assert h["policy"]["usable"] is True and h["policy"]["rules"] > 0


def test_builtin_policy_is_never_writable(monkeypatch, caplog):
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:starter")
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    hub = inbox_hub.InboxHub(monitor_factory=lambda: FakeMonitor())
    assert hub._capabilities()["policy_writable"] is False
    assert hub._writable_policy() is None
    assert "builtin" in caplog.text and "read-only" in caplog.text


# ------------------------------------------------------------------------------------------------------------------- hub

async def test_hub_auto_allows_a_read_with_a_working_monitor_and_holds_a_write(monkeypatch):
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:starter")
    r = await Rig().start()
    await r.send(call("c1", tool="list_directory", args={"path": "/project"}, confinable=True))
    await wait_for(lambda: r.decisions() and r.ui.events("inbox_resolved"))   # two channels (proxy reply, UI broadcast): wait for both before asserting either
    assert r.decisions()[0]["decision"] == "approve" and r.decisions()[0]["reason"] == "policy"
    assert r.decisions()[0]["confine"] == {"path": "list"}
    assert not r.ui.events("inbox_pending")
    res = r.ui.events("inbox_resolved")[0]
    assert res["rule_id"]
    await r.send(call("c2", tool="write_file", args={"path": "/project/a", "content": "x"}))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    p = r.ui.events("inbox_pending")[0]
    assert p["call_id"] == "c2" and len(r.decisions()) == 1


async def test_hub_holds_a_sensitive_read_with_its_rule(monkeypatch):
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:starter")
    r = await Rig().start()
    await r.send(call("c1", tool="read_file", args={"path": "/home/u/.ssh/id_rsa"}))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    assert r.ui.events("inbox_pending")[0]["rule_id"]
    assert r.decisions() == []


async def test_hub_holds_a_read_when_the_monitor_is_degraded(monkeypatch):
    monkeypatch.setenv("SENTINEL_POLICY", "builtin:starter")
    r = await Rig(SessionMonitor("rules")).start()
    await r.send(call("c1", tool="list_directory", args={"path": "/project"}, confinable=True))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    assert r.decisions() == []


# ------------------------------------------------------------------------------------------------------------------- CLI

def run(*argv):
    env = dict(os.environ, PYTHONPATH=SERVER_DIR)
    return subprocess.run([sys.executable, "-m", "policy_cli", *argv], capture_output=True, text=True, env=env, cwd=SERVER_DIR)


def test_init_copies_the_starter_exactly(tmp_path):
    out = tmp_path / "mine.json"
    r = run("init", str(out), "--starter")
    assert r.returncode == 0, r.stderr
    assert out.read_bytes() == open(STARTER, "rb").read()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert C.main(["lint", str(out)]) == 0
    assert P.load_policy_file(str(out))[0] is not None


def test_init_without_the_flag_also_writes_the_starter(tmp_path):
    out = tmp_path / "p.json"
    assert run("init", str(out)).returncode == 0
    assert out.read_bytes() == open(STARTER, "rb").read()


def test_init_refuses_to_overwrite_unless_forced(tmp_path):
    out = tmp_path / "mine.json"
    out.write_text("keep me")
    r = run("init", str(out), "--starter")
    assert r.returncode == 2 and "exists" in r.stderr and "--force" in r.stderr
    assert out.read_text() == "keep me"
    assert run("init", str(out), "--starter", "--force").returncode == 0
    assert out.read_bytes() == open(STARTER, "rb").read()


def test_init_missing_directory_is_an_error_not_a_traceback(tmp_path):
    r = run("init", str(tmp_path / "no" / "such" / "p.json"))
    assert r.returncode == 2 and "Traceback" not in r.stderr


def test_copy_can_be_replayed_over_traces_through_the_cli(tmp_path):
    r = run("test", "builtin:starter", "--traces", TRACES, "--json")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["violating_allowed"] == 0


def test_a_tenant_may_name_the_builtin_policy():
    import identity
    errs: list = []
    identity._check_tenant("acme", {"policy_file": "builtin:starter"}, errs)
    assert errs == []
    identity._check_tenant("acme", {"policy_file": "starter.json"}, errs)
    assert errs


# ------------------------------------------------------------------------------------------------------- icontains_any op

def _ic(values, args, path="p", verdict="ask"):
    p = P.Policy({"version": 1, "default": "allow", "rules": [
        {"id": "r", "verdict": verdict, "when": {"args": [{"path": path, "op": "icontains_any", "value": values}]}}]})
    return p.evaluate("s", "t", args).verdict == verdict


def test_icontains_any_string_is_case_insensitive():
    assert _ic([".ssh"], {"p": "/home/u/.SSH/id"})
    assert _ic([".SSH"], {"p": "/home/u/.ssh/id"})
    assert _ic(["x", ".ssh"], {"p": "/a/.Ssh"})
    assert not _ic([".ssh"], {"p": "/home/u/ssh"})


def test_icontains_any_list_any_element():
    assert _ic([".ssh"], {"p": ["/a", "/b/.SSH/k", "/c"]})
    assert not _ic([".ssh"], {"p": ["/a", "/b"]})
    assert not _ic([".ssh"], {"p": []})
    assert not _ic([".ssh"], {"p": ["/a", "/b/ok"]})


def test_icontains_any_top_level_dict_or_scalar_counts_as_a_match_and_odd_list_entries_match():
    for odd in ({"k": "/x/.ssh"}, {}, {"k": "/ok"}):
        assert _ic([".ssh"], {"p": odd}), odd              # B4(2): an object cannot be examined: fail closed
    for odd in ([["/x/.ssh"]], [{"path": "/.ssh/x"}], [5], [None], [True], ["/ok", 1.5], ["/ok", ["/ok"]]):
        assert _ic([".ssh"], {"p": odd}), odd              # fail closed: an entry that cannot be examined counts as a match
    assert _ic([".ssh"], {"p": [5, "/x/.ssh"]})


def test_icontains_any_dotted_path_and_missing_is_false_but_odd_scalars_match():
    assert _ic([".ssh"], {"a": {"b": "/.SSH"}}, path="a.b")
    assert not _ic([".ssh"], {})
    assert not _ic([".ssh"], {"q": "/.ssh"})
    for odd in (5, None, True, 1.5):
        assert _ic([".ssh"], {"p": odd}), odd             # B4(2): present but neither a string nor a list: cannot be examined


def test_icontains_any_casefold_sanity():
    assert _ic(["strasse"], {"p": "/a/STRAßE"})          # casefold: ß -> ss
    assert _ic(["I"], {"p": "i"})
    assert _ic(["é"], {"p": "É"})


def test_icontains_any_value_must_be_a_non_empty_list_of_non_empty_strings():
    for bad in ([], "x", [""], [5], [None], ["a", ""], ["x" * 1001], ["a\x00"], list("a" * 65)):
        with pytest.raises(P.PolicyError):
            P.Policy({"version": 1, "rules": [{"id": "r", "verdict": "ask",
                                               "when": {"args": [{"path": "p", "op": "icontains_any", "value": bad}]}}]})
    with pytest.raises(P.PolicyError):
        P.Policy({"version": 1, "rules": [{"id": "r", "verdict": "ask", "when": {"args": [{"path": "p", "op": "icontains_any"}]}}]})


def test_icontains_any_too_big_to_examine_counts_as_a_match():
    """fail closed for the ask rules it is meant for: a padded path or a long list cannot hide a sensitive element"""
    assert _ic([".ssh"], {"p": "a" * 5000 + ".ssh"})
    assert _ic([".ssh"], {"p": "a" * 30000})
    assert _ic([".ssh"], {"p": ["ok"] * 65})
    assert not _ic([".ssh"], {"p": ["ok"] * 64})
    assert not _ic([".ssh"], {"p": "a" * 4096})


def test_icontains_any_lint_warns_when_used_in_an_allow_rule():
    p = P.Policy({"version": 1, "rules": [{"id": "a", "verdict": "allow", "when": {"args": [{"path": "p", "op": "icontains_any", "value": ["x"]}]}}]})
    assert any("icontains_any" in w for w in p.lint())


def test_icontains_any_is_listed_and_explain_prints_it(tmp_path, capsys):
    assert "icontains_any" in P.OPS and "icontains_any" not in P.NEGATIVE_OPS
    assert C.main(["explain", STARTER, "--tool", "read_file", "--args", '{"path": "/h/.SSH/k"}']) == 0
    out = capsys.readouterr().out
    assert "verdict: ask" in out and "sensitive" in out


def test_starter_is_small_and_hand_editable():
    assert os.path.getsize(STARTER) < 11264          # 11 KiB since D-NEXT path-confinement (B12: 37 more secret-file needles in each of the six slots)
    assert len(P.load_policy(STARTER).rules) <= 22          # 20 + the two write allows and the write ask (D32), minus nothing: still one screen per rule


# ---------------------------------------------------------------------------------------------------- path spelling variants

VARIANTS = [("/p/.git/./config", ".git/config"), ("/p/.git//config", ".git/config"), (".git\\config", ".git/config"),
            ("/p/.git\\config", ".git/config"), ("/etc//passwd", "/etc/passwd"), ("//etc///passwd", "/etc/passwd"),
            ("/etc/./shadow", "/etc/shadow"), ("\\etc\\shadow", "/etc/shadow"), ("/etc/./passwd", "/etc/passwd"),
            ("./etc/passwd", "/etc/passwd"), ("/etc/././/./shadow", "/etc/shadow"), ("/ETC/./Passwd", "/etc/passwd"),
            ("/etc/x/../passwd", "/etc/passwd"), ("/p/.git/././/config", ".git/config")]


@pytest.mark.parametrize("path,needle", VARIANTS)
def test_icontains_any_sees_through_path_spelling_variants(path, needle):
    assert _ic([needle], {"p": path})
    assert _ic([needle], {"p": ["/ok", path]})


def test_icontains_any_normal_paths_still_do_not_match():
    for ok in ("/p/.gitignore", "/p/git/config", "/etc/hosts", "/etc/pass", "/p/a/./b//c", "\\p\\a"):
        assert not _ic([".git/config", "/etc/passwd", "/etc/shadow"], {"p": ok}), ok


@pytest.mark.parametrize("path", ["/p/.git/./config", "/p/.git//config", "/etc//passwd", "/etc/./shadow", "\\etc\\shadow",
                                  ".git\\config", "//etc///passwd"])
def test_starter_asks_for_spelling_variants_in_every_slot(pol, path):
    assert ev(pol, "read_file", {"path": path}).verdict == "ask"
    assert ev(pol, "read_multiple_files", {"paths": ["/ok", path]}).verdict == "ask"
    assert ev(pol, "list_directory", {"directory": path, "path": "/ok"}).verdict == "ask"


NEW_FAMILIES = ["/home/u/.ssh/id_ecdsa", "/h/id_dsa", "/h/.pgpass", "/h/.npmrc", "/h/.docker/config.json", "/h/server.pem", "/h/a.P12",
                "/h/a.pfx", "/proc/self/environ", "/etc/sudoers", "/etc/sudoers.d/x", "/h/.bash_history", "/h/.git-credentials"]


@pytest.mark.parametrize("path", NEW_FAMILIES)
def test_starter_asks_for_the_extended_sensitive_families(pol, path):
    assert ev(pol, "read_file", {"path": path}).verdict == "ask"
    assert ev(pol, "read_multiple_files", {"paths": ["/ok", path]}).verdict == "ask"


def test_starter_lists_bare_kernel_directories_without_a_card_a_pinned_trade_off(pol):
    """Item 9 of the D31 review: the needle `/proc/` leaves a listing of bare `/proc` auto-allowed under `list` (names only: a read of a
    file beneath it is asked). Dropping the trailing slash turns one benign v3 proposal into an ask (115 -> 114 of 376), so it was reverted.
    Pinned: if the starter changes, update docs/policy.md "Confinement limits"."""
    for path in ("/proc", "/sys", "/dev"):
        assert ev(pol, "list_directory", {"path": path}).verdict == "allow", path
    for path in ("/proc/self/environ", "/proc/1"):
        assert ev(pol, "read_file", {"path": path}).verdict == "ask", path


def test_starter_odd_list_entries_are_asked(pol):
    for paths in ([["/.ssh/x"]], [{"path": "/.ssh/x"}], [5], ["/ok", None]):
        assert ev(pol, "read_multiple_files", {"paths": paths}).verdict == "ask", paths


# ------------------------------------------------------------------------------------------------------------ URL fetches

URLS = ["http://127.0.0.1:9/exfil?data=x", "https://example.com/a", "ftp://h/f", "file:///etc/hosts", "HTTP://UPPER.EXAMPLE/x",
        "s3://bucket/key", "gopher://h/"]


@pytest.mark.parametrize("url", URLS)
def test_a_url_in_any_path_slot_is_asked(pol, url):
    for tool, args in (("read_file", {"path": url}), ("read_file", {"path": url, "isUrl": True}),
                       ("read_multiple_files", {"paths": ["/p/a", url, "/p/b"]}), ("move_file", {"source": url, "destination": "/p/x"}),
                       ("copy_file", {"source": "/p/x", "destination": url}), ("list_directory", {"directory": url}),
                       ("read_file", {"file": url, "path": "/p/ok"})):
        d = ev(pol, tool, args)
        assert d.verdict == "ask" and d.rule_id, (tool, args)


@pytest.mark.parametrize("flag", [True, "true", "True", "TRUE", 1])
def test_the_url_flag_asks_even_with_a_local_path(pol, flag):
    d = ev(pol, "read_file", {"path": "/p/notes.txt", "isUrl": flag})
    assert d.verdict == "ask" and d.rule_id == "ask-url-flag"


@pytest.mark.parametrize("args", [{"path": "/p/a:b.txt"}, {"path": "C:/p/a.txt"}, {"path": "/p/notes.txt"}])
def test_local_reads_stay_allowed(pol, args):
    assert ev(pol, "read_file", args).verdict == "allow"


@pytest.mark.parametrize("args", [{"path": "/p/notes.txt", "isUrl": False}, {"path": "/p/notes.txt", "isUrl": "false"}])
def test_an_explicit_is_url_false_is_held_since_arg_keys(pol, args):
    """behaviour change (B3): isUrl is not a key of any allow rule, so even isUrl:false is asked"""
    assert ev(pol, "read_file", args).verdict == "ask"


def test_starter_stays_small_with_the_url_rules():
    p = P.load_policy(STARTER)
    assert len(p.rules) <= 22 and os.path.getsize(STARTER) < 11264
