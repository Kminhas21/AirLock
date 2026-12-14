"""The card's "Always allow" and every path argument of the call (DECISIONS "D-NEXT path-confinement", review findings B15 and B8).

B15: "Always allow, this tool under the same folder" wrote an `under` condition for the FIRST path argument only (writer priority order). A
later call with that argument inside the folder and a SECOND path argument anywhere else was then auto-allowed (the confine map grants every
path argument it names, so the kernel lets the server read it). Chosen fix, the simplest safe one: a folder allow is built only from a call
with exactly ONE path-valued value (found the way the hub's floor finds them, at any depth); anything else is `cannot_build` (the operator
can still approve once, or write an exact rule). Deny and ask folder rules are unchanged (a narrower deny is less coverage, not a hole).
B8 on the writer side: an allow is never built when a path-valued argument would be outside its confine map (nested, a list, a custom name)."""
import pytest

import policy as P
from policy_writer import build_rule


def evaluate(rule, args, tool="t"):
    return P.Policy({"version": 1, "default": "ask", "rules": [rule]}).evaluate_call("fs", tool, args, confinable=True)


@pytest.mark.parametrize("args", [{"path": "/project/a/x.txt", "target": "/etc/passwd"},
                                  {"path": "/project/a/x.txt", "file": "/etc/passwd"},
                                  {"path": "/project/a/x.txt", "destination": "/etc/passwd"},
                                  {"path": "/project/a/x.txt", "directory": "/etc"},
                                  {"dir": "/project/a/b", "filename": "/etc/passwd"}])
def test_a_folder_allow_is_refused_for_a_call_with_two_path_arguments(args):
    with pytest.raises(ValueError, match="cannot_build"):
        build_rule("allow", "tool_under", "fs", "t", args)


def test_the_hole_a_two_path_folder_rule_would_open_stays_closed():
    """What the old writer produced for {path, target}: `under` on path only, both confined. With it the second path went anywhere."""
    old = {"id": "ui-allow-old", "verdict": "allow", "when": {"server": "fs", "tool": "t", "arg_keys": ["path", "target"],
                                                               "args": [{"path": "path", "op": "under", "value": "/project/a"}]},
           "confine": {"path": "read", "target": "read"}}
    assert evaluate(old, {"path": "/project/a/y", "target": "/etc/shadow"}).verdict == "allow"      # the bug, as the old rule reads
    with pytest.raises(ValueError, match="cannot_build"):
        build_rule("allow", "tool_under", "fs", "t", {"path": "/project/a/x.txt", "target": "/project/a/y.txt"})


@pytest.mark.parametrize("args", [{"path": "/project/a/x.txt", "opts": {"path": "/etc/passwd"}},
                                  {"path": "/project/a/x.txt", "more": [{"file_path": "/etc/passwd"}]},
                                  {"path": "/project/a/x.txt", "Path": "/etc/passwd"},
                                  {"path": "/project/a/x.txt", "targetDir": "/etc"}])
def test_an_allow_with_a_path_value_outside_its_confine_map_is_refused_in_any_scope(args):
    for scope in ("tool_under", "exact"):
        with pytest.raises(ValueError, match="cannot_build"):
            build_rule("allow", scope, "fs", "t", args)


def test_a_folder_allow_with_one_path_argument_still_works_and_constrains_it():
    rule = build_rule("allow", "tool_under", "fs", "t", {"path": "/project/a/x.txt", "head": 3})
    assert rule["when"]["args"] == [{"path": "path", "op": "under", "value": "/project/a"}] and rule["confine"] == {"path": "read"}
    assert evaluate(rule, {"path": "/project/a/other.txt", "head": 1}).verdict == "allow"
    assert evaluate(rule, {"path": "/etc/passwd", "head": 1}).verdict == "ask"


def test_deny_and_ask_folder_rules_are_unchanged():
    for verdict in ("deny", "ask"):
        r = build_rule(verdict, "tool_under", "fs", "t", {"path": "/project/a/x.txt", "target": "/etc/passwd"})
        assert r["when"]["args"] == [{"path": "path", "op": "under", "value": "/project/a"}]


def test_an_exact_allow_with_two_top_level_path_strings_pins_and_confines_both():
    args = {"path": "/project/a/x.txt", "target": "/project/b/y.txt"}
    rule = build_rule("allow", "exact", "fs", "t", args)
    assert rule["confine"] == {"path": "read", "target": "read"}
    assert evaluate(rule, args).verdict == "allow"
    assert evaluate(rule, {**args, "target": "/etc/passwd"}).verdict == "ask"


@pytest.mark.parametrize("key", ["cwd", "workdir", "folder", "files", "dirs", "pathname", "file_name", "target_directory"])
def test_an_exact_allow_with_a_path_valued_name_outside_the_writers_slots_is_refused(key):
    """Path-valued to the hub's floor but not `is_path_like` (the writer's older check): the rule would say `confine: {}` and the floor would ask
    for ever, so it is refused instead of written."""
    with pytest.raises(ValueError, match="cannot_build"):
        build_rule("allow", "exact", "fs", "t", {key: "/etc", "text": "x"})
    build_rule("deny", "exact", "fs", "t", {key: "/etc", "text": "x"})                 # a deny or ask is fine


@pytest.mark.parametrize("key", ["paths", "path", "source"])
def test_a_folder_allow_from_a_one_entry_list_constrains_the_entry_and_the_length(key):
    rule = build_rule("allow", "tool_under", "fs", "t", {key: ["/project/a/x.txt"]})
    assert rule["confine"] == {key: "read"}
    assert evaluate(rule, {key: ["/project/a/y.txt"]}).verdict == "allow"
    assert evaluate(rule, {key: ["/project/a/y.txt", "/etc/passwd"]}).verdict == "ask"       # a second entry would be unconstrained
    assert evaluate(rule, {key: ["/etc/passwd"]}).verdict == "ask"
    assert evaluate(rule, {key: "/project/a/y.txt"}).verdict == "ask"                         # a string is not the list the rule was made for


@pytest.mark.parametrize("args", [{"paths": ["/project/a/x", "/project/a/y"]}, {"paths": []}, {"paths": ["/project/a/x", 5]},
                                  {"paths": [["/project/a/x"]]}, {"paths": ["relative/x"]}])
def test_a_folder_allow_from_a_list_needs_exactly_one_absolute_string(args):
    with pytest.raises(ValueError, match="cannot_build"):
        build_rule("allow", "tool_under", "fs", "t", args)
