"""Which arguments of an allowed call are paths, for the confinement floor (DECISIONS "D-NEXT path-confinement", review finding B8).

Before: the floor looked only at six top-level names (PATH_SLOTS). `file_path`, `Path`, `targetDir` or a nested `opts.path` were not paths to
it, so a default allow or an allow rule with `confine: {}` auto-allowed such a call and the proxy ran it UNCONFINED in the session process.
Now the floor finds path-valued arguments the way the policy's two-form matching does (`policy.is_path_valued`: the last non-index segment,
camelCase split), at any depth of the arguments. Each top-level argument that holds one must be in the deciding rule's `confine` map; arguments
too deep or too big to walk fail closed (ask). The proxy has the same walk (tests/proxy/test_confine_path_names.py keeps them equal)."""
import pytest

import policy as P

READ = {"id": "r", "verdict": "allow", "when": {"tool": "read_file", "arg_keys": ["path", "head", "opts", "file_path", "Path", "filePath"]},
        "confine": {"path": "read"}}
NONE = {"id": "n", "verdict": "allow", "when": {"tool": "t", "arg_keys": ["file_path", "Path", "opts", "text", "targetDir", "list", "x"]},
        "confine": {}}


def pol(*rules, default="ask"):
    return P.Policy({"version": 1, "default": default, "rules": list(rules)})


def floor(rule, args, tool=None, **kw):
    tool = tool or rule["when"]["tool"]
    return pol(rule).evaluate_call("fs", tool, args, confinable=True, **kw)


# --------------------------------------------------------------------------- the walk


def test_path_values_finds_every_path_valued_node_with_its_argument_path():
    args = {"file_path": "/a", "Path": "/b", "opts": {"path": "/c", "mode": "r", "deep": [{"targetDir": "/d"}]}, "text": "hi",
            "paths": ["/e", "/f"], "url": "https://x", "name": "n", "xpath": "//div"}
    nodes, complete = P.path_values(args)
    assert complete
    got = {s: v for s, v in nodes}
    assert got[("file_path",)] == "/a" and got[("Path",)] == "/b" and got[("opts", "path")] == "/c"
    assert got[("opts", "deep", "0", "targetDir")] == "/d"
    assert got[("paths",)] == ["/e", "/f"] and got[("paths", "0")] == "/e" and got[("paths", "1")] == "/f"
    assert not {("text",), ("url",), ("name",), ("xpath",), ("opts",), ("opts", "mode")} & set(got)


@pytest.mark.parametrize("args", [None, [], "x", 5, {}])
def test_path_values_of_no_object_is_empty_and_complete(args):
    assert P.path_values(args) == ([], True)


def test_path_values_is_bounded_and_says_when_it_stopped():
    deep = {"a": "x"}
    for _ in range(P.MAX_DEPTH + 2):
        deep = {"k": deep}
    assert P.path_values(deep)[1] is False
    shallow = {"a": "x"}
    for _ in range(P.MAX_DEPTH - 2):
        shallow = {"k": shallow}
    assert P.path_values(shallow) == ([], True)
    assert P.path_values({"list": list(range(P.MAX_PATH_WALK + 1))})[1] is False
    assert P.path_values({"list": list(range(100))}) == ([], True)
    wide = {"x": [[0] * 100 for _ in range(P.MAX_PATH_WALK // 100 + 1)]}
    assert P.path_values(wide)[1] is False


# --------------------------------------------------------------------------- the floor


@pytest.mark.parametrize("args", [{"file_path": "/etc/shadow"}, {"Path": "/etc/shadow"}, {"opts": {"path": "/etc/shadow"}},
                                  {"targetDir": "/etc"}, {"list": [{"file": "/etc/shadow"}]}, {"x": {"y": {"src": "/etc/shadow"}}},
                                  {"file_path": None}, {"opts": {"path": 5}}])
def test_an_empty_confine_map_asks_for_any_path_valued_argument_at_any_depth(args):
    d = floor(NONE, args)
    assert (d.verdict, d.reason) == ("ask", "unconfined"), args


def test_an_empty_confine_map_still_allows_a_call_without_path_values():
    d = floor(NONE, {"text": "hi", "x": {"query": "a", "names": ["b"]}, "list": [1, 2]})
    assert (d.verdict, d.confine) == ("allow", {})


@pytest.mark.parametrize("args", [{"path": "/w/a", "file_path": "/etc/shadow"}, {"path": "/w/a", "Path": "/etc/shadow"},
                                  {"path": "/w/a", "filePath": "/etc/shadow"}, {"path": "/w/a", "opts": {"path": "/etc/shadow"}},
                                  {"path": "/w/a", "head": {"file": "/etc/shadow"}}])
def test_a_path_value_outside_the_confine_map_asks(args):
    d = floor(READ, args)
    assert (d.verdict, d.reason) == ("ask", "unconfined"), args
    assert floor(READ, {"path": "/w/a", "head": 3}).verdict == "allow"


def test_a_custom_path_name_in_the_map_is_allowed():
    rule = {"id": "c", "verdict": "allow", "when": {"tool": "open", "arg_keys": ["file_path", "opts"]}, "confine": {"file_path": "read"}}
    assert floor(rule, {"file_path": "/w/a"}).verdict == "allow"
    assert floor(rule, {"file_path": "/w/a", "opts": {"path": "/etc"}}).verdict == "ask"
    # a nested value under a confined top-level name: the proxy grants only top-level strings (and list entries), so no grant can name it;
    # the floor asks itself (review round), not only through the proxy's precheck
    nested = {"id": "o", "verdict": "allow", "when": {"tool": "open", "arg_keys": ["opts"]}, "confine": {"opts": "read"}}
    assert (floor(nested, {"opts": {"path": "/w/a"}}).verdict, floor(nested, {"opts": {"path": "/w/a"}}).reason) == ("ask", "unconfined")


@pytest.mark.parametrize("args", [{"file_path": "/w/a"}, {"Path": "/w/a"}, {"opts": {"path": "/w/a"}}, {"cwd": "/w"}])
def test_a_default_allow_asks_for_any_path_valued_argument(args):
    d = pol(default="allow").evaluate_call("fs", "t", args, confinable=True)
    assert (d.verdict, d.reason) == ("ask", "unconfined"), args


def test_arguments_too_deep_or_too_big_to_walk_fail_closed():
    deep = "x"
    for _ in range(P.MAX_DEPTH + 2):
        deep = {"k": deep}
    for args in ({"x": deep}, {"list": list(range(P.MAX_PATH_WALK + 1))}):
        d = floor(NONE, args)
        assert (d.verdict, d.reason) == ("ask", "unconfined")
        assert pol(default="allow").evaluate_call("fs", "t", args, confinable=True).verdict == "ask"


def test_non_path_names_stay_non_paths():
    for k in ("url", "uri", "name", "profile", "xpath", "jsonpath", "classpath", "query", "pattern", "excludePatterns", "source_timezone"):
        assert floor(NONE | {"when": {"tool": "t", "arg_keys": [k]}}, {k: "/etc/shadow"}).verdict == "allow", k


def test_lint_names_custom_path_arguments_missing_from_the_map():
    rule = {"id": "fp", "verdict": "allow", "when": {"tool": "t", "arg_keys": ["file_path", "text"]}, "confine": {}}
    w = " | ".join(pol(rule).lint())
    assert "fp" in w and "file_path" in w and "is asked" in w


# --------------------------------------------------------------------------- review round: more names, numbered names, nested under a map key


@pytest.mark.parametrize("name", ["dst", "folders", "dirname", "path1", "file2", "src_1", "sourcePath2", "Path_3", "paths10", "dest_dir2",
                                  "file_path_1", "targetDir12"])
def test_more_path_names_and_numbered_names_are_path_valued(name):
    assert P.is_path_valued((name,)) and P.is_path_valued(("opts", name)), name
    assert P.path_values({name: "/etc/shadow"})[0], name
    assert floor(NONE, {name: "/etc/shadow"}).verdict == "ask", name


@pytest.mark.parametrize("name", ["md5", "sha256", "v2", "x1", "count_3", "url2", "name_1", "query", "xpath2", "_1", "1"])
def test_a_trailing_number_does_not_make_any_name_a_path(name):
    assert not P.is_path_valued((name,)), name


@pytest.mark.parametrize("args", [{"path": {"file_path": "/etc/shadow"}}, {"path": [{"x": "/etc/shadow"}]}, {"path": ["/w/a", {"y": 1}]},
                                  {"path": {"x": 1}}, {"path": [["/w/a"]]}])
def test_a_confined_key_whose_value_no_grant_can_name_asks(args):
    rule = {"id": "a", "verdict": "allow", "when": {"tool": "t", "arg_keys": ["path"]}, "confine": {"path": "read"}}
    d = floor(rule, args)
    assert (d.verdict, d.reason) == ("ask", "unconfined"), args
    for ok in ({"path": "/w/a"}, {"path": ["/w/a", "/w/b"]}, {"path": None}, {"path": ["/w/a", 5]}):
        assert floor(rule, ok).verdict == "allow", ok


# --------------------------------------------------------------------------- D45 F5: <something>_filename / _folder / _filepath and plurals
@pytest.mark.parametrize("name", ["output_filename", "input_filename", "old_filename", "new_filename", "output_folder", "log_filepath", "output_filenames",
                                  "input_folders", "source_filepaths", "output_file_name", "outputFileName", "newFilename", "outputFolder", "file_names",
                                  "source_directories", "output_filename2", "folder_name", "foldername", "target_folder_name", "filepath_list", "file_list"])
def test_compound_file_and_folder_names_are_path_valued(name):
    assert P.is_path_valued((name,)) and P.is_path_valued(("opts", name)), name
    assert floor(NONE, {name: "/root/.bashrc"}).verdict == "ask", name


@pytest.mark.parametrize("name", ["filename_pattern", "folderless", "profile", "tax_profile", "manifold", "filed"])
def test_names_that_only_contain_file_or_folder_are_not(name):
    assert not P.is_path_valued((name,)), name


@pytest.mark.parametrize("args", [{"include_filenames": True}, {"show_filenames": "yes"}, {"print_filenames": 1}, {"max_folders": 5}, {"max_folders": "5"},
                                  {"mail_folder": "INBOX"}, {"email_folder": "INBOX"}, {"includeFilenames": "true"}, {"sub_folders": True}, {"batch_folders": 3}])
def test_switches_counts_and_mailboxes_are_no_paths(args):
    assert P.path_values(args) == ([], True) and pol(default="allow").evaluate_call("fs", "t", args, confinable=True).verdict == "allow"


@pytest.mark.parametrize("args", [{"include_folders": ["/etc"]}, {"with_folders": "~/x"}, {"include_folders": ["../x"]}, {"mail_folder": "/var/mail"}, {"opts": {"show_filenames": "/etc/shadow"}}])
def test_such_a_name_with_an_absolute_value_is_a_path(args):
    assert P.path_values(args)[0] and pol(default="allow").evaluate_call("fs", "t", args, confinable=True).verdict == "ask"


def test_a_number_in_a_plain_path_argument_still_asks():
    """Fail closed as before: a server may open a file called 5. Only the compound names of D45 are ambiguous."""
    for args in ({"path": 5}, {"file_path": 5}, {"source_path": 5}, {"filename": 5}):
        assert pol(default="allow").evaluate_call("fs", "t", args, confinable=True).verdict == "ask", args
