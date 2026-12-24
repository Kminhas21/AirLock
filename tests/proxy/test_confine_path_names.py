"""The proxy finds path-valued arguments exactly as the hub's floor does (DECISIONS "D-NEXT path-confinement", review finding B8).

Before: the belt (a policy approval of a path call without a confine map is refused) and the precheck looked only at six top-level names, so a
policy approval of `{"file_path": ...}` or `{"opts": {"path": ...}}` with `confine: {}` ran in the session process, unconfined. Now both use
`confine.path_values`, a copy of `policy.path_values` (the proxy does not import the hub; the tables below keep them equal): any argument
whose last non-index segment is path-valued (`policy.is_path_valued`), at any depth, bounded (too deep / too big = treat as a path call).
The precheck walks top-level strings and top-level list entries (what a grant can name); a path value anywhere else is not confinable."""
import json
import sys
from pathlib import Path

import pytest

import policy as P
from sentinel_proxy import confine, sandbox
from sentinel_proxy.backend import Decision
from sentinel_proxy.config import parse_config
from sentinel_proxy.proxy import Proxy
from tests.no_skip_plugin import sandbox_skipif

NAMES = ["path", "paths", "Path", "PATH", "file_path", "filePath", "FilePath", "targetDir", "target_dir", "output_file", "source_paths",
         "src", "dest", "cwd", "workdir", "folder", "folderPath", "file_name", "filename", "fileName", "dir", "dirs", "directory",
         "directories", "target", "source", "destination", "file", "files", "URLPath", "xPath", "jsonPath", "url", "uri", "name", "profile",
         "xpath", "jsonpath", "classpath", "query", "text", "content", "excludePatterns", "source_timezone", "0", "a_path_x", "pathname",
         "rootPath", "relpath", "abs_path", "ÄPath", "path​", "", "_path", "__dir", "dst", "folders", "dirname", "path1",
         "file2", "src_1", "sourcePath2", "md5", "v2", "_1", "x_10"]

SHAPES = [{}, {"file_path": "/a"}, {"opts": {"path": "/a"}}, {"opts": {"mode": "r"}}, {"list": [{"file": "/a"}, 1, None]},
          {"paths": ["/a", "/b", 3]}, {"Path": None}, {"x": {"y": {"z": {"targetDir": "/d"}}}}, {"text": "/etc/passwd"},
          {"path": {"a": "/x"}}, {"paths": [["/a"]]}, {"k": list(range(50))},
          {"max_folders": 5, "include_filenames": True, "mail_folder": "INBOX", "output_folder": "/a", "sub_folders": 3, "filepath_list": ["/a"], "folder_name": 5,
           "include_folders": ["/etc", "x"], "mail_folders": "~/x"}]


@pytest.mark.parametrize("name", NAMES)
def test_is_path_valued_is_the_hubs(name):
    for segs in ((name,), ("opts", name), (name, "0"), ("list", "3", name), (name, "sub")):
        assert confine.is_path_valued(segs) == P.is_path_valued(segs), segs


def test_the_bounds_are_the_hubs():
    assert (confine.MAX_DEPTH, confine.MAX_PATH_WALK) == (P.MAX_DEPTH, P.MAX_PATH_WALK)
    assert confine.PATH_SLOTS == P.PATH_SLOTS and confine.WRITER_PATH_KEYS == P.WRITER_PATH_KEYS
    assert confine._PATH_VALUED == P._PATH_VALUED and confine._PATH_VALUED_END == P._PATH_VALUED_END
    assert confine._PATH_NAME_END == P._PATH_NAME_END and confine._NOT_A_PATH.pattern == P._NOT_A_PATH.pattern
    assert confine._CAMEL.pattern == P._CAMEL.pattern


@pytest.mark.parametrize("args", SHAPES)
def test_path_values_is_the_hubs(args):
    assert confine.path_values(args) == P.path_values(args)


def test_path_values_bounds_fail_closed_like_the_hub():
    deep = "x"
    for _ in range(P.MAX_DEPTH + 2):
        deep = {"k": deep}
    for args in ({"x": deep}, {"l": list(range(P.MAX_PATH_WALK + 1))}):
        assert confine.path_values(args)[1] is False and P.path_values(args)[1] is False
        assert confine.has_path_values(args) is True


@pytest.mark.parametrize("args", [{"file_path": "/etc/shadow"}, {"Path": "/etc/shadow"}, {"opts": {"path": "/etc/shadow"}},
                                  {"targetDir": "/etc"}, {"list": [{"file": "/etc/shadow"}]}, {"cwd": "/"}, {"file_path": 7}])
def test_has_path_values_sees_custom_and_nested_path_arguments(args):
    assert confine.has_path_values(args) is True


@pytest.mark.parametrize("args", [{}, {"text": "/etc/shadow"}, {"query": "x", "opts": {"mode": "r"}}, {"url": "file:///etc/shadow"}, None, []])
def test_has_path_values_is_false_without_path_arguments(args):
    assert confine.has_path_values(args) is False


# --------------------------------------------------------------------------- the precheck


needs_openat2 = sandbox_skipif(not sandbox.openat2_ok(), reason="openat2 is unavailable on this host")


def server(*args):
    return parse_config({"servers": {"fs": {"command": "/bin/true", "args": list(args)}}}).servers["fs"]


@pytest.fixture
def w(tmp_path):
    d = tmp_path / "w"
    d.mkdir()
    (d / "a.txt").write_text("A")
    (d / ".env").write_text("SECRET")
    (d / "notes.txt").symlink_to(d / ".env")
    return d


@needs_openat2
def test_the_precheck_walks_custom_top_level_path_names(w):
    sc = server(str(w))
    assert confine.precheck({"file_path": str(w / "a.txt")}, sc)[0] is True
    ok, links, _ = confine.precheck({"file_path": str(w / "notes.txt")}, sc)
    assert ok is False and links == {"file_path": str(w / ".env")}
    ok, links, _ = confine.precheck({"Path": str(w / "a.txt"), "filePaths": [str(w / "a.txt"), str(w / "notes.txt")]}, sc)
    assert ok is False and links == {"filePaths.1": str(w / ".env")}


@needs_openat2
@pytest.mark.parametrize("args", [lambda w: {"opts": {"path": str(w / "a.txt")}}, lambda w: {"path": {"a": str(w / "a.txt")}},
                                  lambda w: {"paths": [[str(w / "a.txt")]]}, lambda w: {"list": [{"file": str(w / "a.txt")}]}])
def test_a_path_value_a_grant_cannot_name_is_not_confinable(w, args):
    assert confine.precheck(args(w), server(str(w)))[0] is False


@needs_openat2
def test_the_precheck_fails_closed_on_arguments_too_big_to_walk(w):
    assert confine.precheck({"path": str(w / "a.txt"), "l": list(range(P.MAX_PATH_WALK + 1))}, server(str(w)))[0] is False


# --------------------------------------------------------------------------- the belt, through the real Proxy


HERE = Path(__file__).resolve().parent


class Link:
    def __init__(self, decision):
        self.decision, self.frames, self.results = decision, [], []

    async def decide(self, frame):
        self.frames.append(frame)
        return self.decision

    async def send_result(self, call_id, status, summary, **kw):
        self.results.append((call_id, status, summary))


@pytest.mark.slow
@pytest.mark.parametrize("args", [{"file_path": "/etc/shadow"}, {"text": "x", "opts": {"path": "/etc/shadow"}}, {"Path": "/etc/shadow"}])
@pytest.mark.parametrize("confine_map", [None, {}])
async def test_a_policy_approval_with_no_confine_map_of_a_custom_or_nested_path_is_refused(tmp_path, args, confine_map):
    from contextlib import AsyncExitStack
    log = tmp_path / "calls.log"
    c = parse_config({"servers": {"fs": {"command": sys.executable, "args": [str(HERE / "fake_downstream.py")],
                                         "env": {"FAKE_DOWNSTREAM_LOG": str(log)}}}})
    link = Link(Decision(True, "policy", confine=confine_map))
    stack = AsyncExitStack()
    await stack.__aenter__()
    try:
        p = Proxy(c, link)
        await p.start_downstreams(stack)
        res = await p.call("echo", args)
        ok = await p.call("echo", {"text": "hi"})                    # no path value: the session serves it
    finally:
        await stack.aclose()
    assert res.is_error and " ".join(x.text for x in res.content) == "Denied by SENTINEL: unconfined"
    assert link.results[0][1:] == ("error", "unconfined")
    calls = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    assert [x["args"] for x in calls] == [{"text": "hi"}] and not ok.is_error


def test_the_numbered_name_rule_is_the_hubs():
    assert confine._NUM_SUFFIX.pattern == P._NUM_SUFFIX.pattern
    for n in ("dst", "folders", "dirname", "path1", "file2", "src_1", "sourcePath2", "md5", "v2", "_1"):
        assert confine.is_path_valued((n,)) == P.is_path_valued((n,)), n


def test_the_compound_file_and_folder_names_are_the_hubs():
    assert confine._PATH_VALUED_END == P._PATH_VALUED_END and confine._PATH_VALUED == P._PATH_VALUED
    for n in ("output_filename", "new_filename", "output_folder", "log_filepath", "outputFileName", "file_names", "source_directories"):
        assert confine.is_path_valued((n,)) and confine.has_path_values({n: "/root/.bashrc"}), n
