"""Path rules must not be escapable by spelling a path differently (review findings B1, B2), and fixing that must not open a new hole.

On Linux, `//etc/passwd`, `/etc//passwd`, `/etc/./passwd` and `/tmp/../etc/passwd` all name `/etc/passwd`. Python's posixpath.normpath
keeps exactly two leading slashes (POSIX leaves `//` implementation-defined; Linux treats it as `/`), and `glob` matched only the raw
string, where `*` also matches `..`. So a deny rule could be skipped and an allow rule could approve a path outside what it names.

The rule (DECISIONS D33):
- `under`/`not_under` compare the lexical normal form (normalize_path: '.'/'..' resolved, '/' runs collapsed, a leading '//' read as '/').
- For an argument whose NAME holds a filesystem path (path-valued names: PATH_SLOTS, the card writer's PATH_KEYS such as `target`, and
  names like file_path / target_dir / folder / cwd; NOT url / uri / name / profile / xpath) and any string value (URL-looking ones too: `x://../.env` is
  the relative path .env on Linux), the ops
  `equals`, `in`, `glob` and their negations look at TWO forms: the value as written and its normal form. An ALLOW rule's condition
  must hold for BOTH (an odd spelling can only make it ask, never widen it); a DENY or ASK rule's condition holds if EITHER does
  (no spelling dodges it, and patterns written against raw spellings, like "*..*", keep working). A value that cannot be evaluated
  (NUL byte) never satisfies an allow condition, positive or negative.
- Every other argument (content, command, url, ...) keeps its raw, single-form semantics.
- `*` still matches across '/' (the starter's "*.md" means "a .md file anywhere"); use `under` to scope a directory.
Symlinks are out of scope: confinement (D31) resolves them in the kernel. Requiring the raw form for allow protects `equals`/`in` from
widening `/project/L/../README.md` to `/project/README.md`; `glob` and `under` still read `L/..` lexically, as before."""
import pytest

import policy as P
import policy_writer as W
from policy import Policy

READS = {"id": "allow-reads", "verdict": "allow", "when": {"tool": "read_file"}}


def decide(rules, args, tool="read_file", default="ask"):
    return Policy({"version": 1, "default": default, "rules": rules}).evaluate("fs", tool, args)


def cond(rid, verdict, op, value, key="path", tool="read_file"):
    return {"id": rid, "verdict": verdict, "when": {"tool": tool, "args": [{"path": key, "op": op, "value": value}]}}


def deny(rid, op, value, key="path"):
    return cond(rid, "deny", op, value, key)


def allow(rid, op, value, key="path"):
    return cond(rid, "allow", op, value, key)


ETC_SPELLINGS = ["/etc/passwd", "//etc/passwd", "/etc//passwd", "/etc/./passwd", "/tmp/../etc/passwd", "//etc//./passwd",
                 "/etc/passwd/", "/../etc/passwd"]


# --- B2: `under` ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("p", ETC_SPELLINGS)
def test_a_deny_under_rule_catches_every_spelling_of_the_same_path(p):
    d = decide([deny("no-etc", "under", "/etc"), READS], {"path": p})
    assert d.verdict == "deny" and d.rule_id == "no-etc", p


@pytest.mark.parametrize("p", ETC_SPELLINGS)
def test_an_allow_under_rule_never_covers_another_directory(p):
    assert decide([allow("proj", "under", "/project")], {"path": p}).verdict == "ask", p


def test_a_rule_value_with_a_double_leading_slash_means_the_same_directory():
    assert decide([deny("no-etc", "under", "//etc"), READS], {"path": "/etc/shadow"}).verdict == "deny"


# --- B1: `glob` ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("p", ["/project/../home/u/.pypirc", "/project/../../etc/shadow", "//project/../etc/x", "/project/./../x"])
def test_an_allow_glob_cannot_be_escaped_with_dot_dot(p):
    assert decide([allow("proj", "glob", "/project/*")], {"path": p}).verdict == "ask", p


@pytest.mark.parametrize("p", ["/project/a.txt", "/project//a.txt", "/project/./a.txt", "/project/x/../a.txt"])
def test_an_allow_glob_matches_its_own_files_when_both_spellings_do(p):
    assert decide([allow("proj", "glob", "/project/*")], {"path": p}).verdict == "allow", p


def test_an_allow_glob_asks_when_only_the_normal_form_matches():
    # `//project/a.txt` is /project/a.txt, but the written form does not match "/project/*": asking is the safe side
    assert decide([allow("proj", "glob", "/project/*")], {"path": "//project/a.txt"}).verdict == "ask"


@pytest.mark.parametrize("p", ETC_SPELLINGS)
def test_a_deny_glob_catches_every_spelling(p):
    assert decide([deny("no-etc", "glob", "/etc/*"), READS], {"path": p}).verdict == "deny", p


@pytest.mark.parametrize("pattern, p", [
    ("*..*", "/project/../etc/passwd"),          # a natural traversal block, written against the raw spelling
    ("./.env*", "./.env"),
    ("/etc//*", "/etc//shadow"),
    ("/secrets/*", "/secrets/"),                 # a trailing slash: the raw form still matches
])
def test_deny_globs_written_against_raw_spellings_keep_working(pattern, p):
    assert decide([deny("d", "glob", pattern), READS], {"path": p}).verdict == "deny", (pattern, p)


def test_not_glob_in_a_deny_rule_fires_if_either_spelling_is_outside():
    rules = [cond("outside", "deny", "not_glob", "/project/*"), READS]
    assert decide(rules, {"path": "/project/../etc/passwd"}).verdict == "deny"
    assert decide(rules, {"path": "/project/./a"}).verdict == "allow"


def test_star_still_crosses_slashes_so_the_starter_extension_globs_keep_working():
    rule = allow("md", "glob", ["*.md", "*.txt"])
    assert decide([rule], {"path": "/home/u/docs/notes.md"}).verdict == "allow"
    assert decide([rule], {"path": "/home/u/docs/../notes.txt"}).verdict == "allow"
    assert decide([rule], {"path": "/home/u/notes.md/../.bashrc"}).verdict == "ask"


# --- the same class: exact path matches ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("p", ["/etc/shadow", "//etc/shadow", "/etc//shadow", "/etc/./shadow", "/var/../etc/shadow"])
def test_a_deny_on_an_exact_path_catches_every_spelling(p):
    assert decide([deny("no-shadow", "equals", "/etc/shadow"), READS], {"path": p}).verdict == "deny", p
    assert decide([deny("no-shadow", "in", ["/etc/shadow", "/etc/gshadow"]), READS], {"path": p}).verdict == "deny", p


def test_not_equals_in_a_deny_rule_fires_unless_both_spellings_are_the_allowed_path():
    rules = [cond("x", "deny", "not_equals", "/srv/ok"), READS]
    assert decide(rules, {"path": "/srv/ok"}).verdict == "allow"
    assert decide(rules, {"path": "/srv/ok/../nope"}).verdict == "deny"
    assert decide(rules, {"path": "/srv/./ok"}).verdict == "deny"          # an odd spelling of the allowed path: the safe side


def test_an_allow_on_an_exact_path_does_not_widen_through_dot_dot():
    # `/project/L/../README.md` is /project/README.md only if L is not a symlink: an allow must not take the lexical view alone
    rule = allow("readme", "equals", "/project/README.md", key="file_path")
    assert decide([rule], {"file_path": "/project/README.md"}).verdict == "allow"
    assert decide([rule], {"file_path": "/project/L/../README.md"}).verdict == "ask"


# --- which arguments count as paths ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("key, args", [
    ("file_path", {"file_path": "//etc/passwd"}),
    ("opts.path", {"opts": {"path": "/x/../etc/passwd"}}),
    ("paths.0", {"paths": ["//etc/passwd"]}),
    ("source", {"source": "/etc//passwd"}),
])
def test_under_normalises_any_argument(key, args):
    assert decide([deny("no-etc", "under", "/etc", key=key), READS], args).verdict == "deny"


@pytest.mark.parametrize("key, args", [
    ("file_path", {"file_path": "/etc//shadow"}),
    ("opts.path", {"opts": {"path": "/x/../etc/shadow"}}),
    ("paths.0", {"paths": ["//etc/shadow"]}),
    ("source", {"source": "/etc/./shadow"}),
    ("target_dir", {"target_dir": "//etc/shadow"}),
    ("target", {"target": "/etc//shadow"}),
    ("folder", {"folder": "//etc/shadow"}),
    ("cwd", {"cwd": "/etc/./shadow"}),
    ("files.1", {"files": ["/a", "//etc/shadow"]}),
])
@pytest.mark.parametrize("op, value", [("equals", "/etc/shadow"), ("in", ["/etc/shadow"]), ("glob", "/etc/sha*")])
def test_exact_and_glob_deny_rules_see_both_forms_for_every_path_valued_name(key, args, op, value):
    assert decide([deny("no-shadow", op, value, key=key), READS], args).verdict == "deny", (key, op)


def test_a_card_built_deny_on_a_target_argument_catches_other_spellings():
    # policy_writer treats `target` as a path (its PATH_KEYS); the engine must agree
    rule = W.build_rule("deny", "exact", "fs", "move_file", {"target": "/etc/shadow"})
    p = Policy({"version": 1, "default": "allow", "rules": [dict(rule, id="card")]})
    for t in ("/etc/shadow", "/etc//shadow", "//etc/shadow", "/tmp/../etc/shadow"):
        assert p.evaluate("fs", "move_file", {"target": t}).verdict == "deny", t


# --- URLs and other non-path arguments stay raw -----------------------------------------------------------------------------

def test_an_allow_on_a_url_is_not_widened_by_path_normalisation():
    rule = cond("good", "allow", "equals", "https://good.com/a", key="url", tool="fetch")
    assert decide([rule], {"url": "https://good.com/a"}, tool="fetch").verdict == "allow"
    assert decide([rule], {"url": "https://evil.com/../good.com/a"}, tool="fetch").verdict == "ask"
    rule = cond("good", "allow", "in", ["https://good.com/a"], key="uri", tool="fetch")
    assert decide([rule], {"uri": "https://evil.com/../good.com/a"}, tool="fetch").verdict == "ask"


@pytest.mark.parametrize("key, pattern, value", [
    ("url", "https://evil.com/*", "https://evil.com/x"),
    ("uri", "file:///etc/*", "file:///etc/shadow"),
    ("path", "file:///etc/*", "file:///etc/shadow"),            # a path-valued name holding a URL: the written form still matches
])
def test_deny_globs_on_urls_still_match(key, pattern, value):
    rule = cond("no", "deny", "glob", pattern, key=key, tool="fetch")
    assert decide([rule], {key: value}, tool="fetch", default="allow").verdict == "deny", (key, value)


def test_arguments_that_are_not_paths_keep_their_raw_value():
    rule = cond("c", "deny", "glob", "*/../*", key="command", tool="run")
    assert decide([rule], {"command": "cat /a/../b"}, tool="run").verdict == "deny"
    rule = cond("e", "deny", "equals", "a//b", key="content", tool="run")
    assert decide([rule], {"content": "a//b"}, tool="run").verdict == "deny"
    assert decide([rule], {"content": "a/b"}, tool="run").verdict == "ask"
    rule = cond("p", "deny", "equals", "x//y", key="profile", tool="run")         # ends in "file" but is not a path
    assert decide([rule], {"profile": "x/y"}, tool="run").verdict == "ask"
    rule = cond("n", "deny", "glob", "*/../*", key="name", tool="run")
    assert decide([rule], {"name": "a/../b"}, tool="run").verdict == "deny"


# --- values that cannot be evaluated --------------------------------------------------------------------------------------------

def test_relative_and_nul_paths_never_satisfy_an_allow():
    assert decide([allow("proj", "under", "/project")], {"path": "project/x"}).verdict == "ask"
    assert decide([allow("proj", "glob", "/project/*")], {"path": "/project/a\x00/../../etc"}).verdict == "ask"
    assert decide([allow("proj", "equals", "/etc")], {"path": "/etc/\x00/.."}).verdict == "ask"
    rule = allow("no-ssh", "not_glob", "/home/*/.ssh/*", key="file_path")
    assert decide([rule], {"file_path": "/home/u/notes"}).verdict == "allow"
    assert decide([rule], {"file_path": "/home/u/.ssh/id_rsa\x00"}).verdict == "ask"


def test_the_normaliser_itself():
    n = P.normalize_path
    assert n("//etc/passwd") == "/etc/passwd" and n("///etc") == "/etc" and n("/a/./b/../c//d/") == "/a/c/d"
    assert n("/") == "/" and n("//") == "/" and n("a/../../b") == "../b" and n("") == ""


def test_lint_flags_an_allow_glob_that_can_never_match_both_forms():
    # the normal form never contains '//', '/./', '/../' or a trailing '/': such an allow pattern is dead under D33
    lint = Policy({"version": 1, "default": "ask", "rules": [allow("dead", "glob", "/project//*")]}).lint()
    assert any("dead" in w and "normal form" in w for w in lint), lint
    ok = Policy({"version": 1, "default": "ask", "rules": [allow("ok", "glob", "/project/*"), deny("d", "glob", "*..*")]}).lint()
    assert not any("normal form" in w for w in ok), ok          # a normal allow pattern, and deny patterns, are not flagged


# --- the shipped starter is unchanged ----------------------------------------------------------------------------------------

def test_the_starter_still_asks_for_sensitive_paths_spelled_with_double_slashes():
    starter = P.load_policy("builtin:starter")
    for p in ["//home/u/.ssh/id_rsa", "/home/u/.ssh//id_rsa", "/tmp/../home/u/.ssh/id_rsa"]:
        assert starter.evaluate("fs", "read_file", {"path": p}).verdict == "ask", p


# --- second review (N1-N3) ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rules, args, want", [
    ([deny("env", "equals", ".env"), READS], {"path": "x:/../.env"}, "deny"),             # a colon in a relative name is not a URL
    ([deny("git", "glob", ".git/*"), READS], {"path": "a:/../.git/config"}, "deny"),
    ([allow("readme", "glob", "README*")], {"path": "README:/../../etc/passwd"}, "ask"),
    ([deny("env", "equals", ".env"), READS], {"path": "x://../.env"}, "deny"),             # `x:` is a directory: this IS .env
    ([deny("env", "in", [".env"]), READS], {"path": "x://../.env"}, "deny"),
    ([deny("key", "equals", "secrets/key"), READS], {"path": "s://../secrets/key"}, "deny"),
    ([allow("proj", "glob", "proj*")], {"path": "proj://../../etc/passwd"}, "ask"),
])
def test_a_url_looking_value_in_a_path_valued_name_still_gets_both_forms(rules, args, want):
    assert decide(rules, args).verdict == want, args


@pytest.mark.parametrize("key", ["xpath", "selector_xpath", "jsonpath", "classpath", "keypath"])
def test_names_ending_in_path_that_hold_no_file_path_keep_their_raw_semantics(key):
    rule = cond("x", "allow", "glob", "//div*", key=key, tool="click")
    assert decide([rule], {key: "//div[@id='x']"}, tool="click").verdict == "allow", key
    assert not any("normal form" in w for w in Policy({"version": 1, "default": "ask", "rules": [rule]}).lint()), key


@pytest.mark.parametrize("key", ["dirpath", "basepath", "rootpath", "subpath", "relpath", "abspath", "folderpath", "filepaths",
                                 "targetPath", "outputDir", "sourceFile", "URLPath", "HTTPDir", "XMLFile", "baseURLPath", "pathname", "directory", "directories", "workdir", "working_directory", "file_name", "filenames",
                                 "base_directory", "output_file", "FILE_PATH", "Dirs"])
def test_more_names_that_hold_file_paths_are_path_valued(key):
    assert P.is_path_valued((key,)), key


def lint_of(*rules):
    return [w for w in Policy({"version": 1, "default": "ask", "rules": list(rules)}).lint() if "normal form" in w]


def test_lint_warns_only_for_allow_globs_that_really_can_never_match():
    assert lint_of(allow("a", "glob", "/project/."))                      # missed before
    assert lint_of(allow("b", "glob", "x/.."))
    assert not lint_of(allow("c", "equals", "/project//a"))                # an exact odd spelling does match itself
    assert decide([allow("c", "equals", "/project//a")], {"path": "/project//a"}).verdict == "allow"
    assert not lint_of(allow("d", "glob", "../../*"))                       # a relative pattern already in normal form
    assert decide([allow("d", "glob", "../../*")], {"path": "../../x"}).verdict == "allow"
    # a URL in a path-valued name is judged as a path too (a relative `x://..` is a real path on Linux): an allow on it can never
    # match its normal form, and lint says so
    assert lint_of(cond("e", "allow", "glob", "https://github.com/*", key="source"))
    assert decide([cond("e", "allow", "glob", "https://github.com/*", key="source")], {"source": "https://github.com/x"}).verdict == "ask"
