"""policy-review2 (DECISIONS D45, F4): a secret is scrubbed BEFORE a text is collapsed to one line and cut, and a multi-line secret is scrubbed
line by line too. Otherwise a PEM key (its line breaks gone) or a token cut at the limit reached the hub."""
import asyncio
import json
import os

import mcp_types as types
import pytest

from sentinel_proxy.config import scrub
from sentinel_proxy.proxy import StderrTap, _safe_summary, _summary

PEM = "-----BEGIN KEY-----\nMIIEvQIBADANsecretsecret\nabcdefSECRETLINE2\nAg==\n-----END KEY-----\n"
SECRET_LINES = [x for x in PEM.splitlines() if "KEY" not in x]


def result(*texts):
    return types.CallToolResult(content=[types.TextContent(text=t) for t in texts])


def assert_clean(text):
    assert not [x for x in SECRET_LINES if x in text], text


@pytest.mark.parametrize("shown", [PEM, PEM.strip(), PEM.replace("\n", "\r\n"), json.dumps(PEM), " ".join(PEM.split()), PEM.replace("\n", "\n    ")],
                         ids=["as is", "stripped", "crlf", "json", "collapsed", "indented"])
def test_a_multi_line_secret_never_reaches_a_summary(shown):
    out = _summary(result("error using key " + shown + " done"), [PEM])
    assert_clean(out)
    assert "[REDACTED]" in out and out.startswith("error using key ") and out.endswith(" done")


@pytest.mark.parametrize("pad", range(220, 300, 7))
def test_a_secret_across_the_cut_leaves_no_part_of_itself(pad):
    token = "sk_live_" + "Z" * 60
    for out in (_summary(result("x" * pad + " " + token), [token]), _safe_summary("x" * pad + " " + token, [token])):
        assert "sk_live" not in out and "ZZ" not in out and len(out) <= 300


def test_a_secret_that_only_appears_once_the_lines_are_joined_is_scrubbed():
    assert _summary(result("pass\nphrase one"), ["pass phrase one"]) == "[REDACTED]"
    assert _summary(result("pass", "phrase one"), ["pass phrase one"]) == "[REDACTED]"


def test_short_lines_of_a_multi_line_secret_do_not_blank_ordinary_text():
    secret = '{\n"key": "abc123"\n}'
    assert scrub('{ "a": 1 }', [secret]) == '{ "a": 1 }'
    assert "abc123" not in scrub('x "key": "abc123" y', [secret])
    assert scrub("nothing", ["", PEM]) == "nothing"


async def test_a_multi_line_secret_on_stderr_is_scrubbed_line_by_line(capsys):
    tap = StderrTap("t", [PEM])
    await tap.start()
    os.write(tap.errlog.fileno(), ("using\n" + PEM + "ok " + PEM.replace("\n", "\\n") + "\n").encode())
    tap.close_write()
    await asyncio.wait_for(tap._task, 10)
    err = capsys.readouterr().err
    assert_clean(err)
    assert_clean(" ".join(tap.tail))
    assert "using" in err and "[REDACTED]" in err
