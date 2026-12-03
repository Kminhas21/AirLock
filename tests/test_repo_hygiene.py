"""Repository hygiene: screenshots and other PNG images are never committed.

The user journeys and e2e specs write screenshots to git-ignored folders (frontend/journeys/.shots/, Playwright's test-results/), and
.gitignore ignores *.png everywhere, so a stray `git add -A` cannot commit one. This test is the backstop: any tracked PNG (including one
added with `git add -f`) is red. The UI uses no PNG; icons are SVG."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def in_git_checkout() -> bool:
    """True only inside THIS repository's work tree. The gate's mutation check runs the suite in a plain copy without .git, where
    git answers 'not a git repository' (exit 128): there is nothing to check there, so the tests skip."""
    try:
        r = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=ROOT, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return False
    return r.returncode == 0 and Path(r.stdout.strip()).resolve() == ROOT


def tracked(*patterns):
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT, capture_output=True, timeout=30, check=True).stdout
    except (FileNotFoundError, subprocess.CalledProcessError) as e:     # not a git checkout (e.g. the Docker test stage)
        pytest.skip(f"not a git checkout: {e}")
    return [p for p in out.decode().split("\0") if p]


def test_no_png_is_tracked():
    if not in_git_checkout():
        pytest.skip("not a git checkout (e.g. the mutation check's copy of the tree)")
    assert tracked("*.png", "*.PNG") == []


def test_gitignore_ignores_png_everywhere():
    if not in_git_checkout():
        pytest.skip("not a git checkout (e.g. the mutation check's copy of the tree)")
    probe = "frontend/journeys/.shots/j1/01-anything.png"
    for path in (probe, "docs/screenshot.png", "deep/nested/dir/x.png"):
        r = subprocess.run(["git", "check-ignore", "-q", "--no-index", path], cwd=ROOT, timeout=30)
        assert r.returncode == 0, f"{path} is not ignored by .gitignore"
