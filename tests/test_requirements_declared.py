"""Every third-party import in shipped code must be declared in a requirements file.

Guards the class of bug where code works on a dev box (package happens to be
installed) but the container crashes at startup (ModuleNotFoundError).
"""
import ast
import json
import os
import pathlib
import re
import subprocess
import sys
from importlib import metadata

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIRS = ["server", "seismograph", "eval", "sentinel_proxy"]
REQS = ["server/requirements.txt", "seismograph/requirements.txt", "requirements-proxy.txt"]
# import name -> distribution name
ALIASES = {"dotenv": "python-dotenv", "jwt": "pyjwt", "sklearn": "scikit-learn",
           "sentence_transformers": "sentence-transformers",
           # shipped by (and pinned through) a declared package
           "starlette": "fastapi", "anyio": "mcp", "mcp_types": "mcp"}


def _declared():
    out = set()
    for f in REQS:
        for line in (ROOT / f).read_text().splitlines():
            line = line.split("#")[0].strip()
            if line and not line.startswith("-"):
                out.add(re.split(r"[\[<>=!~ ;]", line)[0].lower().replace("_", "-"))
    return out


def _local_modules():
    mods = set()
    for d in DIRS:
        for p in (ROOT / d).rglob("*.py"):
            mods.add(p.stem)
        mods.add(d)
    return mods | {"conftest"}


def test_third_party_imports_are_declared():
    declared, local = _declared(), _local_modules()
    missing = {}
    for d in DIRS:
        for p in (ROOT / d).rglob("*.py"):
            if "test" in p.name:
                continue
            for n in ast.walk(ast.parse(p.read_text())):
                names = []
                if isinstance(n, ast.Import):
                    names = [a.name for a in n.names]
                elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                    names = [n.module]
                for name in names:
                    top = name.split(".")[0]
                    if top in sys.stdlib_module_names or top in local:
                        continue
                    dist = ALIASES.get(top, top).lower().replace("_", "-")
                    if dist not in declared:
                        missing.setdefault(dist, set()).add(str(p.relative_to(ROOT)))
    assert not missing, f"undeclared third-party imports: {missing}"


# ---- server/requirements.txt ALONE must start the server (README / RUNNING "backend-only install"; DECISIONS D47)

# Records every absolute import that a file of THIS repository executes while `import main` runs.
_RECORD_STARTUP_IMPORTS = """
import builtins, json, os, sys
root = os.getcwd() + os.sep
own = tuple(root + d + os.sep for d in ("server", "seismograph", "eval", "sentinel_proxy"))
seen, real = set(), builtins.__import__
def record(name, globals=None, locals=None, fromlist=(), level=0):
    if level == 0 and str((globals or {}).get("__file__", "")).startswith(own):
        seen.add(name.split(".")[0])
    return real(name, globals, locals, fromlist, level)
builtins.__import__ = record
sys.path[:0] = [root + "server", os.getcwd()]
import main
print(json.dumps(sorted(seen)))
"""


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _installed_by(requirements_file):
    """Every distribution `pip install -r <file>` brings in: the listed ones plus their dependencies (and requested extras)."""
    todo = []
    for line in (ROOT / requirements_file).read_text().splitlines():
        m = re.match(r"\s*([A-Za-z0-9_.-]+)(?:\[([^\]]*)\])?", line.split("#")[0])
        if m:
            todo.append((_norm(m[1]), tuple(x.strip() for x in (m[2] or "").split(",") if x.strip())))
    done = set()
    while todo:
        name, extras = todo.pop()
        if (name, extras) in done:
            continue
        done.add((name, extras))
        try:
            requires = metadata.requires(name) or []
        except metadata.PackageNotFoundError:
            continue
        for req in requires:
            spec, _, marker = req.partition(";")
            wanted = re.search(r"extra\s*==\s*['\"]([^'\"]+)", marker)
            if wanted and wanted[1] not in extras:
                continue
            m = re.match(r"\s*([A-Za-z0-9_.-]+)(?:\s*\[([^\]]*)\])?", spec)
            todo.append((_norm(m[1]), tuple(x.strip() for x in (m[2] or "").split(",") if x.strip())))
    return {name for name, _ in done}


def test_server_requirements_cover_everything_imported_at_startup():
    r = subprocess.run([sys.executable, "-c", _RECORD_STARTUP_IMPORTS], cwd=ROOT, capture_output=True, text=True, timeout=120,
                       env={**os.environ, "SENTINEL_EMBEDDER": "stub"})
    assert r.returncode == 0, r.stderr[-2000:]
    imported = set(json.loads(r.stdout.strip().splitlines()[-1]))
    third_party = imported - set(sys.stdlib_module_names) - _local_modules()
    assert {"fastapi", "numpy", "sklearn"} <= third_party, f"the recorder saw too little: {sorted(third_party)}"
    provided, owners = _installed_by("server/requirements.txt"), metadata.packages_distributions()
    missing = sorted(m for m in third_party if not {_norm(d) for d in owners.get(m, [m])} & provided)
    assert not missing, f"imported when main.py starts but not installed by server/requirements.txt: {missing}"


def test_packages_listed_in_two_requirements_files_have_the_same_specifier():
    seen = {}
    for f in REQS:
        for line in (ROOT / f).read_text().splitlines():
            line = line.split("#")[0].strip()
            if line and not line.startswith("-"):
                m = re.match(r"([A-Za-z0-9_.-]+)(.*)", line)
                seen.setdefault(_norm(m[1]), {})[f] = m[2].replace(" ", "")
    for name in ("numpy", "scikit-learn"):
        assert len(set(seen[name].values())) == 1 and len(seen[name]) == 2, (name, seen[name])
