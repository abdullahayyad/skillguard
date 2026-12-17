"""Look-alike (typosquat) package names in install commands.

A skill that tells the agent to run ``pip install reqeusts`` or ``npm install lodahs``
installs whatever an attacker published under that name. The check flags a package
name that is one edit away (a changed, missing, extra or swapped character) from one
of the 1,000 most-downloaded packages of its registry, unless the name is itself a
popular package. Popularity lists are bundled (``data/popular_packages.json.gz``):
PyPI from hugovk/top-pypi-packages (15,000 names) and npm from wooorm/npm-high-impact
(23,000 names), so the check runs offline.
"""

from __future__ import annotations

import gzip
import json
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "data" / "popular_packages.json.gz"
TARGETS = 1000  # Only the most-downloaded names are worth squatting.
MIN_LENGTH = 5  # Short names ("six", "ms") have too many legitimate neighbours.

# The command must look like a command: at the start of a line, after a shell prompt
# or "&&", in a Dockerfile RUN, or inside inline code. Prose such as "npm install
# fails when the server ..." is not parsed.
_LEAD = r"(?:^|`|\$\s|&&\s*|\bRUN\s+)\s*"
PIP_CMD = re.compile(_LEAD + r"(?:python3?\s+-m\s+)?(?:pip3?|uv\s+pip|pipx)\s+install\b([^\n;&|#`]*)")
NPM_CMD = re.compile(
    _LEAD + r"(?:npm\s+(?:i|install|add)|pnpm\s+(?:add|i|install)|yarn\s+(?:global\s+)?add|bun\s+(?:add|i|install))\b([^\n;&|#`]*)"
)
PY_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
NPM_NAME = re.compile(r"(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*")
# Words that turn "npm install fails when the browser is not ready" into a sentence.
PROSE = frozenset("a an the is are was be when if then to for with and or not that this it in on of so you your will can should must".split())


def normalize_pypi(name: str) -> str:
    """PEP 503 normalisation: case and runs of -, _ and . do not matter."""
    return re.sub(r"[-_.]+", "-", name.lower())


@lru_cache(maxsize=1)
def _lists() -> dict[str, tuple[list[str], frozenset[str]]]:
    with gzip.open(DATA, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    return {eco: ([n for n in data[eco][:TARGETS] if len(n) >= MIN_LENGTH], frozenset(data[eco]))
            for eco in ("pypi", "npm")}


def one_edit_apart(a: str, b: str) -> bool:
    """True when b is a with one character changed, added, removed, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    short, long = (a, b) if len(a) < len(b) else (b, a)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def resembles(name: str, ecosystem: str) -> str | None:
    """Return the popular package that ``name`` imitates, or None."""
    targets, known = _lists()[ecosystem]
    if len(name) < MIN_LENGTH or name in known:
        return None
    for target in targets:
        if one_edit_apart(name, target):
            return target
    return None


def _args(args: str):
    tokens = args.split()
    if PROSE.intersection(t.lower() for t in tokens):
        return
    for token in tokens:
        token = token.strip("'\"`.,;:()")
        if not token or token.startswith("-"):
            continue
        # Paths, URLs and "key=value" options are not registry names; scoped npm names are.
        if ("/" in token and not token.startswith("@")) or ("=" in token and "==" not in token) or ":" in token:
            continue
        yield token


def find(line: str) -> list[tuple[str, str, str]]:
    """(ecosystem, name, imitated package) for each look-alike installed on this line."""
    hits = []
    for match in PIP_CMD.finditer(line):
        for token in _args(match.group(1)):
            name = normalize_pypi(re.split(r"[<>=!~\[;@]", token)[0])
            if PY_NAME.fullmatch(name) and (target := resembles(name, "pypi")):
                hits.append(("PyPI", name, target))
    for match in NPM_CMD.finditer(line):
        for token in _args(match.group(1)):
            name = re.sub(r"(?<=.)@.*$", "", token).lower()
            if NPM_NAME.fullmatch(name) and (target := resembles(name, "npm")):
                hits.append(("npm", name, target))
    return hits
