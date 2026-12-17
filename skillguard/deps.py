"""Known-vulnerability check for the packages a skill depends on (OSV.dev).

A skill can be harmless in itself and still pull in a library with a published
vulnerability. This module lists the packages a skill names with a version,
asks the OSV.dev database (https://osv.dev) which of them have advisories, and
turns each hit into a finding.

Sources read:

* ``requirements*.txt`` and ``pyproject.toml`` (``name==version``),
* ``package.json`` (the lowest version a range allows: ``^4.17.15`` checks
  4.17.15) and ``package-lock.json`` (exact installed versions),
* install commands anywhere in the skill: ``pip install name==version`` and
  ``npm install name@version``.

Unpinned packages are not looked up (there is no single version to check);
``SG-SC-004`` already reports them. This is the only part of SkillGuard that
needs the network, so it runs only when asked (``skillguard scan --deps``).
Only package names and versions are sent, never skill contents.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from .models import Finding, Severity

OSV_API = "https://api.osv.dev/v1"
BATCH = 1000
MAX_DETAILS = 100
TIMEOUT = 20
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

# A vulnerable library is a reason to review a skill, not proof of intent:
# only critical advisories block.
ADVISORY_SEVERITY = {"CRITICAL": Severity.HIGH, "HIGH": Severity.MEDIUM, "MODERATE": Severity.MEDIUM,
                     "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}

PY_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)")
PIP_CMD = re.compile(r"\bpip3?\s+install\b([^\n;&|]*)")
NPM_CMD = re.compile(r"\b(?:npm\s+(?:i|install|add)|pnpm\s+add|yarn\s+add)\b([^\n;&|]*)")
NPM_ARG = re.compile(r"^(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)@v?(\d[\w.+-]*)$", re.IGNORECASE)
NPM_RANGE = re.compile(r"^[\^~>=v\s]*(\d+(?:\.\d+){0,2}(?:-[\w.]+)?)$")
TEXT_SUFFIXES = {".md", ".txt", ".sh", ".bash", ".py", ".js", ".mjs", ".ts", ".yaml", ".yml", ".toml", ""}


class DepsUnavailableError(RuntimeError):
    """OSV.dev could not be reached."""


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str  # OSV ecosystem name: "PyPI" or "npm"
    file: str
    line: int

    @property
    def key(self) -> tuple[str, str, str]:
        name = re.sub(r"[-_.]+", "-", self.name).lower() if self.ecosystem == "PyPI" else self.name
        return self.ecosystem, name, self.version


def _walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _pip_args(args: str, rel: str, lineno: int):
    for token in args.split():
        m = PY_PIN.match(token.strip("'\"`.,;:()"))
        if m:
            yield Dependency(m.group(1), m.group(2), "PyPI", rel, lineno)


def _npm_args(args: str, rel: str, lineno: int):
    for token in args.split():
        m = NPM_ARG.match(token.strip("'\"`.,;:()"))
        if m:
            yield Dependency(m.group(1), m.group(2), "npm", rel, lineno)


def _line_of(text: str, needle: str) -> int:
    pos = text.find(needle)
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 1


def collect(skill: str | os.PathLike) -> list[Dependency]:
    """Every package the skill names with a version, deduplicated by (ecosystem, name, version)."""
    root = Path(skill)
    files = [root] if root.is_file() else list(_walk(root))
    base = root.parent if root.is_file() else root
    found: dict[tuple[str, str, str], Dependency] = {}

    def add(dep: Dependency) -> None:
        found.setdefault(dep.key, dep)

    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in ("package.json", "package-lock.json"):
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = path.relative_to(base).as_posix()
        name = path.name.lower()

        if name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for pkg, spec in (data.get(section) or {}).items():
                    m = NPM_RANGE.match(str(spec))
                    if m:
                        version = m.group(1)
                        version += ".0" * (2 - version.count(".")) if "-" not in version else ""
                        add(Dependency(pkg, version, "npm", rel, _line_of(text, f'"{pkg}"')))
            continue
        if name == "package-lock.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            for key, info in (data.get("packages") or {}).items():
                if key and isinstance(info, dict) and info.get("version") and "node_modules/" in key:
                    pkg = key.rsplit("node_modules/", 1)[1]
                    add(Dependency(pkg, info["version"], "npm", rel, 1))
            continue

        is_requirements = name.startswith("requirements") and name.endswith(".txt")
        in_project_deps = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if is_requirements:
                m = PY_PIN.match(line)
                if m:
                    add(Dependency(m.group(1), m.group(2), "PyPI", rel, lineno))
                continue
            if name == "pyproject.toml":
                if re.match(r"\s*(dependencies|[\w-]+\s*=)\s*=?\s*\[", line):
                    in_project_deps = True
                if in_project_deps:
                    for spec in re.findall(r"[\"']([^\"']+)[\"']", line):
                        m = PY_PIN.match(spec)
                        if m:
                            add(Dependency(m.group(1), m.group(2), "PyPI", rel, lineno))
                    if "]" in line:
                        in_project_deps = False
                continue
            for m in PIP_CMD.finditer(line):
                for dep in _pip_args(m.group(1), rel, lineno):
                    add(dep)
            for m in NPM_CMD.finditer(line):
                for dep in _npm_args(m.group(1), rel, lineno):
                    add(dep)
    return list(found.values())


def _post(url: str, payload: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "skillguard"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise DepsUnavailableError(f"OSV.dev query failed: {exc}") from exc


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "skillguard"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise DepsUnavailableError(f"OSV.dev lookup failed: {exc}") from exc


def query_osv(deps: list[Dependency]) -> dict[tuple[str, str, str], list[str]]:
    """Advisory ids per dependency key."""
    hits: dict[tuple[str, str, str], list[str]] = {}
    for start in range(0, len(deps), BATCH):
        chunk = deps[start:start + BATCH]
        queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in chunk]
        results = _post(f"{OSV_API}/querybatch", {"queries": queries}).get("results", [])
        for dep, result in zip(chunk, results):
            ids = [v["id"] for v in (result or {}).get("vulns", []) if v.get("id")]
            if ids:
                hits[dep.key] = ids
    return hits


LABEL_RANK = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _label(vuln: dict) -> str:
    """The advisory's own severity label (GitHub advisories store it in database_specific)."""
    label = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    for affected in vuln.get("affected", []):
        label = label or str((affected.get("database_specific") or {}).get("severity", "")).upper()
    return label if label in LABEL_RANK else ""


def _severity(vuln: dict) -> Severity:
    return ADVISORY_SEVERITY.get(_label(vuln), Severity.MEDIUM)


def _fixed_in(vuln: dict, dep: Dependency) -> str | None:
    for affected in vuln.get("affected", []):
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") != dep.ecosystem:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def _version_key(version: str) -> tuple:
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in re.split(r"[.+-]", version))


def check(skill: str | os.PathLike, details: dict[str, dict] | None = None) -> list[Finding]:
    """Findings (SG-DP-001) for every versioned dependency with an OSV advisory."""
    deps = collect(skill)
    if not deps:
        return []
    hits = query_osv(deps)
    details = {} if details is None else details
    for vid in sorted({v for ids in hits.values() for v in ids})[:MAX_DETAILS]:
        if vid not in details:
            details[vid] = _get(f"{OSV_API}/vulns/{vid}")
    findings = []
    for dep in deps:
        ids = hits.get(dep.key)
        if not ids:
            continue
        known = [details[v] for v in ids if v in details]
        severity = max((_severity(v) for v in known), default=Severity.MEDIUM)
        # Show the most severe advisory by its own label, so a HIGH one is not hidden behind a MODERATE one.
        worst = max(known, key=lambda v: LABEL_RANK.get(_label(v), 0)) if known else {"id": ids[0]}
        top = _label(worst)
        aliases = [a for a in worst.get("aliases", []) if a.startswith("CVE-")][:1]
        summary = (worst.get("summary") or "").strip()
        # Recommend the highest fixed version across all advisories, not only the one shown.
        fixes = [f for f in (_fixed_in(v, dep) for v in known) if f]
        fixed = max(fixes, key=_version_key) if fixes else None
        evidence = (f"{dep.name} {dep.version} ({dep.ecosystem}): {len(ids)} known "
                    f"{'vulnerability' if len(ids) == 1 else 'vulnerabilities'}, e.g. {worst['id']}"
                    + (f" / {aliases[0]}" if aliases else "") + (f" ({top.lower()})" if top else "")
                    + (f": {summary}" if summary else ""))
        fix = f"Upgrade {dep.name} to {fixed} or later." if fixed else f"Upgrade {dep.name} to a release without these advisories."
        findings.append(Finding("SG-DP-001", "Dependency with known vulnerability", "supply-chain", severity,
                                dep.file, dep.line, evidence[:300],
                                fix + f" Details: https://osv.dev/vulnerability/{worst['id']}"))
    return findings
