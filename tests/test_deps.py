"""Dependency vulnerability lookup (OSV.dev), with the network mocked."""

import json

import pytest

from skillguard import deps
from skillguard.cli import main
from skillguard.models import Severity

ADVISORY = {
    "id": "GHSA-x84v-xcm2-53pg",
    "aliases": ["CVE-2018-18074"],
    "summary": "Insufficiently protected credentials in Requests",
    "database_specific": {"severity": "MODERATE"},
    "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}],
}
CRITICAL = {"id": "GHSA-crit", "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}


@pytest.fixture
def skill(tmp_path):
    root = tmp_path / "demo"
    (root / "scripts").mkdir(parents=True)
    (root / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill for dependency checks.\n---\n"
        "Run `pip install requests==2.19.0 rich` first, then `npm install lodash@4.17.15`.\n", encoding="utf-8")
    (root / "scripts/requirements.txt").write_text("pyyaml==5.3\nflask>=2\n# comment\n", encoding="utf-8")
    (root / "package.json").write_text(json.dumps({"dependencies": {"left-pad": "^1.3", "local": "file:../x"}}),
                                       encoding="utf-8")
    return root


def test_collect_finds_pinned_packages_only(skill):
    found = {(d.ecosystem, d.name, d.version) for d in deps.collect(skill)}
    assert found == {("PyPI", "requests", "2.19.0"), ("npm", "lodash", "4.17.15"),
                     ("PyPI", "pyyaml", "5.3"), ("npm", "left-pad", "1.3.0")}


def test_check_reports_advisories(skill, monkeypatch):
    sent = {}

    def fake_post(url, payload):
        sent["queries"] = payload["queries"]
        return {"results": [{"vulns": [{"id": "GHSA-x84v-xcm2-53pg"}]} if q["package"]["name"] == "requests"
                            else {"vulns": [{"id": "GHSA-crit"}]} if q["package"]["name"] == "lodash" else {}
                            for q in payload["queries"]]}

    monkeypatch.setattr(deps, "_post", fake_post)
    monkeypatch.setattr(deps, "_get", lambda url: {"GHSA-x84v-xcm2-53pg": ADVISORY, "GHSA-crit": CRITICAL}[url.rsplit("/", 1)[1]])
    findings = {f.evidence.split()[0]: f for f in deps.check(skill)}
    assert set(findings) == {"requests", "lodash"}
    req = findings["requests"]
    assert req.rule_id == "SG-DP-001" and req.severity == Severity.MEDIUM and req.file == "SKILL.md" and req.line == 5
    assert "CVE-2018-18074" in req.evidence and "2.20.0" in req.remediation
    assert findings["lodash"].severity == Severity.HIGH  # only critical advisories block
    # Only names and versions leave the machine.
    assert all(set(q) == {"package", "version"} for q in sent["queries"])


def test_no_versioned_dependencies_means_no_network(tmp_path, monkeypatch):
    (tmp_path / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\npip install rich\n", encoding="utf-8")
    monkeypatch.setattr(deps, "_post", lambda *a: pytest.fail("network used"))
    assert deps.check(tmp_path) == []


def test_cli_deps_flag_and_unreachable_osv(skill, monkeypatch, capsys):
    def down(url, payload):
        raise deps.DepsUnavailableError("blocked")

    monkeypatch.setattr(deps, "_post", down)
    assert main(["scan", str(skill), "--deps"]) == 2
    assert "dependency check skipped" in capsys.readouterr().err


def test_installed_discovery(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    skill = home / ".claude/skills/helper"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: helper\ndescription: Helps with things.\n---\nBody\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--installed", "--format", "json"]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["skill_name"] == "helper" and ".claude/skills" in out.err
    assert main(["footprint"]) == 2


def test_installed_drops_identical_copies_only(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    for where, script in (("cache/v1", "print(1)"), ("cache/v2", "print(1)"), ("cache/v3", "print(2)")):
        skill = home / ".claude/plugins" / where / "skills/helper"
        (skill / "scripts").mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: helper\ndescription: Helps.\n---\nBody\n", encoding="utf-8")
        (skill / "scripts/run.py").write_text(script, encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--installed", "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2  # v1 and v2 are identical; v3 differs in a script


def test_shown_advisory_is_the_most_severe(skill, monkeypatch):
    moderate = dict(ADVISORY)
    high = {"id": "GHSA-high", "summary": "Header leak", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}]}]}
    monkeypatch.setattr(deps, "_post", lambda url, payload: {"results": [
        {"vulns": [{"id": "GHSA-x84v-xcm2-53pg"}, {"id": "GHSA-high"}]} if q["package"]["name"] == "requests" else {}
        for q in payload["queries"]]})
    monkeypatch.setattr(deps, "_get", lambda url: {"GHSA-x84v-xcm2-53pg": moderate, "GHSA-high": high}[url.rsplit("/", 1)[1]])
    (finding,) = deps.check(skill)
    assert "GHSA-high" in finding.evidence and "(high)" in finding.evidence and "2.32.4" in finding.remediation
