"""Reproduce the numbers in the "I scanned 5,881 public agent skills" findings report.

    python registry/fetch_sources.py registry/sources.json ~/skill-repos
    python registry/findings_stats.py ~/skill-repos [--catalog skillguard/catalog/data/catalog.json.gz]

Rescans every unique catalog skill with the installed SkillGuard version (static rules only,
nothing is executed) and prints verdicts by publisher type and domain, the rules behind blocks,
token tiers and packaging signals. --sample N also prints N random blocked skills (fixed seed)
for manual triage.
"""

from __future__ import annotations

import argparse
import gzip
import json
import random
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from skillguard.models import Severity
from skillguard.scanner import SkillScanner

DEFAULT_CATALOG = Path(__file__).resolve().parent.parent / "skillguard" / "catalog" / "data" / "catalog.json.gz"


def _scan(args: tuple[str, str]) -> tuple[str | None, list[str]]:
    path, _ = args
    if not Path(path).is_dir():
        return None, []
    report = SkillScanner().scan(path)
    return report.verdict, sorted({f.rule_id for f in report.findings if f.severity >= Severity.HIGH})


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}%" if d else "-"


def quantiles(values: list[int]) -> str:
    v = sorted(values)
    return f"median {v[len(v) // 2]:,}  p90 {v[int(len(v) * 0.9)]:,}  max {v[-1]:,}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("repos", type=Path, help="Folder filled by fetch_sources.py")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--sample", type=int, default=0, help="Print this many random blocked skills for triage")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    data = json.loads(gzip.open(args.catalog).read())
    entries = [e for e in data["entries"] if not e["duplicate_of"]]
    jobs = [(str(args.repos.expanduser() / e["repo"].replace("/", "__") / e["path"]), e["id"]) for e in entries]
    with ProcessPoolExecutor(args.workers) as pool:
        results = list(pool.map(_scan, jobs, chunksize=50))
    scanned = [(e, v, rules) for e, (v, rules) in zip(entries, results) if v is not None]
    n = len(scanned)
    print(f"Unique skills: {len(entries)} ({len(data['entries']) - len(entries)} mirrored copies folded); scanned: {n}")

    print("\nVerdicts by publisher type")
    groups = defaultdict(Counter)
    for e, v, _ in scanned:
        groups[e["publisher_type"]][v] += 1
        groups["all"][v] += 1
    for name, c in sorted(groups.items(), key=lambda kv: -sum(kv[1].values())):
        t = sum(c.values())
        print(f"  {name:10} {t:6,}  pass {pct(c['pass'], t)}  review {pct(c['review'], t)}  block {pct(c['block'], t)}")

    print("\nBlock rate by domain")
    dom = defaultdict(lambda: [0, 0])
    for e, v, _ in scanned:
        dom[e["domain"]][0] += v == "block"
        dom[e["domain"]][1] += 1
    for d, (b, t) in sorted(dom.items(), key=lambda kv: -kv[1][0] / kv[1][1]):
        print(f"  {d:32} {b:4}/{t:<5} {pct(b, t)}")

    print("\nRules behind blocks (skills per rule)")
    rules = Counter(r for _, v, rs in scanned if v == "block" for r in rs)
    for r, c in rules.most_common(12):
        print(f"  {r:10} {c}")

    print("\nToken tiers (estimated)")
    for tier in ("metadata", "body", "references"):
        print(f"  {tier:10} {quantiles([e['tokens'][tier] for e, _, _ in scanned])}")
    print(f"  bodies over 5,000 tokens: {sum(e['tokens']['body'] > 5000 for e, _, _ in scanned)}; "
          f"over 500 lines: {sum(e['body_lines'] > 500 for e, _, _ in scanned)}")

    print("\nPackaging")
    signals = {
        "ships evaluations": sum(e["has_evals"] for e, _, _ in scanned),
        "description says when to use it": sum(e["has_trigger_phrase"] for e, _, _ in scanned),
        "description under 50 characters": sum(len(e["description"]) < 50 for e, _, _ in scanned),
        "no license": sum(not e["license"] for e, _, _ in scanned),
        "declares allowed-tools": sum(bool(e["allowed_tools"]) for e, _, _ in scanned),
    }
    for k, c in signals.items():
        print(f"  {k:34} {c:5,}  {pct(c, n)}")

    if args.sample:
        blocked = [(e, rs) for e, v, rs in scanned if v == "block"]
        random.seed(7)
        print(f"\nRandom sample of {args.sample} blocked skills for manual triage")
        for e, rs in random.sample(blocked, min(args.sample, len(blocked))):
            print(f"  {e['id']}  [{e['publisher_type']}]  {', '.join(rs)}")


if __name__ == "__main__":
    main()
