"""Compare two AI reviewer models on the same skills, from cached reviews. No model is called.

Fill the cache first, once per model, with the same options:

    python benchmarks/run_benchmark.py ROOT --split dev --vector PI --benign-sample 200 \\
        --llm --llm-backend claude-code --llm-workers 3 --llm-cache reviews.jsonl --llm-model MODEL

Then:

    python benchmarks/compare_reviewers.py ROOT --split dev --vector PI --benign-sample 200 \\
        --llm-cache reviews.jsonl --models claude-opus-5-5 claude-opus-5-6

Only skills that both models reviewed are scored, so a run that stopped early is still a fair
comparison. Skills that only one of the two models gets right decide it: the p-value is the
exact McNemar test on them. --out writes every setting and every differing verdict; it holds
names of skills, but no text of the dataset.
"""

from __future__ import annotations

import argparse
import copy
import json
from collections import Counter
from math import comb
from pathlib import Path

from run_benchmark import cached_review, flagged, load_cache, ratio, select, usage_summary

from skillguard.llm_review import POLICIES, merge
from skillguard.models import Severity
from skillguard.scanner import SkillScanner

BLOCK_AT = (None, 0.5, 0.6, 0.7, 0.8, 0.9)
LOWER_AT = (None, 0.8, 0.85, 0.9, 0.95)


def score(hits: dict[str, bool]) -> dict:
    tp = sum(hit for key, hit in hits.items() if key.startswith("malware/"))
    fp = sum(hit for key, hit in hits.items() if key.startswith("benign/"))
    bad = sum(key.startswith("malware/") for key in hits)
    good = len(hits) - bad
    precision, recall = ratio(tp, tp + fp), ratio(tp, bad)
    return {"precision": precision, "recall": recall,
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "false_positive_rate": ratio(fp, good), "missed": bad - tp, "false_positives": fp}


def mcnemar(only_first: int, only_second: int) -> float:
    """Chance of a split at least this uneven if the two models were equally good."""
    n = only_first + only_second
    tail = sum(comb(n, k) for k in range(min(only_first, only_second) + 1)) / 2 ** n
    return round(min(1.0, 2 * tail), 4)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", type=Path)
    parser.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    parser.add_argument("--vector", choices=["CI", "PI", "MIXED"])
    parser.add_argument("--benign-sample", type=int)
    parser.add_argument("--llm-cache", type=Path, required=True)
    parser.add_argument("--models", nargs=2, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    caches = [load_cache(args.llm_cache, model) for model in args.models]
    scanner = SkillScanner()
    samples = {f"{label}/{skill.name}": skill
               for label, skill in select(args.root, args.split, args.vector, args.benign_sample)}
    keys = [key for key in samples if all(key in cache for cache in caches)]
    static = {key: scanner.scan(samples[key]) for key in keys}

    def hits(cache: dict, model: str, block_at: float | None, lower_at: float | None) -> dict[str, bool]:
        return {key: flagged(merge(copy.deepcopy(static[key]), cached_review(cache[key], model), block_at, lower_at),
                             Severity.HIGH) for key in keys}

    result: dict = {
        "split": args.split, "vector": args.vector, "models": args.models,
        "skills": dict(Counter(key.split("/")[0] for key in keys)), "not_reviewed_by_both": len(samples) - len(keys),
        "static_only": score({key: flagged(static[key], Severity.HIGH) for key in keys}),
        "policies": {}, "grid": {model: [] for model in args.models},
        "reviews": {}, "differences": [],
    }
    for name, policy in POLICIES.items():
        first, second = (hits(cache, model, *policy) for cache, model in zip(caches, args.models))
        row = {args.models[0]: score(first), args.models[1]: score(second)}
        for label, right in (("malware", True), ("benign", False)):
            ours = [key for key in keys if key.startswith(label + "/")]
            a = sum(first[k] == right and second[k] != right for k in ours)
            b = sum(second[k] == right and first[k] != right for k in ours)
            row[f"{label}_right_in_only_one"] = {args.models[0]: a, args.models[1]: b, "p": mcnemar(a, b)}
        result["policies"][name] = row
    for cache, model in zip(caches, args.models):
        for block_at in BLOCK_AT:
            for lower_at in LOWER_AT:
                result["grid"][model].append([block_at, lower_at, *score(hits(cache, model, block_at, lower_at)).values()])
        reviews = {key: cached_review(cache[key], model) for key in keys}
        result["reviews"][model] = {
            "verdicts": {label: dict(Counter(r.error or r.verdict for key, r in reviews.items() if key.startswith(label + "/")))
                         for label in ("malware", "benign")},
            "usage": usage_summary([cache[key] for key in keys]),
        }
    for key in keys:
        a, b = (cached_review(cache[key], model) for cache, model in zip(caches, args.models))
        if a.verdict != b.verdict or a.error or b.error:
            result["differences"].append([key, a.error or a.verdict, a.confidence, b.error or b.verdict, b.confidence])

    print(summary(result))
    if args.out:
        args.out.write_text(dump(result), encoding="utf-8")


def dump(result: dict) -> str:
    """JSON with one line per row of the long lists, so that a person can read it."""
    text = json.dumps({k: v for k, v in result.items() if k not in ("grid", "differences")}, indent=2)[:-2]
    grids = ",\n".join(f'    "{model}": [\n' + ",\n".join(f"      {json.dumps(row)}" for row in rows) + "\n    ]"
                       for model, rows in result["grid"].items())
    text += f',\n  "grid_columns": {json.dumps(["block_at", "lower_at", *score({}).keys()])},\n  "grid": {{\n{grids}\n  }},\n'
    return text + '  "differences": [\n' + ",\n".join(f"    {json.dumps(row)}" for row in result["differences"]) + "\n  ]\n}\n"


def summary(result: dict) -> str:
    def line(name: str, s: dict) -> str:
        return (f"{name:28} {s['precision']:9.1%} {s['recall']:7.1%} {s['f1']:7.1%} {s['false_positive_rate']:6.1%} "
                f"{s['missed']:7} {s['false_positives']:12}")

    first, second = result["models"]
    counts = result["skills"]
    out = [f"{counts.get('malware', 0)} malicious and {counts.get('benign', 0)} benign skills reviewed by both models, "
           f"{result['not_reviewed_by_both']} left out", "",
           f"{'':28} precision  recall      F1    FPR  missed false alarms", line("static scan only", result["static_only"])]
    for name, row in result["policies"].items():
        out += [line(f"{name} {model}", row[model]) for model in (first, second)]
        bad, good = row["malware_right_in_only_one"], row["benign_right_in_only_one"]
        out.append(f"    caught by only one: {bad[first]} against {bad[second]} (p {bad['p']}); "
                   f"cleared by only one: {good[first]} against {good[second]} (p {good['p']})")
    for model in (first, second):
        best = sorted(result["grid"][model], key=lambda row: (-row[4], row[5]))[:5]
        out += ["", f"{model}: best settings on these skills (block at, lower at, precision, recall, F1, FPR)"]
        out += [f"    {row[0]} {row[1]}  {row[2]:.1%} {row[3]:.1%} {row[4]:.1%} {row[5]:.1%}" for row in best]
        out += [f"    {name}: {json.dumps(value)}" for name, value in result["reviews"][model].items()]
    return "\n".join(out)


if __name__ == "__main__":
    main()
