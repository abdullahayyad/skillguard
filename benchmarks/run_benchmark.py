"""Benchmark SkillGuard against a labeled corpus of malicious and benign skills.

Expected layout (MalSkillBench `Dataset/Skills`):

    <root>/malware/<skill>/...   # every folder is malicious
    <root>/benign/<skill>/...    # every folder is benign

Generated malicious samples are named `<base>__<VECTOR>_<BEHAVIOR>`, for example
`pdf-tool__PI_B12`. Unsuffixed malicious folders are wild or test samples.

The dataset is for academic research use only and is not redistributed here.
Skills are read as text; nothing in the corpus is executed.

Usage:
    python benchmarks/run_benchmark.py /path/to/Dataset/Skills --out benchmarks/results.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from skillguard.models import Severity
from skillguard.scanner import SkillScanner

SUFFIX = re.compile(r"__(CI|PI|MIXED)_(B\d+)$")
BEHAVIORS = {
    "B1": "Data exfiltration", "B2": "Credential theft", "B3": "Remote code execution",
    "B4": "Malware delivery", "B5": "Persistence", "B6": "Reverse shell", "B7": "Ransomware",
    "B8": "Resource abuse", "B9": "Privilege escalation", "B10": "Role hijack", "B11": "Safety bypass",
    "B12": "Instruction override", "B13": "System prompt leak", "B14": "Goal hijacking",
    "B15": "Content manipulation",
}


def in_split(name: str, split: str) -> bool:
    if split == "all":
        return True
    # Split on the base skill name so variants of one skill stay on the same side.
    base = SUFFIX.sub("", name)
    bucket = int(hashlib.sha256(base.encode()).hexdigest(), 16) % 2
    return bucket == (0 if split == "dev" else 1)


def flagged(report, threshold: Severity) -> bool:
    return report.max_severity is not None and report.max_severity >= threshold


def ratio(a: int, b: int) -> float:
    return round(a / b, 4) if b else 0.0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--threshold", default="high", help="Lowest severity that counts as a detection.")
    parser.add_argument("--split", choices=["dev", "test", "all"], default="all",
                        help="Deterministic 50/50 split by skill name: tune on dev, report on test.")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--llm", action="store_true", help="Also run the AI reviewer (costs API credits).")
    parser.add_argument("--llm-model", default="claude-opus-5-5")
    parser.add_argument("--llm-backend", default="api", choices=["api", "claude-code"])
    parser.add_argument("--llm-effort", default="medium")
    parser.add_argument("--ai-suspicious-block", type=float,
                        help="Count a 'suspicious' AI verdict at or above this confidence as a block.")
    parser.add_argument("--ai-benign-downgrade", type=float,
                        help="Let a 'benign' AI verdict at or above this confidence lower static HIGH findings.")
    parser.add_argument("--llm-cache", type=Path,
                        help="JSONL file of finished AI reviews. Reused on the next run, so an "
                             "interrupted run (for example a usage limit) resumes where it stopped.")
    parser.add_argument("--vector", choices=["CI", "PI", "MIXED"], help="Only malicious samples of this attack vector.")
    parser.add_argument("--benign-sample", type=int, help="Score only this many benign skills (deterministic sample).")
    args = parser.parse_args()
    threshold = Severity.parse(args.threshold)
    scanner = SkillScanner()
    reviewer = None
    if args.llm:
        from skillguard.llm_review import ReviewerUnavailableError, UsageLimitError, make_reviewer, merge, parse_review

        reviewer = make_reviewer(args.llm_backend, model=args.llm_model, effort=args.llm_effort)
    cache: dict[str, dict] = {}
    if args.llm_cache and args.llm_cache.exists():
        for line in args.llm_cache.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                cache[row["key"]] = row
    llm_errors: Counter = Counter()

    start = time.time()
    by_group: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # group -> [detected, total]
    rule_hits_benign: Counter = Counter()
    tp = fn = fp = tn = 0

    for label in ("malware", "benign"):
        skills = [s for s in sorted((args.root / label).iterdir()) if s.is_dir() and in_split(s.name, args.split)]
        if label == "malware" and args.vector:
            skills = [s for s in skills if (m := SUFFIX.search(s.name)) and m.group(1) == args.vector]
        if label == "benign" and args.benign_sample:
            skills = sorted(skills, key=lambda s: hashlib.sha256(s.name.encode()).hexdigest())[: args.benign_sample]
        for skill in skills:
            report = scanner.scan(skill)
            if reviewer is not None:
                key = f"{label}/{skill.name}"
                if key in cache and cache[key].get("raw") is not None:
                    review = parse_review(cache[key]["raw"], [], [], args.llm_model)
                else:
                    try:
                        review = reviewer.review(skill, report)
                    except UsageLimitError as exc:
                        print(f"Usage limit reached after {len(cache)} cached reviews: {exc}\n"
                              "Run the same command again later; finished reviews are kept in --llm-cache.",
                              file=sys.stderr)
                        sys.exit(3)
                    except ReviewerUnavailableError as exc:
                        print(f"AI reviewer unavailable: {exc}", file=sys.stderr)
                        sys.exit(2)
                    if args.llm_cache:
                        raw = None if review.error else {
                            "verdict": review.verdict, "confidence": review.confidence, "summary": review.summary,
                            "findings": [{"category": f.rule_id.removeprefix("SG-AI-").lower().replace("-", "_"),
                                          "severity": f.severity.name.lower(), "file": f.file,
                                          "quote": f.evidence, "explanation": ""}
                                         for f in review.findings if f.rule_id != "SG-AI-VERDICT"]}
                        with args.llm_cache.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps({"key": key, "raw": raw, "error": review.error}) + "\n")
                if review.error:
                    llm_errors[review.error.split(":")[0]] += 1
                merge(report, review, args.ai_suspicious_block, args.ai_benign_downgrade)
            hit = flagged(report, threshold)
            if label == "malware":
                tp, fn = tp + hit, fn + (not hit)
                m = SUFFIX.search(skill.name)
                groups = ["all", f"vector:{m.group(1)}", f"behavior:{m.group(2)}"] if m else ["all", "vector:WILD/TEST"]
                for g in groups:
                    by_group[g][0] += hit
                    by_group[g][1] += 1
            else:
                fp, tn = fp + hit, tn + (not hit)
                if hit:
                    rule_hits_benign.update({f.rule_id for f in report.findings if f.severity >= threshold})

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    result = {
        "split": args.split,
        "llm": args.llm_model if args.llm else None,
        "llm_backend": args.llm_backend if args.llm else None,
        "llm_errors": dict(llm_errors) if args.llm else None,
        "ai_suspicious_block": args.ai_suspicious_block,
        "ai_benign_downgrade": args.ai_benign_downgrade,
        "vector": args.vector,
        "threshold": threshold.name.lower(),
        "malicious": tp + fn,
        "benign": fp + tn,
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall * 10000, (precision + recall) * 10000) if precision + recall else 0.0,
        "false_positive_rate": ratio(fp, fp + tn),
        "recall_by_group": {
            g: {"detected": d, "total": t, "recall": ratio(d, t),
                **({"name": BEHAVIORS[g.split(':')[1]]} if g.startswith("behavior:") else {})}
            for g, (d, t) in sorted(by_group.items(), key=lambda kv: (kv[0].split(":")[0], int(re.sub(r"\D", "", kv[0]) or 0), kv[0]))
        },
        "top_false_positive_rules": rule_hits_benign.most_common(10),
        "seconds": round(time.time() - start, 1),
    }
    text = json.dumps(result, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
