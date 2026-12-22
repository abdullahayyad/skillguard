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
import statistics
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from skillguard.llm_review import (
    DEFAULT_MODEL,
    ReviewerUnavailableError,
    ReviewResult,
    UsageLimitError,
    make_reviewer,
    merge,
    parse_review,
)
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


def select(root: Path, split: str, vector: str | None = None, benign_sample: int | None = None) -> list[tuple[str, Path]]:
    """The (label, folder) pairs to score: the same ones on every run with the same options."""
    chosen = []
    for label in ("malware", "benign"):
        skills = [s for s in sorted((root / label).iterdir()) if s.is_dir() and in_split(s.name, split)]
        if label == "malware" and vector:
            skills = [s for s in skills if (m := SUFFIX.search(s.name)) and m.group(1) == vector]
        if label == "benign" and benign_sample:
            skills = sorted(skills, key=lambda s: hashlib.sha256(s.name.encode()).hexdigest())[:benign_sample]
        chosen += [(label, s) for s in skills]
    return chosen


def load_cache(path: Path | None, model: str) -> dict[str, dict]:
    """Finished reviews by one model. Rows written before the model was recorded count for every model."""
    rows = {}
    if path and path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line) if line.strip() else {}
            if row and row.get("asked", model) == model:
                rows[row["key"]] = row
    return rows


def review_all(samples: list[tuple[str, Path]], reports: dict, reviewer, cache: dict[str, dict],
               cache_path: Path | None = None, workers: int = 1) -> dict[str, dict]:
    """Review what the cache does not hold yet, several at a time, and add it to the cache.

    A failed review, such as a timeout, is tried again on the next run. A refusal is an answer: asking
    again would cost usage, and could change the score, each time the cache is only scored.
    The order is a fixed shuffle of malicious and benign skills, so a run that stops early
    still holds a fair sample of both.
    """
    def finished(row: dict | None) -> bool:
        return row is not None and (row.get("raw") is not None or row.get("error") == "refusal")

    todo = [(f"{label}/{skill.name}", skill) for label, skill in samples]
    todo = sorted(((key, skill) for key, skill in todo if not finished(cache.get(key))),
                  key=lambda item: hashlib.sha256(item[0].encode()).hexdigest())
    lock, stop = threading.Lock(), threading.Event()

    def work(item: tuple[str, Path]) -> None:
        if stop.is_set():
            return
        key, skill = item
        try:
            review = reviewer.review(skill, reports[key])
        except ReviewerUnavailableError:
            stop.set()  # a usage limit or a lost sign-in: the other reviews would fail too
            raise
        raw = None if review.error else {
            "verdict": review.verdict, "confidence": review.confidence, "summary": review.summary,
            "findings": [{"category": f.rule_id.removeprefix("SG-AI-").lower().replace("-", "_"),
                          "severity": f.severity.name.lower(), "file": f.file, "quote": f.evidence, "explanation": ""}
                         for f in review.findings if f.rule_id != "SG-AI-VERDICT"]}
        row = {"key": key, "asked": reviewer.model, "answered": review.model, "raw": raw, "error": review.error,
               "usage": review.usage}
        with lock:
            cache[key] = row
            if cache_path:
                # One unbuffered write per row, so that runs for two models can share the file.
                with cache_path.open("ab", buffering=0) as fh:
                    fh.write(json.dumps(row).encode() + b"\n")
            done = sum(k in cache for k, _ in todo)
            if done % 20 == 0:
                print(f"{done}/{len(todo)} reviewed", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for future in [pool.submit(work, item) for item in todo]:
            future.result()
    return cache


def cached_review(row: dict, model: str) -> ReviewResult:
    if row.get("raw") is None:
        return ReviewResult("suspicious", 0.0, "", [], [], [], model, error=row.get("error") or "failed")
    return parse_review(row["raw"], [], [], model)


def usage_summary(rows: list[dict]) -> dict:
    """What the reviews of these rows cost. Empty for rows from before this was recorded."""
    used = [row["usage"] for row in rows if row.get("usage")]
    if not used:
        return {}
    return {
        "reviews": len(used),
        "input_tokens": sum(u.get("input_tokens", 0) for u in used),
        "output_tokens": sum(u.get("output_tokens", 0) for u in used),
        "cost_usd": round(sum(u.get("cost_usd", 0) for u in used), 2),
        "median_seconds": round(statistics.median(u.get("seconds", 0) for u in used), 1),
        "answered_by": dict(Counter(row.get("answered") for row in rows if row.get("usage"))),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--threshold", default="high", help="Lowest severity that counts as a detection.")
    parser.add_argument("--split", choices=["dev", "test", "all"], default="all",
                        help="Deterministic 50/50 split by skill name: tune on dev, report on test.")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--llm", action="store_true", help="Also run the AI reviewer (costs API credits).")
    parser.add_argument("--llm-model", default=DEFAULT_MODEL)
    parser.add_argument("--llm-backend", default="api", choices=["api", "claude-code"])
    parser.add_argument("--llm-effort", default="medium")
    parser.add_argument("--llm-workers", type=int, default=1, help="Run this many AI reviews at the same time.")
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

    start = time.time()
    samples = select(args.root, args.split, args.vector, args.benign_sample)
    reports = {f"{label}/{skill.name}": scanner.scan(skill) for label, skill in samples}
    cache: dict[str, dict] = {}
    llm_errors: Counter = Counter()
    if args.llm:
        cache = load_cache(args.llm_cache, args.llm_model)
        try:
            reviewer = make_reviewer(args.llm_backend, model=args.llm_model, effort=args.llm_effort)
            review_all(samples, reports, reviewer, cache, args.llm_cache, args.llm_workers)
        except UsageLimitError as exc:
            print(f"Usage limit reached with {len(cache)} finished reviews: {exc}\n"
                  "Run the same command again later; finished reviews are kept in --llm-cache.", file=sys.stderr)
            sys.exit(3)
        except RuntimeError as exc:
            print(f"AI reviewer unavailable: {exc}", file=sys.stderr)
            sys.exit(2)

    by_group: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # group -> [detected, total]
    rule_hits_benign: Counter = Counter()
    tp = fn = fp = tn = 0

    for label, skill in samples:
        key = f"{label}/{skill.name}"
        report = reports[key]
        if args.llm:
            review = cached_review(cache[key], args.llm_model)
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
        **({"llm_usage": usage_summary([cache[f"{label}/{skill.name}"] for label, skill in samples])} if args.llm else {}),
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
