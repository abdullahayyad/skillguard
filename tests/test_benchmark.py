"""The benchmark's bookkeeping: which reviews run, what is kept, and how two models are compared."""

import json
import sys
from pathlib import Path

import pytest

from skillguard.llm_review import ReviewResult, UsageLimitError
from skillguard.scanner import scan

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmarks"))

from compare_reviewers import mcnemar  # noqa: E402
from run_benchmark import cached_review, load_cache, review_all, select, usage_summary  # noqa: E402


@pytest.fixture
def corpus(tmp_path):
    for label in ("malware", "benign"):
        for i in range(6):
            folder = tmp_path / "corpus" / label / f"skill-{i}"
            folder.mkdir(parents=True)
            (folder / "SKILL.md").write_text(f"---\nname: s{i}\ndescription: Formats notes.\n---\nText {i}.\n", encoding="utf-8")
    samples = select(tmp_path / "corpus", "all")
    return samples, {f"{label}/{skill.name}": scan(skill) for label, skill in samples}


class Reviewer:
    model = "model-a"

    def __init__(self, stop_after=None):
        self.stop_after, self.seen = stop_after, []

    def review(self, skill, report):
        if self.stop_after is not None and len(self.seen) >= self.stop_after:
            raise UsageLimitError("limit")
        self.seen.append(f"{skill.parent.name}/{skill.name}")
        return ReviewResult("benign", 0.9, "Fine.", [], ["SKILL.md"], model="model-a", usage={"output_tokens": 10, "seconds": 2.0})


def test_a_stopped_run_goes_on_where_it_stopped(tmp_path, corpus):
    samples, reports = corpus
    path = tmp_path / "cache.jsonl"
    first = Reviewer(stop_after=6)
    with pytest.raises(UsageLimitError):
        review_all(samples, reports, first, {}, path)
    # A run that stops early holds malicious and benign skills, not only the first folder.
    assert {key.split("/")[0] for key in first.seen} == {"malware", "benign"}
    second = Reviewer()
    cache = review_all(samples, reports, second, load_cache(path, "model-a"), path, workers=4)
    assert len(first.seen) == 6 and sorted(first.seen + second.seen) == sorted(reports) == sorted(cache)
    assert usage_summary(list(cache.values()))["output_tokens"] == 120


def test_a_refusal_is_an_answer_and_a_timeout_is_not(corpus):
    samples, reports = corpus
    cache = {key: {"raw": None, "error": error} for key, error in zip(reports, ("refusal", "timeout"))}
    reviewer = Reviewer()
    review_all(samples, reports, reviewer, cache)
    refused, timed_out, *others = reports
    assert sorted(reviewer.seen) == sorted([timed_out, *others])
    assert cache[refused]["error"] == "refusal" and cache[timed_out]["error"] is None


def test_reviews_of_two_models_share_a_file(tmp_path):
    path = tmp_path / "cache.jsonl"
    raw = {"verdict": "malicious", "confidence": 0.8, "summary": "", "findings": []}
    path.write_text("\n".join(json.dumps(row) for row in (
        {"key": "benign/a", "asked": "model-a", "raw": raw},
        {"key": "benign/b", "asked": "model-b", "raw": None, "error": "refusal"},
        {"key": "benign/old", "raw": raw})), encoding="utf-8")
    assert set(load_cache(path, "model-a")) == {"benign/a", "benign/old"}
    assert cached_review(load_cache(path, "model-b")["benign/b"], "model-b").error == "refusal"
    assert cached_review(load_cache(path, "model-a")["benign/a"], "model-a").verdict == "malicious"


def test_mcnemar():
    assert mcnemar(0, 0) == 1.0 and mcnemar(5, 5) == 1.0
    assert mcnemar(10, 1) == mcnemar(1, 10) == 0.0117
