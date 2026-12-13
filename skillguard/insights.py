"""Usability insights: token footprint and conflicts between skills.

These answer two questions users ask when choosing skills:

1. "Will this skill make my sessions more expensive?"  Skills load in
   three tiers (progressive disclosure): the name/description metadata is
   always in context, the SKILL.md body loads when the skill triggers, and
   bundled reference files load only when the model opens them.
2. "Which of these overlapping skills will actually fire?"  Two skills with
   very similar descriptions compete for the same requests, which makes
   triggering unpredictable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from .scanner import FRONTMATTER, INSTRUCTION_EXTENSIONS, SKIP_DIRS, parse_frontmatter

# Roughly 4 characters per token for English text and code. Good enough to
# compare skills; use a real tokenizer for billing-grade numbers.
CHARS_PER_TOKEN = 4

STOPWORDS = set(
    """a an and are as at be by can for from has have how i if in into is it its of on or
    that the their this to use used uses using when which while with you your skill skills
    claude user users file files any all also should will""".split()
)


def estimate_tokens(text: str) -> int:
    return (len(text) + CHARS_PER_TOKEN - 1) // CHARS_PER_TOKEN


@dataclass
class TokenFootprint:
    name: str | None
    metadata_tokens: int  # Always loaded, in every session where the skill is installed.
    body_tokens: int  # Loaded each time the skill triggers.
    reference_tokens: int  # Loaded only if the model opens bundled docs.
    script_count: int  # Scripts run without entering context; only their output costs tokens.

    @property
    def on_trigger_tokens(self) -> int:
        return self.metadata_tokens + self.body_tokens

    @property
    def rating(self) -> str:
        if self.body_tokens <= 2000:
            return "light"
        if self.body_tokens <= 5000:
            return "moderate"
        return "heavy"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "metadata_tokens": self.metadata_tokens,
            "body_tokens": self.body_tokens,
            "reference_tokens": self.reference_tokens,
            "on_trigger_tokens": self.on_trigger_tokens,
            "script_count": self.script_count,
            "rating": self.rating,
        }


def token_footprint(skill_dir: str | Path) -> TokenFootprint:
    root = Path(skill_dir)
    skill_md = root / "SKILL.md"
    text = skill_md.read_text(encoding="utf-8", errors="replace") if skill_md.exists() else ""
    meta = parse_frontmatter(text)
    match = FRONTMATTER.match(text)
    body = text[match.end():] if match else text
    metadata_text = f"{meta.name or ''}: {meta.description or ''}"

    reference_tokens, scripts = 0, 0
    for path in root.rglob("*"):
        if not path.is_file() or path == skill_md or set(path.parts) & SKIP_DIRS:
            continue
        if path.suffix.lower() in INSTRUCTION_EXTENSIONS:
            reference_tokens += estimate_tokens(path.read_text(encoding="utf-8", errors="replace"))
        elif path.suffix.lower() in {".py", ".sh", ".js", ".ts", ".rb", ".ps1"}:
            scripts += 1
    return TokenFootprint(meta.name, estimate_tokens(metadata_text), estimate_tokens(body), reference_tokens, scripts)


def _terms(text: str) -> set[str]:
    words = re.findall(r"[a-z][a-z0-9+#.-]{2,}", text.lower())
    return {w.rstrip(".") for w in words if w not in STOPWORDS}


@dataclass
class Conflict:
    skill_a: str
    skill_b: str
    similarity: float
    shared_terms: list[str]

    def to_dict(self) -> dict:
        return {"skill_a": self.skill_a, "skill_b": self.skill_b,
                "similarity": round(self.similarity, 2), "shared_terms": self.shared_terms}


def find_conflicts(skill_dirs: list[str | Path], threshold: float = 0.3) -> list[Conflict]:
    """Flag pairs of skills whose descriptions overlap enough to compete for triggers."""
    profiles: list[tuple[str, set[str]]] = []
    for d in skill_dirs:
        skill_md = Path(d) / "SKILL.md"
        if not skill_md.exists():
            continue
        meta = parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
        profiles.append((meta.name or Path(d).name, _terms(f"{meta.name or ''} {meta.description or ''}")))

    conflicts = []
    for (name_a, a), (name_b, b) in combinations(profiles, 2):
        if not a or not b:
            continue
        shared = a & b
        score = 1.0 if name_a == name_b else len(shared) / len(a | b)
        if score >= threshold:
            conflicts.append(Conflict(name_a, name_b, score, sorted(shared)))
    return sorted(conflicts, key=lambda c: -c.similarity)
