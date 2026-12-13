"""Assign technologies and a primary domain to a skill from its own text."""

from __future__ import annotations

import re
from collections import Counter

from .taxonomy import DOMAIN_KEYWORDS, TECHNOLOGIES, Technology

# Evidence weights. A technology is assigned at THRESHOLD or above, so one
# mention in the description is enough but a few passing mentions in a long
# body are not.
W_NAME, W_NAME_AMBIGUOUS, W_DESCRIPTION, W_LABEL_PROPER_NOUN, W_BODY, BODY_CAP = 3.0, 1.5, 3.0, 3.0, 0.5, 6
THRESHOLD = 3.0
# Long reference-style bodies add little signal after the first pages.
BODY_SCAN_CHARS = 40_000
UNCLASSIFIED = "unclassified"
# General-purpose enablers say little about a skill's field: "uses Python" or
# "talks to an MCP server" does not make a tax skill a software skill.
ENABLERS = {"python", "javascript", "typescript", "bash", "markdown", "mcp", "agent-skills", "claude-code", "git",
            "github", "json"}
ENABLER_WEIGHT = 0.3


def _keyword(word: str) -> re.Pattern:
    return re.compile(r"(?<![\w])" + re.escape(word) + r"(?:s|es|ed|ing)?(?![\w])")


_DOMAIN_PATTERNS = {d: [_keyword(w) for w in words] for d, words in DOMAIN_KEYWORDS.items()}


def _name_text(name: str) -> str:
    return re.sub(r"[-_/]+", " ", name)


def _proper_noun(label: str, text: str) -> bool:
    """True when an ambiguous label ("Rust", "Go", "Linear") is capitalized mid-sentence."""
    for m in re.finditer(r"(?<![\w])" + re.escape(label) + r"(?![\w])", text):
        before = text[:m.start()].rstrip()
        if before and before[-1] not in ".!?:\n":
            return True
    return False


def technology_scores(name: str, description: str, body: str) -> dict[str, float]:
    scores: dict[str, float] = {}
    name_text = _name_text(name)
    body = body[:BODY_SCAN_CHARS]
    for tech in TECHNOLOGIES:
        score = 0.0
        if tech.name_pattern.search(name_text):
            score += W_NAME_AMBIGUOUS if tech.ambiguous else W_NAME
        if tech.pattern.search(description):
            score += W_DESCRIPTION
        elif tech.ambiguous and _proper_noun(tech.label, description):
            score += W_LABEL_PROPER_NOUN
        hits = len(tech.pattern.findall(body))
        score += min(hits, BODY_CAP) * W_BODY
        if score >= THRESHOLD:
            scores[tech.id] = score
    return scores


def classify(name: str, description: str, body: str, max_technologies: int = 6) -> tuple[list[str], str, str | None]:
    """Return (technology ids, primary domain, secondary domain)."""
    scores = technology_scores(name, description, body)
    ranked = sorted(scores, key=lambda t: -scores[t])[:max_technologies]

    votes: Counter[str] = Counter()
    by_id: dict[str, Technology] = {t.id: t for t in TECHNOLOGIES}
    for tid in ranked:
        votes[by_id[tid].domain] += scores[tid] * (ENABLER_WEIGHT if tid in ENABLERS else 1.0)
    head = f"{_name_text(name)} {description}".lower()
    for domain, patterns in _DOMAIN_PATTERNS.items():
        hits = sum(1 for p in patterns if p.search(head))
        if hits:
            votes[domain] += 1.5 * hits
    if not votes:
        lowered = body.lower()[:20000]
        for domain, patterns in _DOMAIN_PATTERNS.items():
            hits = sum(len(p.findall(lowered)) for p in patterns)
            if hits >= 3:
                votes[domain] += hits * 0.2
    if not votes:
        return ranked, UNCLASSIFIED, None
    (primary, _), *rest = votes.most_common(2) + [(None, 0)]
    secondary = rest[0][0] if rest and rest[0][0] and rest[0][1] >= votes[primary] * 0.5 else None
    return ranked, primary, secondary
