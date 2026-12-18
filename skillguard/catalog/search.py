"""Free-text search over the catalog: "write a pitch deck", "translate my app".

Ranking is BM25-style over a skill's name (weighted) and description, with three
additions that matter for short natural-language queries:

* light stemming, so "translate" finds "translation" and "localizing" finds "localize";
* intent words ("make", "write", "help", "my") are dropped, so they cannot outrank the topic;
* each query word expands to a small set of synonyms ("deck" -> slides, presentation,
  pptx), and technology aliases from the taxonomy count as matches too.

A skill must match every concept of a one- or two-concept query, and most concepts of a
longer one, which keeps "translate my app" from returning every skill that mentions "app".
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..insights import STOPWORDS
from .models import Catalog, Entry
from .taxonomy import resolve_technology

# Words that state the request, not its topic.
INTENT_WORDS = set("""
    make makes making create creates creating write writes writing build builds building generate generates
    help helps want need needs do does doing get gets something some thing things good best better new my our
    me we us please way ways easy simple quick quickly automatically auto tool tools agent agents set up
""".split())

# Each group is one concept. A query word that stems to any member brings in the whole group.
SYNONYM_GROUPS = [
    "deck slide slides presentation presentations pptx powerpoint keynote pitch",
    "spreadsheet spreadsheets excel xlsx sheet sheets csv workbook",
    "translate translation translations localize localization localise localisation i18n l10n internationalization multilingual",
    "chart charts graph graphs plot plots visualize visualization visualisation dataviz diagram",
    "resume resumes cv curriculum",
    "leak leaks heap profiling profiler memory",
    "flaky flake intermittent nondeterministic",
    "test tests testing unit pytest jest",
    "pr pull merge-request",
    "review reviews reviewer reviewing audit",
    "meeting meetings transcript minutes standup",
    "podcast podcasts episode audio",
    "video videos clip clips footage",
    "expense expenses spending budget budgets bookkeeping accounting",
    "contract contracts agreement agreements nda legal",
    "feedback survey surveys sentiment nps",
    "competitor competitors competitive competition",
    "deploy deployment deploys rollout",
    "vulnerability vulnerabilities security cve sast exploit",
    "logo logos brand branding identity",
    "blog article articles post posts",
    "newsletter newsletters email-campaign",
    "launch go-to-market gtm",
    "refactor refactoring cleanup modernize modernization legacy",
    "docs documentation document documenting readme",
    "game games gamedev godot unity unreal",
    "summarize summarise summary summaries recap digest",
    "database databases db sql postgres postgresql mysql",
    "query queries",
    "commit commits",
]

# Porter-style rewrites first, so the noun and verb meet: "localization" -> "localize" -> "localiz",
# "translation" -> "translate" -> "translat". The stem never collapses into a common word
# ("local", "modern", "international").
_REWRITES = (("izations", "ize"), ("ization", "ize"), ("isations", "ise"), ("isation", "ise"),
             ("ations", "ate"), ("ation", "ate"))
_SUFFIXES = ("ings", "ing", "ies", "ied", "ers", "er", "es", "ed", "s")
# Forms whose stripped stem is a different common word.
_KEEP = {"meeting": "meeting", "meetings": "meeting", "posting": "posting", "testing": "test", "building": "build"}


def stem(word: str) -> str:
    """Crude suffix stripping, good enough to join word forms in short descriptions."""
    w = word.lower().strip(".-")
    if w in _KEEP:
        return _KEEP[w]
    for suf, repl in _REWRITES:
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            w = w[: -len(suf)] + repl
            break
    else:
        for suf in _SUFFIXES:
            if w.endswith(suf) and len(w) - len(suf) >= 4:
                w = w[: -len(suf)]
                if suf in ("ies", "ied"):
                    w += "y"
                break
    return w.rstrip("e") if len(w) > 4 else w


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9][a-z0-9+#.-]*", text.lower())


_GROUP_OF: dict[str, int] = {}
_GROUP_STEMS: list[set[str]] = []
for _i, _group in enumerate(SYNONYM_GROUPS):
    _stems = {stem(w) for w in _group.split()}
    _GROUP_STEMS.append(_stems)
    for _s in _stems:
        _GROUP_OF.setdefault(_s, _i)


def concepts(query: str) -> list[set[str]]:
    """The query as a list of concepts, each a set of stems that count as a match."""
    out: list[set[str]] = []
    seen: set = set()
    for tok in _tokens(query):
        if tok in STOPWORDS or tok in INTENT_WORDS or len(tok) < 2:
            continue
        s = stem(tok)
        group = _GROUP_OF.get(s)
        key = ("group", group) if group is not None else s
        if key in seen:
            continue
        seen.add(key)
        stems = set(_GROUP_STEMS[group]) if group is not None else {s}
        tech = resolve_technology(tok)
        if tech is not None:
            stems |= {stem(a) for a in (tech.id, tech.label, *tech.aliases) if " " not in a}
        out.append(stems)
    return out


def _stems(text: str) -> set[str]:
    return {stem(t) for t in _tokens(text) if t not in STOPWORDS}


MIN_RESULTS = 5


def search(catalog: Catalog, query: str) -> list[tuple[float, Entry]]:
    wanted = concepts(query)
    if not wanted:
        return []
    entries = catalog.canonical
    profiles = [(e, _stems(e.name.replace("-", " ").replace("_", " ")), _stems(e.description)) for e in entries]
    n = len(entries) or 1
    df: Counter[int] = Counter()
    for _, name_s, desc_s in profiles:
        both = name_s | desc_s
        for i, c in enumerate(wanted):
            if c & both:
                df[i] += 1
    need = len(wanted) if len(wanted) <= 2 else math.ceil(len(wanted) * 2 / 3)
    scored = []
    for e, name_s, desc_s in profiles:
        score, matched = 0.0, 0
        for i, c in enumerate(wanted):
            in_name, in_desc = bool(c & name_s), bool(c & desc_s)
            if not (in_name or in_desc):
                continue
            matched += 1
            idf = math.log(1 + (n - df[i] + 0.5) / (df[i] + 0.5))
            score += idf * (2.5 if in_name else 0) + idf * (1.0 if in_desc else 0)
        if matched:
            # Coverage first: a skill that matches every concept beats a long one that repeats one word.
            scored.append((matched, matched + score / 100, e))
    scored.sort(key=lambda x: -x[1])
    full = [(s, e) for m, s, e in scored if m >= need]
    if len(full) >= MIN_RESULTS:
        return full
    # Too few skills match every concept: show them first, then the best partial matches.
    partial = [(s, e) for m, s, e in scored if m < need and m >= max(1, need - 1)]
    return full + partial[: MIN_RESULTS * 4]
