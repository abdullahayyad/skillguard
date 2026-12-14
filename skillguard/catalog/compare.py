"""Search, rank and compare catalog entries for one technology or query.

Everything here is derived from measured facts stored in the catalog
(token counts, scan verdicts, publisher, dates), so every pro and con can
be traced back to evidence. Nothing is a hand-written opinion.
"""

from __future__ import annotations

import datetime as dt
import functools
import json
import math
import re
from pathlib import Path
from dataclasses import dataclass, field
from itertools import combinations

from ..insights import STOPWORDS
from .models import Catalog, Entry
from .taxonomy import DOMAINS, TECHNOLOGIES, Technology, resolve_technology

# Claude Code gives the skill listing about 1% of the context window.
CONTEXT_WINDOW = 200_000
LISTING_BUDGET = CONTEXT_WINDOW // 100
# SkillsBench: 2-3 focused skills per task gave the largest gain; 4+ gave much less.
RECOMMENDED_SET_SIZE = 3
CONFLICT_THRESHOLD = 0.3
LIGHT_BODY, HEAVY_BODY = 2000, 5000
PUBLISHER_POINTS = {"official": 15, "vendor": 15, "community": 6}


def _terms(text: str) -> set[str]:
    words = re.findall(r"[a-z][a-z0-9+#.-]{2,}", text.lower())
    return {w.rstrip(".") for w in words if w not in STOPWORDS}


def _days_since(date: str, today: dt.date) -> int | None:
    try:
        return (today - dt.date.fromisoformat(date)).days
    except (TypeError, ValueError):
        return None


@dataclass
class Quality:
    total: int
    parts: dict[str, int]


def quality(entry: Entry) -> Quality:
    """Transparent 0-100 score. Weights are documented in docs/catalog.md."""
    sec = round(entry.security.score * 0.35) if entry.security.verdict != "block" else 0
    n = len(entry.description)
    # Specific descriptions route better: reward 100-600 characters, accept up to the 1,024 spec limit.
    desc = 10 if 100 <= n <= 600 else 7 if 60 <= n <= 1024 else 3 if n else 0
    if entry.has_trigger_phrase:
        desc += 10
    body = entry.tokens.body
    # Full marks up to 1,000 tokens, falling linearly to zero at 10,000.
    size = round(15 * max(0.0, min(1.0, (10_000 - body) / 9_000))) if body >= 50 else 0  # empty is not "light"
    publisher = PUBLISHER_POINTS.get(entry.publisher_type, 6)
    extras = (5 if entry.license else 0) + (5 if entry.has_evals else 0) + (5 if entry.tokens.references or entry.tokens.scripts else 0)
    parts = {"security": sec, "description": desc, "size": size, "publisher": publisher, "packaging": extras}
    return Quality(sum(parts.values()), parts)


def relevance(entry: Entry, tech: Technology) -> int:
    """2 = named for the technology, 1 = description mentions it, 0 = only the body does."""
    if tech.name_pattern.search(re.sub(r"[-_/]+", " ", entry.name)) and (not tech.ambiguous or tech.id in entry.technologies):
        return 2
    if tech.pattern.search(entry.description):
        return 1
    return 0


@dataclass
class Overlap:
    a: str
    b: str
    similarity: float
    shared: list[str]
    same_name: bool = False

    def to_dict(self) -> dict:
        return {"a": self.a, "b": self.b, "similarity": round(self.similarity, 2), "shared_terms": self.shared,
                "same_name": self.same_name}


def overlaps(entries: list[Entry], threshold: float = CONFLICT_THRESHOLD, ignore: set[str] | None = None) -> list[Overlap]:
    """Pairs whose descriptions compete for the same requests (Jaccard over content words).

    Terms shared by the whole result set (for example the technology name
    itself) are ignored, because every skill in a technology view mentions
    them and they say nothing about which one will fire.
    """
    ignore = {t.lower() for t in (ignore or set())}
    profiles = [(e, _terms(f"{e.name.replace('-', ' ')} {e.description}") - ignore) for e in entries]
    found = []
    for (ea, ta), (eb, tb) in combinations(profiles, 2):
        same_name = ea.name.lower() == eb.name.lower()
        if not (ta and tb) and not same_name:
            continue
        shared = ta & tb
        score = len(shared) / len(ta | tb) if ta | tb else 0.0
        if same_name or score >= threshold:
            found.append(Overlap(ea.id, eb.id, max(score, 1.0 if same_name else 0.0), sorted(shared)[:12], same_name))
    return sorted(found, key=lambda o: -o.similarity)


UPLIFT_FILE = Path(__file__).parent / "data" / "uplift.json"
MODEL_LABELS = {"claude-opus-5-5": "Claude Opus 5.5"}


@functools.lru_cache(maxsize=1)
def uplift_results() -> dict[str, dict]:
    """Measured with/without-skill uplift by catalog id (benchmarks/uplift/summary.json)."""
    if not UPLIFT_FILE.is_file():
        return {}
    return json.loads(UPLIFT_FILE.read_text(encoding="utf-8")).get("skills", {})


def _points(x: float) -> str:
    return f"{100 * x:+.0f}"


def uplift_notes(u: dict) -> tuple[list[str], list[str]]:
    """Pros and cons from a measured uplift."""
    model = MODEL_LABELS.get(u.get("model", ""), u.get("model", "the model"))
    low, high = u["uplift_ci95"]
    span = f"{u['tasks']} tasks, {u['trials']} runs each, 95% CI {_points(low)} to {_points(high)}, {model}"
    extra = u.get("tokens_with", 0) - u.get("tokens_without", 0)
    cost = f"; adds about {extra / 1000:.0f}k tokens per task" if extra > 0.15 * max(u.get("tokens_without", 0), 1) else ""
    if u["verdict"] == "helps":
        return [f"Measured uplift: {_points(u['uplift'])} points on its tasks ({span})"], []
    if u["verdict"] == "hurts":
        return [], [f"Measured to make results worse: {_points(u['uplift'])} points ({span})"]
    return [], [f"No measured benefit: {_points(u['uplift'])} points on its tasks ({span}){cost}"]


@dataclass
class Assessment:
    entry: Entry
    quality: Quality
    relevance: int
    pros: list[str] = field(default_factory=list)
    cons: list[str] = field(default_factory=list)
    mirrors: int = 0
    uplift: dict | None = None

    def to_dict(self) -> dict:
        e = self.entry
        return {
            "id": e.id, "name": e.name, "description": e.description, "url": e.url, "repo": e.repo,
            "publisher_type": e.publisher_type, "license": e.license, "updated": e.updated,
            "domain": e.domain, "technologies": e.technologies,
            "tokens": {"listing": e.tokens.metadata, "on_trigger": e.tokens.on_trigger, "body": e.tokens.body,
                       "references": e.tokens.references, "scripts": e.tokens.scripts},
            "security": {"score": e.security.score, "verdict": e.security.verdict, "top": e.security.top},
            "quality": self.quality.total, "quality_parts": self.quality.parts, "relevance": self.relevance,
            "pros": self.pros, "cons": self.cons, "mirrors": self.mirrors, "uplift": self.uplift,
        }


def assess(entry: Entry, tech: Technology | None, peers_overlap: list[tuple[str, float]], today: dt.date,
           mirrors: int = 0) -> Assessment:
    q = quality(entry)
    a = Assessment(entry, q, relevance(entry, tech) if tech else 1, mirrors=mirrors,
                   uplift=uplift_results().get(entry.id))
    pros, cons = a.pros, a.cons
    if a.uplift:
        up_pros, up_cons = uplift_notes(a.uplift)
        pros += up_pros
        cons += up_cons
    t = entry.tokens

    if tech and tech.id in entry.vendor_of:
        pros.append(f"Published by the {tech.label} maker")
    elif entry.publisher_type == "official":
        pros.append("Official skill from an agent platform owner")
    elif entry.publisher_type == "vendor":
        pros.append("Published by a technology vendor")

    sev = entry.security
    if sev.verdict == "block":
        cons.append(f"Blocked by SkillGuard scan: {sev.top[0] if sev.top else 'high-severity finding'}")
    elif sev.verdict == "review":
        cons.append(f"Needs a manual security review: {sev.top[0] if sev.top else 'medium finding'}")
    elif sev.score == 100:
        pros.append("No security findings")

    if t.body < 50:
        cons.append("Almost no instructions in SKILL.md")
    elif t.body <= LIGHT_BODY:
        pros.append(f"Light: about {t.on_trigger:,} tokens when triggered")
    elif t.body > HEAVY_BODY:
        cons.append(f"Heavy: about {t.on_trigger:,} tokens every time it triggers")
    if t.references and t.body <= HEAVY_BODY:
        pros.append(f"Progressive disclosure: {t.references:,} tokens of reference docs load only when needed")
    if t.scripts:
        pros.append(f"Bundles {t.scripts} script{'s' if t.scripts > 1 else ''}, so repeatable steps run as code")
    if t.metadata > 250:
        cons.append(f"Long description costs about {t.metadata} tokens on every turn, even when unused")

    if entry.has_trigger_phrase:
        pros.append("Description says when to use it, which helps reliable triggering")
    elif entry.description:
        cons.append("Description does not say when to use it, so it may under-trigger")
    if len(entry.description) < 40:
        cons.append("Very short or missing description")
    if entry.has_evals:
        pros.append("Ships evals or tests")
    if not entry.license:
        cons.append("No license found")
    if any(tool.lower() in {"bash", "*"} for tool in entry.allowed_tools):
        cons.append("Pre-approves unrestricted Bash")
    elif entry.allowed_tools:
        pros.append("Declares a scoped tool allow-list")

    age = _days_since(entry.updated, today)
    if age is not None and age <= 90:
        pros.append(f"Recently updated ({entry.updated})")
    elif age is not None and age > 365:
        cons.append(f"Source not updated for over a year ({entry.updated})")

    for other, sim in peers_overlap[:2]:
        cons.append(f"Competes with '{other}' (overlap {sim:.0%}); install only one")
    if tech and a.relevance == 0:
        cons.append(f"Only mentions {tech.label} in its body; it is not focused on it")
    return a


@dataclass
class TokenBudget:
    always_on: int
    on_trigger_max: int
    all_references: int
    listing_budget: int = LISTING_BUDGET

    @property
    def listing_share(self) -> float:
        return self.always_on / self.listing_budget if self.listing_budget else 0.0

    def to_dict(self) -> dict:
        return {"always_on": self.always_on, "on_trigger_max": self.on_trigger_max,
                "all_references": self.all_references, "listing_budget": self.listing_budget,
                "listing_share": round(self.listing_share, 2)}


def budget(entries: list[Entry]) -> TokenBudget:
    return TokenBudget(
        always_on=sum(e.tokens.metadata for e in entries),
        on_trigger_max=sum(e.tokens.on_trigger for e in entries),
        all_references=sum(e.tokens.references for e in entries),
    )


@dataclass
class Collection:
    """A repository that ships several skills for the same technology: install it whole or pick from it."""
    repo: str
    publisher_type: str
    skills: int
    always_on: int
    on_trigger_avg: int
    blocked: int
    avg_quality: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def collections(entries: list[Entry]) -> list[Collection]:
    groups: dict[str, list[Entry]] = {}
    for e in entries:
        groups.setdefault(e.repo, []).append(e)
    out = [Collection(repo, g[0].publisher_type, len(g), sum(e.tokens.metadata for e in g),
                      round(sum(e.tokens.on_trigger for e in g) / len(g)),
                      sum(1 for e in g if e.security.verdict == "block"),
                      round(sum(quality(e).total for e in g) / len(g))) for repo, g in groups.items()]
    return sorted(out, key=lambda c: (-c.skills, -c.avg_quality))


@dataclass
class Comparison:
    query: str
    technology: Technology | None
    assessments: list[Assessment]
    overlaps: list[Overlap]
    recommended: list[str]
    total_matches: int
    domain_counts: dict[str, int]
    collections: list[Collection] = field(default_factory=list)

    @property
    def recommended_entries(self) -> list[Entry]:
        by_id = {a.entry.id: a.entry for a in self.assessments}
        return [by_id[i] for i in self.recommended]

    def to_dict(self) -> dict:
        rec = self.recommended_entries
        return {
            "query": self.query,
            "technology": {"id": self.technology.id, "label": self.technology.label,
                           "domain": self.technology.domain} if self.technology else None,
            "total_matches": self.total_matches,
            "shown": len(self.assessments),
            "skills": [a.to_dict() for a in self.assessments],
            "overlaps": [o.to_dict() for o in self.overlaps],
            "collections": [c.to_dict() for c in self.collections],
            "recommended": self.recommended,
            "recommended_budget": budget(rec).to_dict(),
            "all_shown_budget": budget([a.entry for a in self.assessments]).to_dict(),
        }


def _text_search(catalog: Catalog, query: str) -> list[tuple[float, Entry]]:
    """TF-IDF-style ranking over name (weighted) and description for free-text queries."""
    q_terms = _terms(query) or {query.lower()}
    entries = catalog.canonical
    df: dict[str, int] = {}
    profiles = []
    for e in entries:
        name_terms = _terms(e.name.replace("-", " "))
        desc_terms = _terms(e.description)
        profiles.append((e, name_terms, desc_terms))
        for t in q_terms & (name_terms | desc_terms):
            df[t] = df.get(t, 0) + 1
    n = len(entries) or 1
    scored = []
    for e, name_terms, desc_terms in profiles:
        s = sum(math.log(1 + n / df[t]) * (3 if t in name_terms else 1) for t in q_terms if t in name_terms or t in desc_terms)
        matched = sum(1 for t in q_terms if t in name_terms or t in desc_terms)
        if s and matched >= max(1, math.ceil(len(q_terms) / 2)):
            scored.append((s, e))
    return sorted(scored, key=lambda x: -x[0])


def find(catalog: Catalog, query: str) -> tuple[Technology | None, list[Entry]]:
    tech = resolve_technology(query)
    if tech:
        return tech, [e for e in catalog.canonical if tech.id in e.technologies]
    domain = query.strip().lower()
    if domain in DOMAINS:
        return None, [e for e in catalog.canonical if domain in (e.domain, e.secondary_domain)]
    return None, [e for _, e in _text_search(catalog, query)]


def compare(catalog: Catalog, query: str, limit: int = 25, include_blocked: bool = True,
            today: dt.date | None = None, ids: list[str] | None = None) -> Comparison:
    """Build the full comparison for a technology, a domain, a free-text query, or explicit skill ids."""
    today = today or dt.date.today()
    if ids:
        tech, matches = None, [e for i in ids if (e := catalog.get(i))]
    else:
        tech, matches = find(catalog, query)
    if not include_blocked:
        matches = [e for e in matches if e.security.verdict != "block"]

    mirror_counts: dict[str, int] = {}
    for e in catalog.entries:
        if e.duplicate_of:
            mirror_counts[e.duplicate_of] = mirror_counts.get(e.duplicate_of, 0) + 1

    def rank_key(e: Entry):
        return (relevance(e, tech) if tech else 1, quality(e).total, -e.tokens.on_trigger)

    if tech or ids is None:
        ranked = sorted(matches, key=rank_key, reverse=True) if tech or query.strip().lower() in DOMAINS else matches
    else:
        ranked = matches
    shown = ranked[:limit]

    ignore = set()
    if tech:
        ignore = {w for n in (tech.label, tech.id, *tech.aliases) for w in _terms(n)} | set(tech.id.split("-"))
    pairs = overlaps(shown, ignore=ignore)
    peer_map: dict[str, list[tuple[str, float]]] = {}
    names = {e.id: e.name for e in shown}
    for o in pairs:
        peer_map.setdefault(o.a, []).append((names[o.b], o.similarity))
        peer_map.setdefault(o.b, []).append((names[o.a], o.similarity))

    assessments = [assess(e, tech, peer_map.get(e.id, []), today, mirror_counts.get(e.id, 0)) for e in shown]
    recommended = recommend(assessments, pairs)
    domain_counts: dict[str, int] = {}
    for e in matches:
        domain_counts[e.domain] = domain_counts.get(e.domain, 0) + 1
    return Comparison(query, tech, assessments, pairs, recommended, len(matches), domain_counts, collections(matches))


def recommend(assessments: list[Assessment], pairs: list[Overlap], size: int = RECOMMENDED_SET_SIZE) -> list[str]:
    """Greedy starter set: best quality first, no blocked skills, no two skills that compete."""
    conflict = {(o.a, o.b) for o in pairs} | {(o.b, o.a) for o in pairs}
    chosen: list[str] = []
    candidates = sorted(assessments, key=lambda a: (a.relevance, a.quality.total), reverse=True)
    for a in candidates:
        if a.entry.security.verdict == "block" or a.entry.tokens.body < 50:
            continue
        if any((a.entry.id, c) in conflict for c in chosen):
            continue
        chosen.append(a.entry.id)
        if len(chosen) == size:
            break
    return chosen


def technology_counts(catalog: Catalog) -> list[tuple[Technology, int]]:
    counts = {t.id: 0 for t in TECHNOLOGIES}
    for e in catalog.canonical:
        for t in e.technologies:
            counts[t] = counts.get(t, 0) + 1
    return sorted(((t, counts[t.id]) for t in TECHNOLOGIES), key=lambda x: -x[1])
