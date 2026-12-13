"""`skillguard catalog ...` subcommands.

    skillguard catalog technologies [--domain DOMAIN] [--json]
    skillguard catalog show QUERY [--format text|json|html] [-o FILE] [--limit N] [--no-blocked]
    skillguard catalog compare ID [ID ...] [--format ...]
    skillguard catalog stats
    skillguard catalog site -o DIR
    skillguard catalog index SOURCES.json --repos DIR -o catalog.json.gz
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from .compare import compare, technology_counts
from .indexer import build_catalog, load_sources
from .models import Catalog
from .render import build_site, to_html, to_json, to_text
from .taxonomy import DOMAINS


def _load(args) -> Catalog:
    try:
        return Catalog.load(args.catalog)
    except FileNotFoundError:
        sys.exit("No catalog found. Build one with `skillguard catalog index`, or pass --catalog PATH.")


def _emit(cmp, catalog, args) -> int:
    if args.format == "json":
        text = to_json(cmp)
    elif args.format == "html":
        text = to_html(cmp, catalog)
    else:
        text = to_text(cmp, detailed=not args.brief)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(text)
    return 0 if cmp.assessments else 1


def cmd_show(args) -> int:
    catalog = _load(args)
    query = " ".join(args.query)
    return _emit(compare(catalog, query, limit=args.limit, include_blocked=not args.no_blocked), catalog, args)


def cmd_compare(args) -> int:
    catalog = _load(args)
    missing = [i for i in args.ids if not catalog.get(i)]
    if missing:
        sys.exit("Unknown skill id(s): " + ", ".join(missing) + ". Ids look like owner/repo/path; see `catalog show --format json`.")
    return _emit(compare(catalog, "selected skills", ids=args.ids, limit=len(args.ids)), catalog, args)


def cmd_technologies(args) -> int:
    rows = [(t, n) for t, n in technology_counts(_load(args)) if n and (not args.domain or t.domain == args.domain)]
    if args.json:
        print(json.dumps([{"id": t.id, "label": t.label, "domain": t.domain, "skills": n} for t, n in rows], indent=2))
        return 0
    for domain, label in DOMAINS.items():
        items = [(t, n) for t, n in rows if t.domain == domain]
        if items:
            print(f"\n{label}")
            print("  " + ", ".join(f"{t.id} ({n})" for t, n in items))
    return 0


def cmd_stats(args) -> int:
    catalog = _load(args)
    canon = catalog.canonical
    verdicts = Counter(e.security.verdict for e in canon)
    domains = Counter(e.domain for e in canon)
    print(f"Catalog built {catalog.generated}: {len(catalog.entries):,} skills from {len(catalog.sources)} repositories, "
          f"{len(canon):,} unique after folding {len(catalog.entries) - len(canon):,} mirrored copies.")
    print("Security verdicts: " + ", ".join(f"{k} {v:,} ({v / len(canon):.0%})" for k, v in verdicts.most_common()))
    print("Domains:")
    for d, n in domains.most_common():
        print(f"  {DOMAINS.get(d, d):40} {n:>6,}")
    return 0


def cmd_site(args) -> int:
    pages = build_site(_load(args), args.output, min_skills=args.min_skills, limit=args.limit)
    print(f"Wrote {pages} pages to {args.output}")
    return 0


def cmd_index(args) -> int:
    catalog = build_catalog(load_sources(args.sources), args.repos, progress=lambda m: print(m, file=sys.stderr))
    catalog.save(args.output)
    print(f"Indexed {len(catalog.entries):,} skills ({len(catalog.canonical):,} unique) into {args.output}")
    return 0


def register(sub) -> None:
    cat = sub.add_parser("catalog", help="Browse and compare public skills by technology.")
    cat.add_argument("--catalog", help="Catalog file (default: the one bundled with SkillGuard).")
    csub = cat.add_subparsers(dest="catalog_command", required=True)

    def output_opts(p):
        p.add_argument("--format", choices=["text", "json", "html"], default="text")
        p.add_argument("-o", "--output", help="Write to a file instead of stdout.")
        p.add_argument("--brief", action="store_true", help="Text format: table only, no pros and cons.")

    show = csub.add_parser("show", help="Compare every skill for a technology, domain or free-text query.")
    show.add_argument("query", nargs="+", help='A technology ("godot", "k8s"), a domain id, or any words.')
    show.add_argument("--limit", type=int, default=15)
    show.add_argument("--no-blocked", action="store_true", help="Leave out skills the security scan blocks.")
    output_opts(show)
    show.set_defaults(func=cmd_show)

    cmp = csub.add_parser("compare", help="Compare specific skills by catalog id.")
    cmp.add_argument("ids", nargs="+")
    output_opts(cmp)
    cmp.set_defaults(func=cmd_compare)

    tech = csub.add_parser("technologies", help="List technologies that have skills, grouped by domain.")
    tech.add_argument("--domain", choices=list(DOMAINS))
    tech.add_argument("--json", action="store_true")
    tech.set_defaults(func=cmd_technologies)

    stats = csub.add_parser("stats", help="Summary of the catalog.")
    stats.set_defaults(func=cmd_stats)

    site = csub.add_parser("site", help="Build a static website with one comparison page per technology.")
    site.add_argument("-o", "--output", default="site")
    site.add_argument("--min-skills", type=int, default=1)
    site.add_argument("--limit", type=int, default=25)
    site.set_defaults(func=cmd_site)

    index = csub.add_parser("index", help="Build a catalog from locally cloned skill repositories.")
    index.add_argument("sources", help="sources.json listing repositories and publisher types.")
    index.add_argument("--repos", required=True, help="Folder holding clones named owner__repo.")
    index.add_argument("-o", "--output", default="catalog.json.gz")
    index.set_defaults(func=cmd_index)
