"""Beginner-facing parts of the static catalog site.

``render.build_site`` writes one comparison page per technology. This module
adds what a newcomer needs around those pages:

* a navigation bar shared by every page,
* overview charts for the home page (skills per field, security results,
  token cost distribution),
* ``guide.html``: what a skill is, how it spends tokens, how to choose and
  install one, and a glossary,
* ``tokens.html``: token consumption explained with charts, including the
  measured with/without-skill runs from ``data/uplift.json``,
* ``compare.html`` plus ``skills.json``: pick up to four skills from the
  whole catalog and compare them side by side in the browser,
* ``results.html``: how well the scanner works (benchmark scores per release,
  per attack type, with and without the AI reviewer) and which skills
  measurably help, from ``data/results.json`` and ``data/uplift.json``.

Functions here return HTML fragments; ``render`` wraps them in the page shell.
All charts are plain HTML and CSS bars, so the site has no JavaScript
dependencies and works offline.
"""

from __future__ import annotations

import html
import json
import statistics
from collections import Counter
from pathlib import Path

from .compare import LISTING_BUDGET, compare, quality, uplift_results
from .models import Catalog, Entry
from .taxonomy import DOMAINS, TECH_BY_ID

MAX_COMPARE = 4
VERDICT_TEXT = {
    "pass": "No problems found by the security scan.",
    "review": "Something worth a look before installing, for example broad tool access or network calls.",
    "block": "Patterns linked to malicious skills, such as hidden instructions or data exfiltration. Avoid.",
}
TOKEN_BUCKETS = [(0, 500), (500, 1000), (1000, 2000), (2000, 5000), (5000, 10000), (10000, None)]

SITE_CSS = """
.nav{display:flex;gap:4px;align-items:center;flex-wrap:wrap;margin:-8px 0 24px;padding-bottom:12px;border-bottom:1px solid var(--grid)}
.nav .brand{font-weight:700;margin-right:12px;color:var(--ink)}
.nav a.item{padding:6px 12px;border-radius:999px;color:var(--ink-2);font-size:13px}
.nav a.item:hover{background:var(--chip);text-decoration:none;color:var(--ink)}
.nav a.item.on{background:var(--chip);color:var(--ink);font-weight:600}
.hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:20px}
.hero .card{display:flex;flex-direction:column;gap:6px}.hero .n{font-size:12px;color:var(--ink-2);font-weight:600;
text-transform:uppercase;letter-spacing:.04em}.hero h3{margin:0;font-size:16px}.hero p{margin:0;color:var(--ink-2);font-size:13px}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px}
.charts .card h3,.chart-title{margin:0 0 4px;font-size:15px}.charts .card p.sub{margin:0 0 12px;font-size:12px}
.hbar{display:grid;grid-template-columns:minmax(110px,190px) 1fr auto;gap:4px 10px;align-items:center;font-size:12px}
.hbar .lab{color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hbar .track{height:14px;position:relative}.hbar .track i{position:absolute;left:0;top:0;bottom:0;border-radius:0 4px 4px 0;
min-width:2px}.hbar .val{color:var(--ink-2);font-variant-numeric:tabular-nums;text-align:right;min-width:48px}
.hbar.two .track{height:9px}.hbar .gap{height:6px;grid-column:1/-1}
.split{display:flex;height:22px;gap:2px;margin:8px 0}.split i{display:block;height:100%}
.split i:first-child{border-radius:4px 0 0 4px}.split i:last-child{border-radius:0 4px 4px 0}
.layers{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.layer{border-left:4px solid var(--c)}.layer .v{font-size:22px;font-weight:600}.layer p{margin:4px 0 0;font-size:13px;color:var(--ink-2)}
.prose{max-width:760px}.prose p,.prose li{font-size:15px;line-height:1.6}.prose h2{margin-top:36px}
.prose code,.note code,footer code{background:var(--chip);padding:1px 6px;border-radius:4px;font-size:13px}
pre{background:var(--chip);padding:12px 14px;border-radius:8px;overflow:auto;font-size:13px}
.steps{counter-reset:s;list-style:none;padding:0}.steps li{counter-increment:s;position:relative;padding:4px 0 10px 40px}
.steps li::before{content:counter(s);position:absolute;left:0;top:2px;width:26px;height:26px;border-radius:50%;
background:var(--s1);color:#fff;font-weight:700;font-size:13px;display:flex;align-items:center;justify-content:center}
dl.gloss dt{font-weight:600;margin-top:12px}dl.gloss dd{margin:2px 0 0;color:var(--ink-2)}
.callout{background:var(--surface);border:1px solid var(--border);border-left:4px solid var(--s1);border-radius:8px;padding:14px 16px;margin:16px 0}
.btn{display:inline-block;font:inherit;font-size:13px;padding:7px 14px;border-radius:8px;border:1px solid var(--border);
background:var(--surface);color:var(--ink);cursor:pointer}.btn:hover{background:var(--chip);text-decoration:none}
.btn.primary{background:var(--s1);border-color:var(--s1);color:#fff}.btn.primary:hover{filter:brightness(1.08);background:var(--s1)}
.btn:disabled{opacity:.45;cursor:default}
.cmpbar{position:fixed;right:20px;bottom:20px;z-index:8;display:none;box-shadow:0 4px 18px rgba(0,0,0,.18)}
td.pick{width:28px}td.pick input{width:16px;height:16px;cursor:pointer}
.results{margin-top:8px;max-height:340px;overflow:auto}.results .r{display:flex;gap:12px;align-items:center;padding:8px 10px;
border-bottom:1px solid var(--grid)}.results .r:last-child{border-bottom:0}.results .r .t{flex:1;min-width:0}
.results .r .t div{color:var(--ink-2);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.presets{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
table.cmp th{cursor:default;vertical-align:bottom;white-space:normal;font-size:13px;color:var(--ink)}
table.cmp td{vertical-align:top}table.cmp td.metric{color:var(--ink-2);font-size:13px;white-space:nowrap;width:150px}
table.cmp .mbar{height:8px;border-radius:0 4px 4px 0;background:var(--s1);margin-top:5px;min-width:2px}
table.cmp .best{font-weight:600}table.cmp .best::after{content:" ★";color:var(--s1);font-size:11px}
.warnbox{border-left-color:var(--crit)}.okbox{border-left-color:var(--good)}
.budget{height:14px;background:var(--grid);border-radius:4px;overflow:hidden;margin:8px 0 4px}
.budget i{display:block;height:100%;background:var(--s1)}.budget.over i{background:var(--crit)}
.inshort{margin-top:20px}.inshort p{margin:4px 0}
"""

SITE_JS = """
(function(){const boxes=document.querySelectorAll('td.pick input');if(!boxes.length)return;
const bar=document.querySelector('.cmpbar');const go=()=>{const ids=[...boxes].filter(b=>b.checked).map(b=>b.value);
bar.style.display=ids.length?'inline-block':'none';bar.textContent=ids.length<2?'Pick one more skill to compare':
'Compare '+ids.length+' selected skills →';bar.href=ids.length<2?'#':bar.dataset.base+'?ids='+ids.map(encodeURIComponent).join(',');
boxes.forEach(b=>b.disabled=!b.checked&&ids.length>=%d)};boxes.forEach(b=>b.addEventListener('change',go));})();
""" % MAX_COMPARE


def _e(text) -> str:
    return html.escape(str(text), quote=True)


def _fmt(n: float) -> str:
    return f"{n / 1000:.1f}k" if n >= 10_000 else f"{n:,.0f}"


# --------------------------------------------------------------------- shared pieces

NAV_ITEMS = [("index.html", "Browse"), ("guide.html", "Start here"), ("compare.html", "Compare skills"),
             ("tokens.html", "Token costs"), ("results.html", "Results")]
MODEL_NAMES = {"claude-opus-5-5": "Claude Opus 5.5"}
RESULTS_FILE = Path(__file__).parent / "data" / "results.json"
REPO_URL = "https://github.com/abdullahayyad/skillguard"


def nav(root: str, current: str = "") -> str:
    links = "".join(f'<a class="item{" on" if href == current else ""}" href="{root}{href}">{label}</a>'
                    for href, label in NAV_ITEMS)
    return f'<nav class="nav"><a class="brand" href="{root}index.html">SkillGuard catalog</a>{links}</nav>'


def hbar_chart(rows: list[tuple[str, float, str]], color: str = "--s1", fmt=_fmt, href: list[str] | None = None) -> str:
    """Horizontal bars: (label, value, tooltip). One series, value labels in text ink."""
    top = max([v for _, v, _ in rows] + [1])
    out = []
    for i, (label, value, tip) in enumerate(rows):
        lab = f'<a href="{_e(href[i])}">{_e(label)}</a>' if href and href[i] else _e(label)
        out.append(f'<div class="lab" title="{_e(label)}">{lab}</div><div class="track" data-tip="{_e(tip)}">'
                   f'<i style="width:{100 * value / top:.1f}%;background:var({color})"></i></div>'
                   f'<div class="val">{fmt(value)}</div>')
    return f'<div class="hbar">{"".join(out)}</div>'


def paired_chart(rows: list[tuple[str, float, float, str, str]], fmt=_fmt,
                 names: tuple[str, str] = ("Without the skill", "With the skill")) -> str:
    """Two bars per row on one shared scale: (label, a, b, tip_a, tip_b)."""
    top = max([max(a, b) for _, a, b, _, _ in rows] + [1e-9])
    out = []
    for label, a, b, ta, tb in rows:
        out.append(f'<div class="lab" title="{_e(label)}">{_e(label)}</div><div class="track" data-tip="{_e(ta)}">'
                   f'<i style="width:{100 * a / top:.1f}%;background:var(--s2)"></i></div><div class="val">{fmt(a)}</div>'
                   f'<div class="lab"></div><div class="track" data-tip="{_e(tb)}"><i style="width:{100 * b / top:.1f}%;'
                   f'background:var(--s1)"></i></div><div class="val">{fmt(b)}</div><div class="gap"></div>')
    legend = (f'<div class="legend"><span style="--c:var(--s2)">{_e(names[0])}</span>'
              f'<span style="--c:var(--s1)">{_e(names[1])}</span></div>')
    return f'{legend}<div class="hbar two">{"".join(out)}</div>'


def verdict_split(entries: list[Entry]) -> str:
    counts = Counter(e.security.verdict for e in entries)
    total = max(len(entries), 1)
    parts = [("pass", "--good", "✓ Pass"), ("review", "--warn", "! Review"), ("block", "--crit", "✕ Block")]
    bars = "".join(f'<i style="width:{100 * counts[v] / total:.2f}%;background:var({c})" '
                   f'data-tip="{label}: {counts[v]:,} skills ({counts[v] / total:.1%}). {VERDICT_TEXT[v]}"></i>'
                   for v, c, label in parts if counts[v])
    legend = "".join(f'<span style="--c:var({c})">{label} {counts[v]:,} ({counts[v] / total:.0%})</span>'
                     for v, c, label in parts)
    return f'<div class="split">{bars}</div><div class="legend" style="flex-wrap:wrap">{legend}</div>'


def _bucket_label(lo: int, hi: int | None) -> str:
    return f"over {lo:,}" if hi is None else f"{lo:,} to {hi:,}"


def token_histogram(entries: list[Entry]) -> str:
    counts = Counter()
    for e in entries:
        v = e.tokens.on_trigger
        for lo, hi in TOKEN_BUCKETS:
            if v >= lo and (hi is None or v < hi):
                counts[(lo, hi)] += 1
                break
    rows = [(f"{_bucket_label(lo, hi)} tokens", counts[(lo, hi)],
             f"{counts[(lo, hi)]:,} skills load {_bucket_label(lo, hi)} tokens when they trigger")
            for lo, hi in TOKEN_BUCKETS]
    return hbar_chart(rows, fmt=lambda n: f"{n:,.0f}")


def _medians(entries: list[Entry]) -> dict[str, float]:
    if not entries:
        return {"listing": 0, "body": 0, "on_trigger": 0}
    return {"listing": statistics.median(e.tokens.metadata for e in entries),
            "body": statistics.median(e.tokens.body for e in entries),
            "on_trigger": statistics.median(e.tokens.on_trigger for e in entries)}


# --------------------------------------------------------------------- home page

def home_intro(catalog: Catalog) -> str:
    """Beginner banner and overview charts placed above the technology list."""
    canon = catalog.canonical
    med = _medians(canon)
    fits = int(LISTING_BUDGET // max(med["listing"], 1))
    steps = (
        '<div class="hero">'
        '<div class="card"><div class="n">New here?</div><h3>What is a skill?</h3><p>A folder of instructions '
        '(and sometimes scripts) that teaches an AI agent such as Claude how to do one job well. '
        '<a href="guide.html">Read the 5-minute guide</a>.</p></div>'
        '<div class="card"><div class="n">Step 1</div><h3>Find skills for your tool</h3><p>Search below for the '
        'technology you use, for example Excel, Figma or Python, and open its page.</p></div>'
        '<div class="card"><div class="n">Step 2</div><h3>Compare before you install</h3><p>Check the security '
        'verdict, the quality score and what each skill costs in tokens. <a href="compare.html">Compare any '
        'skills side by side</a>.</p></div>'
        f'<div class="card"><div class="n">Step 3</div><h3>Install two or three, not twenty</h3><p>Every installed '
        f'skill costs tokens on every turn. A typical one costs about {med["listing"]:.0f} tokens just to be listed. '
        f'<a href="tokens.html">See how token costs work</a>.</p></div></div>')

    by_domain = Counter(e.domain for e in canon)
    rows = [(DOMAINS.get(d, "Unclassified"), n, f"{n:,} skills in {DOMAINS.get(d, 'Unclassified')}")
            for d, n in by_domain.most_common()]
    charts = (
        '<h2>The catalog at a glance</h2><div class="charts">'
        f'<div class="card"><h3>Skills per field</h3><p class="sub">How many unique skills exist in each field. '
        f'Hover a bar for the exact number.</p>{hbar_chart(rows, fmt=lambda n: f"{n:,.0f}")}</div>'
        '<div class="card"><h3>Security scan results</h3><p class="sub">Every skill is scanned for hidden '
        'instructions, data theft and risky commands before it is listed.</p>'
        f'{verdict_split(canon)}<p class="sub" style="margin-top:16px">'
        '<b>Pass</b>: nothing found. <b>Review</b>: read it before you install. <b>Block</b>: do not install.</p>'
        '<h3 style="margin-top:20px">Token cost when a skill is used</h3><p class="sub">Tokens a skill adds to the '
        f'conversation each time it triggers. Half of all skills cost under {med["on_trigger"]:,.0f} tokens.</p>'
        f'{token_histogram(canon)}<p class="sub" style="margin-top:12px">The listing budget of about '
        f'{LISTING_BUDGET:,} tokens fits roughly {fits} typical skills before descriptions start being cut.</p>'
        '</div></div>')
    return steps + charts


# --------------------------------------------------------------------- technology pages

def tech_summary(cmp, root: str = "../") -> str:
    """Plain-language summary at the top of a technology page."""
    if not cmp.assessments:
        return ""
    shown = [a.entry for a in cmp.assessments]
    rec = cmp.recommended_entries
    blocked = sum(1 for e in shown if e.security.verdict == "block")
    lines = []
    if rec:
        names = ", ".join(f"<b>{_e(e.name)}</b>" for e in rec)
        listing = sum(e.tokens.metadata for e in rec)
        trig = sum(e.tokens.on_trigger for e in rec)
        lines.append(f"<p>If you are new, start with {names}. Together they add about <b>{listing:,} tokens</b> to "
                     f"every turn just by being installed, and up to <b>{trig:,} tokens</b> when all of them are used.</p>")
    if blocked:
        lines.append(f"<p>{blocked} of the skills below {'was' if blocked == 1 else 'were'} <b>blocked</b> by the "
                     f"security scan. Do not install {'it' if blocked == 1 else 'them'}.</p>")
    if cmp.overlaps:
        lines.append(f"<p>{len(cmp.overlaps)} pair{'s' if len(cmp.overlaps) > 1 else ''} of skills compete for the "
                     f"same requests. Installing both skills of a pair makes it hard to predict which one runs.</p>")
    lines.append('<p class="sub">Tick the boxes in the table to compare any skills side by side.</p>')
    button = ""
    if len(rec) >= 2:
        ids = ",".join(_e(e.id) for e in rec)
        button = f'<a class="btn primary" href="{root}compare.html?ids={ids}">Compare the suggested set side by side</a>'
    return f'<div class="card callout inshort"><h2 style="margin:0 0 6px">In short</h2>{"".join(lines)}{button}</div>'


def compare_float(root: str = "../") -> str:
    return f'<a class="btn primary cmpbar" data-base="{root}compare.html" href="#">Compare</a>'


# --------------------------------------------------------------------- guide

def guide_body(catalog: Catalog) -> str:
    canon = catalog.canonical
    med = _medians(canon)
    return (
        '<div class="prose"><h1>Start here: agent skills in five minutes</h1>'
        '<p class="sub">No prior knowledge needed. This page explains what skills are, what they cost and how to '
        'pick safe ones.</p>'
        '<h2>What is a skill?</h2>'
        '<p>A skill is a folder with a <code>SKILL.md</code> file inside. The file starts with a short name and '
        'description, followed by instructions written for an AI agent. Some skills also include scripts, templates '
        'or reference documents. When you ask the agent for something that matches the description, it reads the '
        'instructions and follows them, much like a colleague opening a checklist before a task.</p>'
        '<p>Skills work in Claude (the apps and Claude Code) and in other agents that adopted the same '
        '<code>SKILL.md</code> format.</p>'
        '<h2>How a skill spends tokens</h2>'
        '<p>Tokens are the units an AI model reads and is billed for. About four characters of English make one '
        'token. Skills are loaded in three layers, so you only pay for the parts you use:</p>'
        '</div><div class="layers">'
        f'<div class="card layer" style="--c:var(--s1)"><div class="sub">1. Listing, on every turn</div>'
        f'<div class="v">~{med["listing"]:.0f} tokens</div><p>The name and description sit in the context all the '
        f'time, so the agent knows the skill exists. You pay this for every installed skill, even unused ones.</p></div>'
        f'<div class="card layer" style="--c:var(--s2)"><div class="sub">2. Body, when triggered</div>'
        f'<div class="v">~{med["body"]:,.0f} tokens</div><p>The instructions load only when your request matches '
        f'the skill.</p></div>'
        '<div class="card layer" style="--c:var(--s3)"><div class="sub">3. Extra files, only if opened</div>'
        '<div class="v">0 to many</div><p>Reference documents load only if the agent decides to read them. '
        'Scripts run without their code entering the conversation.</p></div></div>'
        '<p class="sub">Typical values are the medians of the catalog. <a href="tokens.html">See the full token '
        'breakdown</a>.</p>'
        '<div class="prose"><h2>How to choose a skill</h2><ol class="steps">'
        '<li><b>Search for your tool or task</b> on the <a href="index.html">catalog home page</a>.</li>'
        '<li><b>Check the security badge.</b> Prefer <span class="badge pass"><span class="ic">✓</span>pass</span>. '
        'Read a <span class="badge review"><span class="ic">!</span>review</span> skill before installing. Never '
        'install a <span class="badge block"><span class="ic">✕</span>block</span> skill.</li>'
        '<li><b>Prefer a high quality score.</b> It rewards a clean scan, a clear description, a reasonable size, '
        'a known publisher and good packaging.</li>'
        '<li><b>Look at the token cost.</b> Two skills that do the same job can differ tenfold in size.</li>'
        '<li><b>Avoid competing pairs.</b> If two installed skills describe the same job, the agent may pick the '
        'wrong one. Keep one.</li>'
        '<li><b>Install two or three focused skills</b> for a task. Research on agent skills found that a few '
        'focused skills help most, and many skills help much less.</li></ol>'
        '<h2>Reading the badges</h2><dl class="gloss">'
        f'<dt><span class="badge pass"><span class="ic">✓</span>pass</span></dt><dd>{VERDICT_TEXT["pass"]}</dd>'
        f'<dt><span class="badge review"><span class="ic">!</span>review</span></dt><dd>{VERDICT_TEXT["review"]}</dd>'
        f'<dt><span class="badge block"><span class="ic">✕</span>block</span></dt><dd>{VERDICT_TEXT["block"]}</dd>'
        '</dl><p>A pass is not a guarantee: the scan looks for known bad patterns, and a new trick can slip through. '
        'Prefer skills from publishers you trust.</p>'
        '<h2>Installing a skill</h2>'
        '<p><b>Claude Code.</b> Copy the skill folder into <code>~/.claude/skills/</code> (for all your projects) or '
        '<code>.claude/skills/</code> inside a project. Many collections are also published as plugins:</p>'
        '<pre>/plugin marketplace add &lt;owner&gt;/&lt;repo&gt;\n/plugin install &lt;plugin-name&gt;</pre>'
        '<p><b>Claude apps.</b> Zip the skill folder and upload it in the Skills section of the settings.</p>'
        '<p><b>Scan it first.</b> SkillGuard runs on your own machine:</p>'
        '<pre>pip install skillguard-scanner\nskillguard scan path/to/skill-folder</pre>'
        '<h2>Glossary</h2><dl class="gloss">'
        '<dt>Token</dt><dd>The unit a model reads and is billed for, about four characters of English.</dd>'
        f'<dt>Listing budget</dt><dd>The space reserved for the names and descriptions of installed skills, about '
        f'{LISTING_BUDGET:,} tokens (1% of a 200,000-token context window). Past it, descriptions get shortened and '
        f'skills trigger less reliably.</dd>'
        '<dt>Trigger</dt><dd>The moment the agent decides your request matches a skill and loads its instructions.</dd>'
        '<dt>Quality score</dt><dd>0 to 100: security 35, description 20, size 15, publisher 15, packaging 15. '
        'Hover any score on a technology page for its breakdown.</dd>'
        '<dt>Uplift</dt><dd>How many points of a task checklist a model passes with the skill minus without it, '
        'measured by running real tasks both ways.</dd>'
        '<dt>Competing pair</dt><dd>Two skills whose descriptions overlap by 30% or more of their key words.</dd>'
        '<dt>Official, vendor, community</dt><dd>Official skills come from an agent platform owner, vendor skills from '
        'the maker of the technology, community skills from anyone else.</dd>'
        '<dt>Mirror</dt><dd>A copy of the same skill published in another repository. The catalog shows one.</dd>'
        '</dl></div>')


# --------------------------------------------------------------------- token page

def tokens_body(catalog: Catalog) -> str:
    canon = catalog.canonical
    med = _medians(canon)
    fits = int(LISTING_BUDGET // max(med["listing"], 1))

    by_domain: dict[str, list[Entry]] = {}
    for e in canon:
        by_domain.setdefault(e.domain, []).append(e)
    dom_rows = sorted(((DOMAINS.get(d, "Unclassified"), statistics.median(x.tokens.on_trigger for x in es), len(es))
                       for d, es in by_domain.items() if len(es) >= 10), key=lambda r: -r[1])
    dom_chart = hbar_chart([(label, m, f"{label}: half of its {n:,} skills cost under {m:,.0f} tokens when used")
                            for label, m, n in dom_rows])

    heavy = sorted(canon, key=lambda e: -e.tokens.on_trigger)[:12]
    heavy_chart = hbar_chart([(f"{e.name} ({e.repo.split('/')[0]})", e.tokens.on_trigger,
                               f"{e.name}: listing {e.tokens.metadata:,}, body {e.tokens.body:,}, references "
                               f"{e.tokens.references:,} tokens") for e in heavy], color="--s2",
                             href=[e.url for e in heavy])
    long_list = sorted(canon, key=lambda e: -e.tokens.metadata)[:12]
    long_chart = hbar_chart([(f"{e.name} ({e.repo.split('/')[0]})", e.tokens.metadata,
                              f"{e.name}: {e.tokens.metadata:,} tokens on every turn while installed")
                             for e in long_list], href=[e.url for e in long_list])

    lean = sorted((e for e in canon if e.security.verdict == "pass" and quality(e).total >= 80 and e.tokens.body >= 200),
                  key=lambda e: e.tokens.on_trigger)[:10]
    lean_rows = "".join(
        f'<tr><td><a href="{_e(e.url)}">{_e(e.name)}</a><div class="sub" style="font-size:12px">{_e(e.repo)}</div></td>'
        f'<td>{_e(DOMAINS.get(e.domain, "Unclassified"))}</td><td class="num">{quality(e).total}</td>'
        f'<td class="num">{e.tokens.metadata:,}</td><td class="num">{e.tokens.on_trigger:,}</td></tr>' for e in lean)

    up = uplift_results()
    names = {e.id: e for e in catalog.entries}
    measured = [(names[i], u) for i, u in up.items() if i in names]
    uplift_html = ""
    if measured:
        measured.sort(key=lambda x: -x[1]["uplift"])
        label = lambda e: f"{e.name} ({e.repo.split('/')[0]})"
        pass_chart = paired_chart(
            [(label(e), 100 * u["pass_rate_without"], 100 * u["pass_rate_with"],
              f"Without: {100 * u['pass_rate_without']:.0f}% of checks passed",
              f"With: {100 * u['pass_rate_with']:.0f}% of checks passed ({u['verdict']})") for e, u in measured],
            fmt=lambda n: f"{n:.0f}%")
        tok_chart = paired_chart(
            [(label(e), u["tokens_without"], u["tokens_with"],
              f"Without: {u['tokens_without']:,} tokens for {u['tasks']} tasks",
              f"With: {u['tokens_with']:,} tokens ({100 * (u['tokens_with'] / max(u['tokens_without'], 1) - 1):+.0f}%)")
             for e, u in measured])
        rows = "".join(
            f'<tr><td>{_e(label(e))}</td><td>{_e(u["verdict"])}</td><td class="num">{100 * u["uplift"]:+.0f}</td>'
            f'<td class="num">{100 * (u["tokens_with"] / max(u["tokens_without"], 1) - 1):+.0f}%</td>'
            f'<td class="num">{u["tasks"]} x {u["trials"]}</td><td>{_e(u["model"])}, {_e(u["measured"])}</td></tr>'
            for e, u in measured)
        uplift_html = (
            '<h2>Does a skill pay for its tokens?</h2><p class="sub">We ran the same tasks with and without each '
            'skill and graded the results with a fixed checklist. A skill is worth its tokens when the quality gain '
            'is large compared to the extra tokens.</p><div class="charts">'
            f'<div class="card"><h3>Checklist items passed</h3><p class="sub">Higher is better.</p>{pass_chart}</div>'
            f'<div class="card"><h3>Total tokens used</h3><p class="sub">Lower is cheaper. Includes the skill itself '
            f'and the work it caused.</p>{tok_chart}</div></div>'
            '<div class="card" style="overflow:auto;padding:4px 8px;margin-top:12px"><table><thead><tr><th>Skill</th>'
            '<th>Verdict</th><th class="num">Uplift (points)</th><th class="num">Extra tokens</th>'
            '<th class="num">Tasks x runs</th><th>Model, date</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
            '<p class="sub">Small samples: read the verdict, which accounts for the uncertainty, rather than the raw '
            'number. Run your own with <code>skillguard eval</code>.</p>')

    return (
        '<h1>What skills cost in tokens</h1><div class="sub">Tokens are the units a model reads and is billed for. '
        'More tokens mean higher cost, slower answers and less room for your own work.</div>'
        '<h2>Three layers, three prices</h2><div class="layers">'
        f'<div class="card layer" style="--c:var(--s1)"><div class="sub">Listing, every turn</div><div class="v">'
        f'~{med["listing"]:.0f} tokens</div><p>Paid by every installed skill, on every message, even if unused.</p></div>'
        f'<div class="card layer" style="--c:var(--s2)"><div class="sub">Body, when triggered</div><div class="v">'
        f'~{med["body"]:,.0f} tokens</div><p>Paid each time the skill is used.</p></div>'
        '<div class="card layer" style="--c:var(--s3)"><div class="sub">References, only if opened</div>'
        '<div class="v">varies</div><p>Extra documents the agent may read. Scripts run without entering the '
        'conversation.</p></div></div>'
        f'<div class="callout"><b>Rule of thumb.</b> The listing budget is about {LISTING_BUDGET:,} tokens, which '
        f'fits roughly {fits} typical skills. Installing a large collection can push descriptions past that budget, '
        f'and skills then trigger less reliably. Use the <a href="compare.html">compare tool</a> to add up the cost of '
        f'the skills you plan to install.</div>'
        '<div class="charts">'
        f'<div class="card"><h3>Typical cost by field</h3><p class="sub">Median tokens loaded when a skill triggers '
        f'(listing plus body), for fields with at least 10 skills.</p>{dom_chart}</div>'
        f'<div class="card"><h3>The heaviest skills</h3><p class="sub">Tokens loaded each time they trigger. '
        f'Hover for the breakdown.</p>{heavy_chart}<h3 style="margin-top:20px">The longest descriptions</h3>'
        f'<p class="sub">Tokens paid on every turn while installed.</p>{long_chart}</div></div>'
        '<h2>Light and well-rated</h2><p class="sub">Skills that pass the scan, score 80 or more on quality and '
        'load the fewest tokens when used.</p><div class="card" style="overflow:auto;padding:4px 8px"><table>'
        '<thead><tr><th>Skill</th><th>Field</th><th class="num">Quality</th><th class="num">Listing</th>'
        f'<th class="num">On trigger</th></tr></thead><tbody>{lean_rows}</tbody></table></div>'
        f'{uplift_html}')


# --------------------------------------------------------------------- compare tool

SKILL_FIELDS = ["id", "name", "description", "repo", "url", "publisher", "verdict", "security", "quality",
                "listing", "body", "references", "scripts", "license", "updated", "domain", "technologies", "uplift"]


def skills_json(catalog: Catalog) -> str:
    """Compact table of every canonical skill for the in-browser compare tool."""
    up = uplift_results()
    rows = []
    for e in catalog.canonical:
        u = up.get(e.id)
        rows.append([e.id, e.name, e.description, e.repo, e.url, e.publisher_type, e.security.verdict,
                     e.security.score, quality(e).total, e.tokens.metadata, e.tokens.body, e.tokens.references,
                     e.tokens.scripts, e.license or "", e.updated, e.domain,
                     [TECH_BY_ID[t].label for t in e.technologies if t in TECH_BY_ID],
                     None if not u else {"verdict": u["verdict"], "uplift": u["uplift"],
                                         "with": u["pass_rate_with"], "without": u["pass_rate_without"]}])
    payload = {"fields": SKILL_FIELDS, "domains": DOMAINS, "listing_budget": LISTING_BUDGET, "rows": rows}
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def compare_presets(catalog: Catalog, tech_ids: list[str], limit: int = 8) -> list[tuple[str, list[str]]]:
    """Recommended starter sets of the most popular technology in each field, for one-click comparisons."""
    out, fields = [], set()
    for tid in tech_ids:
        tech = TECH_BY_ID[tid]
        if tech.domain in fields:
            continue
        rec = compare(catalog, tid, limit=25).recommended
        if len(rec) >= 2:
            out.append((tech.label, rec))
            fields.add(tech.domain)
        if len(out) >= limit:
            break
    return out


COMPARE_JS = r"""
const STOP=new Set('a an and are as at be by can for from has have how i if in into is it its of on or that the their this to use used uses using when which while with you your skill skills claude user users file files any all also should will'.split(' '));
const MAX=%d,VI={pass:'✓',review:'!',block:'✕'};let DATA=null,BY={},picked=[];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=n=>Number(n).toLocaleString('en-US');
const terms=t=>new Set((t.toLowerCase().match(/[a-z][a-z0-9+#.-]{2,}/g)||[]).map(w=>w.replace(/\.+$/,'')).filter(w=>!STOP.has(w)));
function rec(r){const o={};DATA.fields.forEach((f,i)=>o[f]=r[i]);o.trigger=o.listing+o.body;return o}
function sync(){const u=new URL(location);if(picked.length)u.searchParams.set('ids',picked.join(','));else u.searchParams.delete('ids');
 history.replaceState(null,'',u);render()}
function add(id){if(!BY[id]||picked.includes(id)||picked.length>=MAX)return;picked.push(id);sync();search()}
function drop(id){picked=picked.filter(x=>x!==id);sync();search()}
function search(){const q=document.getElementById('cq').value.toLowerCase().trim(),box=document.getElementById('cres');
 if(q.length<2){box.innerHTML='';box.style.display='none';return}
 const words=q.split(/\s+/),hits=[];for(const id in BY){const s=BY[id],n=s.name.toLowerCase(),h=(n+' '+s.repo+' '+s.description+' '+s.technologies.join(' ')).toLowerCase();
  if(!words.every(w=>h.includes(w)))continue;hits.push([(n===q?100:n.includes(q)?50:0)+s.quality/10,s])}
 hits.sort((a,b)=>b[0]-a[0]);box.style.display=hits.length?'':'none';
 box.innerHTML=hits.slice(0,30).map(([_,s])=>`<div class="r"><div class="t"><b>${esc(s.name)}</b> <span class="badge ${s.verdict}"><span class="ic">${VI[s.verdict]}</span>${s.verdict}</span>
 <div>${esc(s.repo)} · quality ${s.quality} · ${fmt(s.trigger)} tokens when used · ${esc(s.description.slice(0,140))}</div></div>
 <button class="btn" data-add="${esc(s.id)}" ${picked.includes(s.id)||picked.length>=MAX?'disabled':''}>${picked.includes(s.id)?'Added':'Add'}</button></div>`).join('')}
function bestIdx(vals,low){const ok=vals.filter(v=>v!=null);if(ok.length<2||new Set(ok).size<2)return -1;const b=low?Math.min(...ok):Math.max(...ok);
 return vals.filter(v=>v===b).length>1?-1:vals.indexOf(b)}
function row(label,tip,sk,get,show,opts={}){const vals=sk.map(get),num=vals.every(v=>typeof v==='number'||v==null);
 const top=num?Math.max(1,...vals.filter(v=>v!=null)):0,b=opts.best?bestIdx(vals,opts.best==='low'):-1;
 return `<tr><td class="metric" data-tip="${esc(tip)}">${label}</td>`+sk.map((s,i)=>`<td><span class="${i===b?'best':''}">${show(vals[i],s)}</span>`+
 (num&&opts.bar&&vals[i]!=null?`<div class="mbar" style="width:${Math.max(2,100*vals[i]/top)}%%"></div>`:'')+'</td>').join('')+'</tr>'}
function render(){const out=document.getElementById('cout'),sk=picked.map(id=>BY[id]);
 document.getElementById('ccount').textContent=picked.length?`${picked.length} of ${MAX} picked`:'';
 if(sk.length===0){out.innerHTML='<div class="card sub" style="margin-top:16px">Search above and add two to four skills, or start from one of the suggested comparisons.</div>';return}
 const dom=d=>esc(DATA.domains[d]||'Unclassified');
 let t='<div class="card" style="overflow:auto;padding:4px 8px;margin-top:16px"><table class="cmp"><thead><tr><th></th>'+
 sk.map(s=>`<th><a href="${esc(s.url)}">${esc(s.name)}</a><div class="sub" style="font-weight:400;font-size:12px">${esc(s.repo)}</div>
 <button class="btn" style="margin-top:6px;padding:2px 10px" data-drop="${esc(s.id)}">Remove</button></th>`).join('')+'</tr></thead><tbody>';
 t+=row('What it does','The skill description, as the agent sees it',sk,s=>s.description,v=>`<span style="font-size:13px">${esc(v.length>260?v.slice(0,260)+'…':v)}</span>`);
 t+=row('Security','Result of the SkillGuard static scan',sk,s=>s.verdict,(v,s)=>`<span class="badge ${v}"><span class="ic">${VI[v]}</span>${v}</span> <span class="sub">${s.security}/100</span>`);
 t+=row('Quality','0-100: security 35, description 20, size 15, publisher 15, packaging 15',sk,s=>s.quality,v=>v,{bar:1,best:'high'});
 t+=row('Measured uplift','Checklist points gained on real tasks with the skill, where measured',sk,s=>s.uplift?Math.round(100*s.uplift.uplift):null,
  (v,s)=>v==null?'<span class="sub">not measured</span>':`${v>0?'+':''}${v} points <span class="sub">(${esc(s.uplift.verdict)})</span>`,{best:'high'});
 t+=row('Tokens every turn','Listing: name and description, always loaded while installed',sk,s=>s.listing,v=>fmt(v),{bar:1,best:'low'});
 t+=row('Tokens when used','Listing plus the SKILL.md body, loaded each time it triggers',sk,s=>s.trigger,v=>fmt(v),{bar:1,best:'low'});
 t+=row('Extra documents','Reference files, loaded only if the agent opens them',sk,s=>s.references,v=>fmt(v),{bar:1});
 t+=row('Scripts','Scripts run without their code entering the conversation',sk,s=>s.scripts,v=>v);
 t+=row('Publisher','official, vendor (maker of the technology) or community',sk,s=>s.publisher,v=>esc(v));
 t+=row('Field','Primary field in the catalog taxonomy',sk,s=>s.domain,v=>dom(v));
 t+=row('Technologies','Technologies the skill is about',sk,s=>s.technologies.join(', ')||'-',v=>`<span style="font-size:13px">${esc(v)}</span>`);
 t+=row('License','Declared license',sk,s=>s.license||'none',v=>esc(v));
 t+=row('Last updated','Date of the indexed commit',sk,s=>s.updated,v=>esc(v));
 t+='</tbody></table></div>';
 const listing=sk.reduce((a,s)=>a+s.listing,0),trig=sk.reduce((a,s)=>a+s.trigger,0),B=DATA.listing_budget,share=listing/B;
 t+=`<div class="charts" style="margin-top:12px"><div class="card"><h3>If you install all of them</h3>
 <p>Every turn: <b>${fmt(listing)} tokens</b>, ${(100*share).toFixed(1)}%% of the ~${fmt(B)}-token listing budget.</p>
 <div class="budget${share>1?' over':''}" data-tip="${fmt(listing)} of ${fmt(B)} tokens"><i style="width:${Math.min(100,100*share)}%%"></i></div>
 <p class="sub">When all of them are used in one task: up to <b>${fmt(trig)} tokens</b>.</p></div>`;
 let clash=0;const notes=[];const blocked=sk.filter(s=>s.verdict==='block');
 if(blocked.length)notes.push(`<p><b>Do not install</b> ${blocked.map(s=>esc(s.name)).join(', ')}: blocked by the security scan.</p>`);
 for(let i=0;i<sk.length;i++)for(let j=i+1;j<sk.length;j++){const a=terms(sk[i].name.replace(/-/g,' ')+' '+sk[i].description),b=terms(sk[j].name.replace(/-/g,' ')+' '+sk[j].description);
  let n=0;a.forEach(w=>{if(b.has(w))n++});const sim=n/Math.max(1,new Set([...a,...b]).size),same=sk[i].name.toLowerCase()===sk[j].name.toLowerCase();
  if(same||sim>=.3)clash++,notes.push(`<p><b>${esc(sk[i].name)}</b> and <b>${esc(sk[j].name)}</b> compete for the same requests (${same?'same name':Math.round(100*sim)+'%% overlap'}). Keep one.</p>`)}
 const safe=sk.filter(s=>s.verdict!=='block').sort((a,b)=>b.quality-a.quality||a.trigger-b.trigger);
 if(safe.length&&sk.length>1){const s=safe[0];notes.push(`<p><b>Best pick for most people:</b> ${esc(s.name)}, with the highest quality score (${s.quality}) among the skills that are not blocked.</p>`)}
 if(!clash&&!blocked.length)notes.unshift('<p>No conflicts between these skills.</p>');
 t+=`<div class="card callout ${blocked.length||clash?'warnbox':'okbox'}" style="margin:0"><h3>What this means</h3>${notes.join('')}</div></div>`;
 out.innerHTML=t}
document.addEventListener('click',e=>{const a=e.target.closest('[data-add]'),d=e.target.closest('[data-drop]'),p=e.target.closest('[data-preset]');
 if(a)add(a.dataset.add);if(d)drop(d.dataset.drop);if(p){picked=p.dataset.preset.split(',').filter(id=>BY[id]).slice(0,MAX);sync()}});
document.getElementById('cq').addEventListener('input',search);
fetch('skills.json').then(r=>r.json()).then(d=>{DATA=d;d.rows.forEach(r=>{const s=rec(r);BY[s.id]=s});
 const ids=(new URL(location).searchParams.get('ids')||'').split(',').filter(id=>BY[id]);picked=ids.slice(0,MAX);
 document.getElementById('cload').remove();render()}).catch(()=>{document.getElementById('cload').textContent='Could not load the skill data. Open this page from the website, not as a local file.'});
""" % MAX_COMPARE


def compare_body(catalog: Catalog, presets: list[tuple[str, list[str]]]) -> str:
    chips = "".join(f'<button class="btn" data-preset="{_e(",".join(ids))}">{_e(label)}</button>' for label, ids in presets)
    return (
        '<h1>Compare skills side by side</h1><div class="sub">Pick up to four skills from the whole catalog of '
        f'{len(catalog.canonical):,}. You get security, quality, token cost and conflicts in one table, plus a plain '
        'recommendation. The link in the address bar keeps your selection, so you can share it.</div>'
        '<div class="card" style="margin-top:20px"><div class="controls" style="margin:0"><input type="search" id="cq" '
        'placeholder="Search by name, tool or task: pdf, figma, unit tests…" autocomplete="off">'
        '<span class="sub" id="ccount"></span></div><div class="results" id="cres" style="display:none"></div>'
        f'<div class="sub" style="margin-top:12px">Suggested comparisons (the recommended starter set for a '
        f'technology):</div><div class="presets">{chips}</div></div>'
        '<div id="cload" class="sub" style="margin-top:16px">Loading skill data…</div><div id="cout"></div>'
        f'<script>{COMPARE_JS}</script>')


# --------------------------------------------------------------------- results page

def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def results_body(catalog: Catalog) -> str:
    """Benchmark and uplift results in plain language, for readers who want evidence."""
    if not RESULTS_FILE.is_file():
        return "<h1>Results</h1><p>No results file is bundled with this build.</p>"
    res = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    bench, rels, ai = res["benchmark"], res["releases"], res["ai_review"]
    latest = rels[-1]
    best_ai = max(ai["modes"], key=lambda m: m["f1"])
    static_ai = ai["modes"][0]
    canon = catalog.canonical
    blocked = sum(e.security.verdict == "block" for e in canon)
    uplift = uplift_results()
    helps = sum(u["verdict"] == "helps" for u in uplift.values())

    tiles = (
        '<div class="hero">'
        f'<div class="card"><div class="n">Static scanner, v{_e(latest["version"])}</div><h3>{_pct(latest["precision"])} '
        f'of its alarms are right</h3><p>It catches {_pct(latest["recall"])} of {bench["malicious"]:,} held-out malicious '
        f'skills and wrongly flags {_pct(latest["fpr"])} of {bench["benign"]:,} safe ones. No AI, runs in seconds.</p></div>'
        f'<div class="card"><div class="n">With the AI reviewer</div><h3>{_pct(best_ai["recall"])} of prompt injections '
        f'caught</h3><p>Up from {_pct(static_ai["recall"])} with rules alone, at a {_pct(best_ai["fpr"])} false-alarm rate '
        f'({_e(ai["subset"])}).</p></div>'
        f'<div class="card"><div class="n">Does a skill help?</div><h3>{helps} of {len(uplift)} measured skills help'
        f'</h3><p>Each skill ran on the same tasks with and without it; the others made no clear difference.</p></div>'
        f'<div class="card"><div class="n">Public catalog</div><h3>{blocked:,} of {len(canon):,} skills blocked</h3>'
        f'<p>Every listed skill is scanned with the current rules each week.</p></div></div>')

    rel_rows = "".join(
        f'<tr><td>v{_e(r["version"])}</td><td class="num">{_pct(r["precision"])}</td><td class="num">{_pct(r["recall"])}</td>'
        f'<td class="num">{_pct(r["f1"])}</td><td class="num">{_pct(r["fpr"])}</td></tr>' for r in rels)
    fpr_chart = hbar_chart([(f"v{r['version']}", 100 * r["fpr"], f"v{r['version']}: {_pct(r['fpr'])} of safe skills "
                             "wrongly flagged") for r in rels], color="--s2", fmt=lambda n: f"{n:.1f}%")
    releases = (
        '<h2>Release by release</h2><p class="sub">Scored on a held-out split of '
        f'<a href="{_e(bench["url"])}">{_e(bench["name"])}</a> that is never used to tune rules. '
        f'{_e(bench["note"])} Releases with no score change are left out.</p><div class="charts">'
        '<div class="card"><table><thead><tr><th>Version</th><th class="num">Precision</th><th class="num">Recall</th>'
        f'<th class="num">F1</th><th class="num">False alarms</th></tr></thead><tbody>{rel_rows}</tbody></table></div>'
        '<div class="card"><h3>False-alarm rate</h3><p class="sub">Share of safe skills wrongly flagged. Lower is '
        f'better.</p>{fpr_chart}</div></div>')

    code = [b for b in res["by_behavior"] if not b["ai_balanced"] or int(b["id"][1:]) < 10]
    pi = [b for b in res["by_behavior"] if b["ai_balanced"] and int(b["id"][1:]) >= 10]
    code_chart = hbar_chart([(b["name"], 100 * b["static"][0] / b["static"][1],
                              f"{b['name']}: {b['static'][0]} of {b['static'][1]} caught") for b in code],
                            fmt=lambda n: f"{n:.0f}%")
    pi_chart = paired_chart([(b["name"], 100 * b["static"][0] / b["static"][1], 100 * b["ai_balanced"][0] / b["ai_balanced"][1],
                              f"Rules only: {b['static'][0]} of {b['static'][1]}",
                              f"With AI review: {b['ai_balanced'][0]} of {b['ai_balanced'][1]}") for b in pi],
                            fmt=lambda n: f"{n:.0f}%", names=("Rules only", "Rules + AI review (balanced)"))
    behaviors = (
        '<h2>What it catches</h2><div class="charts">'
        '<div class="card"><h3>Attacks in code</h3><p class="sub">Share caught by the static rules, per attack type '
        f'(release v{_e(latest["version"])}).</p>{code_chart}</div>'
        '<div class="card"><h3>Attacks in plain language</h3><p class="sub">Prompt injection reworded to look like '
        'ordinary instructions is where rules struggle and the AI reviewer helps most.</p>'
        f'{pi_chart}</div></div>')

    mode_rows = "".join(
        f'<tr><td>{_e(m["mode"])}</td><td class="num">{_pct(m["precision"])}</td><td class="num">{_pct(m["recall"])}</td>'
        f'<td class="num">{_pct(m["f1"])}</td><td class="num">{_pct(m["fpr"])}</td></tr>' for m in ai["modes"])
    ai_table = (
        '<h2>Rules alone or with AI review</h2><p class="sub">The optional reviewer (<code>skillguard scan --llm</code>) '
        f'asks {_e(MODEL_NAMES.get(ai["model"], ai["model"]))} to read the whole skill and judge its intent. Policies were '
        f'chosen on the dev split and scored once on {_e(ai["subset"])}.</p>'
        '<div class="card"><table><thead><tr><th>Mode</th><th class="num">Precision</th><th class="num">Recall</th>'
        f'<th class="num">F1</th><th class="num">False alarms</th></tr></thead><tbody>{mode_rows}</tbody></table></div>')

    up_rows = []
    for cid, u in sorted(uplift.items(), key=lambda kv: -kv[1]["uplift"]):
        lo, hi = u["uplift_ci95"]
        extra = u.get("tokens_with", 0) - u.get("tokens_without", 0)
        up_rows.append(
            f'<tr><td>{_e(cid.split("/")[-1])}<div class="sub" style="font-size:12px">{_e("/".join(cid.split("/")[:2]))}</div></td>'
            f'<td>{_e(u["verdict"])}</td><td class="num">{100 * u["uplift"]:+.0f}</td>'
            f'<td class="num">{100 * lo:+.0f} to {100 * hi:+.0f}</td><td class="num">{_pct(u["pass_rate_without"])} → '
            f'{_pct(u["pass_rate_with"])}</td><td class="num">{extra / 1000:+.0f}k</td></tr>')
    uplift_html = (
        '<h2>Do skills actually help?</h2><p class="sub">Each skill ran on its own tasks, several times, with and without '
        'the skill installed. A blind judge and code checks graded the output. Uplift is the change in pass rate, in '
        'points, with a 95% confidence interval.</p><div class="card"><table><thead><tr><th>Skill</th><th>Verdict</th>'
        '<th class="num">Uplift</th><th class="num">95% CI</th><th class="num">Pass rate without → with</th>'
        f'<th class="num">Tokens per task</th></tr></thead><tbody>{"".join(up_rows)}</tbody></table></div>'
        '<p class="sub">Skills that carry knowledge the model cannot have (a brand, a house style, a template) help the '
        'most. Generic best-practice skills for well-known tools often add tokens without changing the result.</p>'
    ) if uplift else ""

    limits = (
        '<h2>Limits</h2><ul class="prose">'
        '<li>Static rules read text; they miss attacks that are reworded or split across files. Use the AI reviewer for '
        'skills from unknown authors.</li>'
        '<li>The benchmark is one academic dataset. Real attacks may look different, so a pass is not a guarantee.</li>'
        '<li>Uplift was measured on a few tasks per skill with one model; a skill can still help on tasks not tested.</li>'
        '</ul><div class="callout">How it was built, what failed and what was learned: '
        f'<a href="{REPO_URL}/blob/main/docs/write-up.md">read the write-up</a>. Raw results: '
        f'<a href="{REPO_URL}/tree/main/benchmarks">benchmarks/</a>.</div>')
    return ('<h1>Results</h1><p class="sub">How well SkillGuard finds malicious skills, and which skills are worth '
            f'their tokens.</p>{tiles}{releases}{behaviors}{ai_table}{uplift_html}{limits}')
