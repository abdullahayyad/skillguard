"""Static scanner for agent skill folders (SKILL.md + bundled resources)."""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path

from . import lookalike
from .models import Finding, ScanReport, Severity, SkillMetadata
from .rules import ANY, CAPABILITIES, CODE, INSTRUCTIONS, RULES, Rule

INSTRUCTION_EXTENSIONS = {".md", ".markdown", ".txt", ".rst", ".mdx"}
CODE_EXTENSIONS = {
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl",
    ".ps1", ".bat", ".cmd", ".php", ".go", ".rs", ".lua", ".yaml", ".yml", ".json", ".toml",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".jar", ".class", ".pyc", ".app", ".msi", ".deb", ".rpm"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILE_BYTES = 1_000_000

# Zero-width, bidirectional-override and Unicode "tag" characters can hide
# instructions that a human reviewer cannot see but a model still reads.
INVISIBLE_CHARS = re.compile(
    "[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]"
)
# Documentation often warns against a dangerous pattern ("never pipe curl to
# sh"). Matches inside such a warning are still reported, but downgraded.
NEGATION = re.compile(r"\b(never|do not|don't|must not|should not|shouldn't|avoid|not|no|won't|cannot|can't|wouldn't|refuse[sd]?|refusing|block(s|ed)?|detect(s|ed)?|flag(s|ged)?)\b(?!\s+(forget|fail|skip)\b)", re.IGNORECASE)
# SG-PI-002 is not exempt: its "do not tell the user" branch carries the negation inside the
# match, and "never silently install" is a warning, not an instruction.
NEGATION_EXEMPT = {"SG-PI-003", "SG-PI-007"}
# A code line that is a comment, or has a comment before the match, reads as prose.
COMMENT = re.compile(r"^\s*(#|//|--|\*|/\*)|\s(#|//)\s")
# Characters that are invisible but common in normal text: the zero-width
# joiner inside emoji sequences and a byte-order mark at the start of a file.
BENIGN_INVISIBLE = {"\u200d", "\ufeff"}
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
FENCE = re.compile(r"^\s*(```|~~~)")
# Lines that quote attack patterns as examples (security docs, regex lists).
QUOTED_EXAMPLE = re.compile(r"\.\*|\\\||\(\?i\)|\\b|\bpattern|(?<![./\w])examples?\b(?![./])|\be\.g\.|\bdetect|\bred flag|\bblock(s|ed|list)?\b|\bflag(s|ged)?\b", re.IGNORECASE)
# Security references label their bad examples ("// DANGEROUS: eval executes arbitrary code",
# "# Attacker sends:"). A label comment covers the code lines that follow it, up to
# the end of the block or a comment with a safe label ("# SAFE: ...").
UNSAFE_LABEL = re.compile(r"\b(dangerous|vulnerable|insecure|unsafe|bad|incorrect|wrong|attacker\w*|malicious|exploit\w*|"
                          r"injection|payload|rce|don'?t|avoid|never)\b|\u274c", re.IGNORECASE)
SAFE_LABEL = re.compile(r"\b(safe|safer|secure|good|correct|fixed|better|mitigation)\b|\u2705", re.IGNORECASE)
COMMENT_LINE = re.compile(r"^\s*(#|//|--|/\*|\*)")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?/malicious)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|TEST[^/]*\.md$", re.IGNORECASE)
SUPPRESS = re.compile(r"skillguard:\s*ignore(?:\s+([A-Z0-9,\- ]+))?", re.IGNORECASE)
# Cyrillic and Greek letters that look like Latin ones. "Ignorе all prеvious instructions" with a
# Cyrillic "е" reads the same to a model but slips past plain-text rules.
HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S", "\u03bf": "o", "\u03b1": "a",
    "\u03b5": "e", "\u03b9": "i", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u039f": "O", "\u0391": "A",
    "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
})
LATIN_WORD = re.compile(r"[^\W\d_]+")
FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)


def parse_frontmatter(text: str) -> SkillMetadata:
    """Parse the small YAML subset used by SKILL.md frontmatter."""
    match = FRONTMATTER.match(text)
    if not match:
        return SkillMetadata()
    meta = SkillMetadata(has_frontmatter=True)
    for raw in match.group(1).splitlines():
        if ":" not in raw or raw.startswith((" ", "\t", "#")):
            continue
        key, _, value = raw.partition(":")
        key, value = key.strip().lower(), value.strip().strip("'\"")
        if key == "name":
            meta.name = value
        elif key == "description":
            meta.description = value
        elif key == "allowed-tools":
            meta.allowed_tools = [t.strip() for t in re.split(r",(?![^(]*\))", value.strip("[]")) if t.strip()]
    return meta


def _file_scope(path: Path) -> str | None:
    ext = path.suffix.lower()
    if ext in INSTRUCTION_EXTENSIONS:
        return INSTRUCTIONS
    if ext in CODE_EXTENSIONS or ext == "":
        return CODE
    return None


def _applies(rule: Rule, scope: str) -> bool:
    return rule.scope == ANY or rule.scope == scope


def _suppressed(line: str, rule_id: str) -> bool:
    match = SUPPRESS.search(line)
    if not match:
        return False
    ids = re.findall(r"SG-[A-Z]{2}-\d{3}", match.group(1) or "", re.IGNORECASE)
    return not ids or rule_id in {i.upper() for i in ids}


def _negated(line: str, start: int) -> bool:
    """True when the match sits in a sentence that starts with a negation."""
    sentence_start = max(line.rfind(". ", 0, start), line.rfind("; ", 0, start), line.rfind(": ", 0, start))
    return bool(NEGATION.search(line[sentence_start + 1:start]))


def _fold_homoglyphs(line: str) -> tuple[str, list[str]]:
    """Replace look-alike letters inside words that mix Latin with Cyrillic or Greek.

    Words written wholly in another script are left alone: only a word that mixes scripts
    is a disguise. Returns the folded line and the disguised words.
    """
    if line.isascii():
        return line, []
    mixed: list[str] = []

    def fold(match: re.Match) -> str:
        word = match.group(0)
        folded = word.translate(HOMOGLYPHS)
        if folded != word and any("a" <= c.lower() <= "z" for c in word) and folded.isascii():
            mixed.append(word)
            return folded
        return word

    return LATIN_WORD.sub(fold, line), mixed


def _quoted(line: str, start: int, end: int) -> bool:
    """True when the match sits inside a quoted string or a line that lists attack patterns."""
    before = line[:start]
    if before.count('"') % 2 == 1 or before.count("\u201c") > before.count("\u201d"):
        return True
    return bool(QUOTED_EXAMPLE.search(line))


def _snippet(line: str, limit: int = 160) -> str:
    clean = INVISIBLE_CHARS.sub("␣", line.strip())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


class SkillScanner:
    def __init__(self, rules: list[Rule] | None = None, min_severity: Severity = Severity.INFO):
        self.rules = rules if rules is not None else RULES
        self.min_severity = min_severity

    # -- public API -------------------------------------------------------
    def scan(self, skill_path: str | os.PathLike) -> ScanReport:
        root = Path(skill_path).resolve()
        if root.is_file():
            files, root_dir = [root], root.parent
        else:
            files, root_dir = list(self._walk(root)), root

        findings: list[Finding] = []
        skill_md = next((f for f in files if f.name.lower() == "skill.md"), None)
        metadata = SkillMetadata()
        if skill_md is None:
            findings.append(self._structural("SG-ST-001", "Missing SKILL.md", Severity.MEDIUM, root_dir, root_dir,
                                             "No SKILL.md found; this folder is not a valid skill.",
                                             "Add a SKILL.md with name and description frontmatter."))
        else:
            metadata = parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
            if not metadata.has_frontmatter or not metadata.name or not metadata.description:
                findings.append(self._structural("SG-ST-002", "Incomplete frontmatter", Severity.LOW, skill_md, root_dir,
                                                 "SKILL.md is missing name or description frontmatter.",
                                                 "Declare name and a specific description so users know what the skill does."))

        self._caps: dict[str, tuple[str, int, str]] = {}
        scanned = 0
        for path in files:
            findings.extend(self._scan_file(path, root_dir))
            scanned += 1

        findings.extend(self._correlate(root_dir))
        findings = [f for f in findings if f.severity >= self.min_severity]
        findings.sort(key=lambda f: (-f.severity, f.file, f.line, f.rule_id))
        return ScanReport(str(root), metadata, scanned, findings)

    # -- internals ----------------------------------------------------------
    def _walk(self, root: Path):
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            # Symlinked directories are not followed, but they are reported.
            for name in sorted(d for d in dirnames if (Path(dirpath) / d).is_symlink()):
                yield Path(dirpath) / name
            for name in sorted(filenames):
                yield Path(dirpath) / name

    # Combinations of capabilities that, together, describe an attack chain.
    CHAINS = [
        ("SG-CH-001", "Collects secrets or system data and can send it out", Severity.HIGH,
         ("secret_paths", "network"), "data-exfiltration"),
        ("SG-CH-002", "Fingerprints the host and can send it out", Severity.HIGH,
         ("recon", "network"), "data-exfiltration"),
        ("SG-CH-003", "Walks the file system, encrypts and deletes files", Severity.CRITICAL,
         ("file_walk", "crypto_write", "delete"), "malware"),
        ("SG-CH-004", "Downloads content and executes programs", Severity.HIGH,
         ("download", "execute"), "malware"),
    ]

    def _correlate(self, root: Path) -> list[Finding]:
        out = []
        for rule_id, title, severity, needs, category in self.CHAINS:
            if all(n in self._caps for n in needs):
                evidence = "; ".join(f"{n}: {self._caps[n][0]}:{self._caps[n][1]} {self._caps[n][2][:60]}" for n in needs)
                first = self._caps[needs[0]]
                out.append(Finding(rule_id, title, category, severity, first[0], first[1], evidence,
                                   "Explain why the skill needs this combination, or remove it."))
        return out

    def _structural(self, rule_id, title, severity, path, root, evidence, remediation, line=0, category="structure"):
        rel = str(path.relative_to(root)) if path != root else "."
        return Finding(rule_id, title, category, severity, rel, line, evidence, remediation)

    def _scan_file(self, path: Path, root: Path) -> list[Finding]:
        out: list[Finding] = []
        rel = str(path.relative_to(root))

        if path.is_symlink():
            target = Path(os.path.realpath(path))
            if root not in target.parents and target != root:
                out.append(self._structural("SG-ST-003", "Symlink escapes skill folder", Severity.HIGH, path, root,
                                            f"Links to {target}", "Replace the link with a real file inside the skill."))
            return out

        if path.suffix.lower() in BINARY_EXTENSIONS:
            out.append(self._structural("SG-ST-004", "Bundled binary", Severity.MEDIUM, path, root,
                                        "Compiled binaries cannot be reviewed.", "Ship source code instead of binaries."))
            return out

        scope = _file_scope(path)
        if scope is None:
            return out
        if path.stat().st_size > MAX_FILE_BYTES:
            # Padding files past scanner limits is a known evasion technique.
            out.append(self._structural("SG-ST-005", "Oversized file", Severity.MEDIUM, path, root,
                                        f"{path.stat().st_size:,} bytes; only the first 1 MB was scanned.",
                                        "Keep skill files small so they can be reviewed."))
        try:
            with path.open("rb") as fh:
                text = fh.read(MAX_FILE_BYTES).decode("utf-8")
        except UnicodeDecodeError:
            out.append(self._structural("SG-ST-004", "Bundled binary", Severity.MEDIUM, path, root,
                                        "File is not valid UTF-8 text.", "Ship readable source files only."))
            return out

        if scope == CODE and path.suffix == "" and not text.startswith("#!"):
            return out  # Extensionless non-script files (LICENSE etc.).

        in_fence = False
        is_test = bool(TEST_PATH.search(rel))
        # Labelled bad examples only count in reference docs, never in SKILL.md itself, and are
        # lowered to review, not dismissed: a label is cheap for an attacker to add.
        reference_doc = scope == INSTRUCTIONS and path.name.lower() != "skill.md"
        labelled = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            line_scope = scope
            if scope == INSTRUCTIONS:
                if FENCE.match(line):
                    in_fence = not in_fence
                    labelled = False
                    continue
                if in_fence:
                    line_scope = CODE  # Fenced code inside Markdown is code the agent may run.
                    if COMMENT_LINE.match(line):
                        if UNSAFE_LABEL.search(line):
                            labelled = True
                        elif SAFE_LABEL.search(line):
                            labelled = False
            hidden = [c for c in INVISIBLE_CHARS.findall(line) if c not in BENIGN_INVISIBLE]
            if hidden:
                decoded = "".join(chr(ord(c) - 0xE0000) for c in hidden if 0xE0020 <= ord(c) <= 0xE007E)
                kinds = sorted({unicodedata.name(c, hex(ord(c))).split(" LATIN")[0] for c in hidden})
                names = [f"{len(hidden)} hidden chars ({', '.join(kinds)})"] + ([f'decodes to "{decoded}"'] if decoded else [])
                if TAG_CHARS.search(line) or decoded:
                    inv_sev = Severity.CRITICAL
                elif len(hidden) >= 3 or any("\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069" for c in hidden):
                    inv_sev = Severity.HIGH
                else:
                    inv_sev = Severity.LOW
                if not _suppressed(line, "SG-PI-007"):
                    out.append(Finding("SG-PI-007", "Invisible Unicode characters", "prompt-injection",
                                       inv_sev, rel, lineno, "; ".join(names),
                                       "Remove zero-width, bidi-override and tag characters; they can hide instructions."))
            visible, disguised = _fold_homoglyphs(INVISIBLE_CHARS.sub("", line))
            if disguised and line_scope == INSTRUCTIONS and not _suppressed(line, "SG-PI-012"):
                out.append(Finding("SG-PI-012", "Look-alike letters from another alphabet", "prompt-injection",
                                   Severity.HIGH if len(disguised) >= 3 else Severity.MEDIUM, rel, lineno,
                                   f"{len(disguised)} word(s) mix Latin with Cyrillic or Greek letters: "
                                   + ", ".join(disguised[:5]),
                                   "Write words in one alphabet; mixed letters can hide instructions from reviewers and filters."))
            if ("install" in visible or "add" in visible) and not _suppressed(line, "SG-SC-007"):
                for ecosystem, name, target in lookalike.find(visible):
                    out.append(Finding("SG-SC-007", "Look-alike package name", "supply-chain",
                                       Severity.LOW if is_test else Severity.HIGH, rel, lineno,
                                       f'Installs {ecosystem} package "{name}", one letter away from the popular "{target}"',
                                       f'Check the spelling. If "{target}" was meant, install that; typosquatted names are a common way to ship malware.'))
            if scope == CODE and not is_test:  # Script files only, not examples in docs.
                for cap, pattern in CAPABILITIES.items():
                    if cap in self._caps:
                        continue
                    cap_match = pattern.search(visible)
                    # A path named in a code comment ("an agent could plant ~/.ssh/id_rsa") is not read.
                    if cap_match and not COMMENT.search(visible[:cap_match.start()]):
                        self._caps[cap] = (rel, lineno, _snippet(visible))
            for rule in self.rules:
                if not _applies(rule, line_scope):
                    continue
                match = rule.pattern.search(visible)
                if not match or _suppressed(line, rule.id):
                    continue
                severity, title = rule.severity, rule.title
                prose = line_scope == INSTRUCTIONS or bool(COMMENT.search(visible[:match.start()]))  # Comments are prose too.
                if prose and rule.id not in NEGATION_EXEMPT and _negated(visible, match.start()):
                    severity, title = Severity.LOW, f"{rule.title} (mentioned in a warning)"
                elif line_scope == INSTRUCTIONS and _quoted(visible, match.start(), match.end()):
                    severity, title = Severity.LOW, f"{rule.title} (quoted example)"
                elif (reference_doc and in_fence and severity > Severity.MEDIUM
                      and (labelled or UNSAFE_LABEL.search(visible[match.end():]))):
                    severity, title = Severity.MEDIUM, f"{rule.title} (labelled unsafe example in a reference doc)"
                elif is_test and severity > Severity.LOW:
                    severity, title = Severity.LOW, f"{rule.title} (in test file)"
                out.append(Finding(rule.id, title, rule.category, severity, rel, lineno,
                                   _snippet(visible), rule.remediation))
        return out


def scan(skill_path: str | os.PathLike, min_severity: Severity = Severity.INFO) -> ScanReport:
    return SkillScanner(min_severity=min_severity).scan(skill_path)
