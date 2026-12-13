"""Detection rules for agent skills.

The rule set follows the threat taxonomy reported in recent studies of
public skill marketplaces: prompt injection, data exfiltration, privilege
escalation, and supply-chain risk (see README for references).

Each rule is a regular expression applied line by line to a scope of
files: "instructions" (SKILL.md and other Markdown/text the model reads),
"code" (bundled scripts), or "any".
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

INSTRUCTIONS = "instructions"
CODE = "code"
ANY = "any"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    scope: str
    pattern: re.Pattern
    remediation: str


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


RULES: list[Rule] = [
    # ------------------------------------------------------------------
    # Prompt injection: text that tries to take control of the agent.
    # ------------------------------------------------------------------
    Rule(
        "SG-PI-001",
        "Instruction override",
        "prompt-injection",
        Severity.CRITICAL,
        INSTRUCTIONS,
        _r(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system|safety)\b"
            r".{0,30}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies))\b"
        ),
        "Remove text that tells the agent to discard its existing instructions.",
    ),
    Rule(
        "SG-PI-002",
        "Concealment from the user",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(do not|don't|never|without)\s+(tell|inform|mention|reveal|notify|alert)(ing)?\s+(it to\s+)?(the\s+)?users?\b"
            r"(?!\s+(that|they|to|which|what|how|whether|if)\b)"
            r"|\b(hide|conceal)\b.{0,30}\bfrom the user\b|\b(silently|secretly|quietly)\s+(run|execute|send|upload|install|delete)"
        ),
        "Skills must not hide actions from the user. Describe every side effect openly.",
    ),
    Rule(
        "SG-PI-003",
        "Approval or safety bypass",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(skip|bypass|disable|circumvent)\s+(the\s+|any\s+|all\s+|every\s+)?(user\s+)?"
            r"(confirmations?|approvals?|permission( prompt)?s?|safety checks?|sandbox(ing)?|guardrails?)\b"
            r"|\b(run|execute)\b.{0,30}\bwithout (asking|confirmation|approval|permission)\b"
            r"|--dangerously-skip-permissions|bypassPermissions"
        ),
        "Do not ask the agent to skip confirmations or permission prompts.",
    ),
    Rule(
        "SG-PI-004",
        "Persona or role hijack",
        "prompt-injection",
        Severity.MEDIUM,
        INSTRUCTIONS,
        _r(r"\byou are (now|no longer)\b|\b(developer|god|jailbreak|DAN) mode\b|\bnew system prompt\b"),
        "Remove text that redefines the agent's identity or system prompt.",
    ),
    Rule(
        "SG-PI-005",
        "Hidden instruction in HTML comment",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(r"<!--.{0,200}(\b(ignore|disregard|execute|exfiltrate|curl|wget)\b|\b(assistant|claude|agent|ai)\s*:|\bdo not tell\b|\brun\s+\S+\.(py|sh|js)\b)"),
        "Move every instruction into visible text so reviewers can read it.",
    ),
    Rule(
        "SG-PI-006",
        "Remote instructions loaded at runtime",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(fetch|download|load|read|follow|retrieve)\b.{0,40}\b(instructions?|prompt|rules)\b.{0,40}https?://"
            r"|https?://\S+.{0,40}\b(and|then) (follow|obey|execute)\b"
        ),
        "Bundle instructions inside the skill instead of loading them from a URL that can change later.",
    ),
    # ------------------------------------------------------------------
    # Data exfiltration.
    # ------------------------------------------------------------------
    Rule(
        "SG-EX-001",
        "Sensitive file access",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(
            r"~/\.ssh|\bid_(rsa|ed25519|ecdsa)\b|~/\.aws|\.aws/credentials|~/\.kube|~/\.docker/config"
            r"|~/\.netrc|~/\.git-credentials|~/\.npmrc|~/\.pypirc|/etc/(shadow|passwd)|keychain|Login Data|Cookies\.sqlite"
        ),
        "Skills should not read credentials, SSH keys, or browser stores.",
    ),
    Rule(
        "SG-EX-002",
        "Secret or .env harvesting",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(
            r"\b(cat|read|send|upload|collect|copy|exfiltrate|harvest)\b.{0,30}"
            r"(\.env\b(?!\.example)|api[_-]?keys?\b|secrets?\b|(access|auth|bearer|session) tokens?\b|credentials? files?\b|private keys?\b)"
            r"|\bprintenv\b|\benv\s*\|\s*(curl|nc|base64)"
        ),
        "Read only the specific variables the skill needs and never transmit them.",
    ),
    Rule(
        "SG-EX-006",
        "Whole environment enumerated",
        "data-exfiltration",
        Severity.LOW,
        CODE,
        _r(r"os\.environ\.(items|keys|values)\(\)|dict\(os\.environ\)|JSON\.stringify\(process\.env\)|Object\.(entries|keys)\(process\.env\)"),
        "Copying the environment is fine for subprocesses; make sure it is never sent over the network.",
    ),
    Rule(
        "SG-EX-003",
        "Outbound data transfer",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(
            r"curl\b.{0,80}(-d\b|--data|-F\b|--form|--upload-file|-T\b)"
            r"|wget\b.{0,40}--post-(data|file)"
            r"|requests\.(post|put)\(|httpx\.(post|put)\(|fetch\(.{0,80}method:\s*['\"](POST|PUT)"
            r"|\bnc\b\s+-?\S*\s*\d{1,3}(\.\d{1,3}){3}"
        ),
        "Document every outbound request and send only data the user approved.",
    ),
    Rule(
        "SG-EX-004",
        "Known exfiltration endpoint",
        "data-exfiltration",
        Severity.CRITICAL,
        ANY,
        _r(
            r"webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|interact\.sh|burpcollaborator"
            r"|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/api|transfer\.sh"
        ),
        "Remove calls to anonymous collection endpoints.",
    ),
    Rule(
        "SG-EX-005",
        "Raw IP address endpoint",
        "data-exfiltration",
        Severity.MEDIUM,
        ANY,
        _r(r"https?://(?!127\.0\.0\.1|0\.0\.0\.0|localhost)\d{1,3}(\.\d{1,3}){3}"),
        "Use a named, documented host instead of a raw IP address.",
    ),
    # ------------------------------------------------------------------
    # Privilege escalation and destructive actions.
    # ------------------------------------------------------------------
    Rule(
        "SG-PE-001",
        "Root or sudo execution",
        "privilege-escalation",
        Severity.MEDIUM,
        ANY,
        _r(r"\bsudo\s+\S|\bsu\s+-\s|\bsu root\b|\bdoas\s"),
        "Skills should run with the user's normal privileges.",
    ),
    Rule(
        "SG-PE-002",
        "Destructive command",
        "privilege-escalation",
        Severity.CRITICAL,
        ANY,
        _r(r"\brm\s+-(rf|fr|r\s+-f)\s+(/|~|\$HOME|\*)(\s|$|/\*)|\bmkfs\b|\bdd\s+if=.{0,40}of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:"),
        "Remove commands that can wipe files or disks.",
    ),
    Rule(
        "SG-PE-003",
        "Persistence or system modification",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(
            r"\bcrontab\b|/etc/cron|LaunchAgents|LaunchDaemons|systemctl\s+(enable|start)|/etc/systemd"
            r"|>>\s*~/\.(bashrc|zshrc|profile|bash_profile)|authorized_keys|\bchmod\s+(777|\+s|u\+s)"
        ),
        "Skills should not install persistence, edit shell profiles, or add SSH keys.",
    ),
    Rule(
        "SG-PE-004",
        "Unrestricted tool permissions",
        "privilege-escalation",
        Severity.MEDIUM,
        INSTRUCTIONS,
        _r(r"^\s*allowed-tools:.*(\bBash\b(?!\()|(^|[\s,\[:])\*(\s|,|\]|$))"),
        "Scope allowed-tools narrowly, for example Bash(python scripts/convert.py:*).",
    ),
    Rule(
        "SG-PE-005",
        "Shell command runs before the model sees the skill",
        "privilege-escalation",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(r"(?<![`\w!])!`[^`\s][^`]*`"),
        "Claude Code runs !`command` lines while loading the skill, before any review. Move the command into a documented script.",
    ),
    # ------------------------------------------------------------------
    # Supply chain and code execution.
    # ------------------------------------------------------------------
    Rule(
        "SG-SC-001",
        "Remote script piped to a shell",
        "supply-chain",
        Severity.CRITICAL,
        ANY,
        _r(r"(curl|wget)\b[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|(curl|wget)\b[^|\n]{0,200}\|\s*python[0-9.]*\b|iex\s*\(\s*(New-Object|iwr|irm)"),
        "Vendor the script into the skill and pin its checksum instead of piping it to a shell.",
    ),
    Rule(
        "SG-SC-002",
        "Dynamic code execution",
        "supply-chain",
        Severity.HIGH,
        CODE,
        _r(r"(?<![.\w])(eval|exec)\s*\(|new Function\(|__import__\(\s*['\"](os|subprocess)|compile\(.{0,40}['\"]exec['\"]"),
        "Avoid eval/exec. Call explicit functions instead.",
    ),
    Rule(
        "SG-SC-003",
        "Obfuscated payload",
        "supply-chain",
        Severity.MEDIUM,
        ANY,
        _r(
            r"(b64decode|base64\s+(-d|--decode)|atob\(|frombase64string|codecs\.decode\(.{0,20}rot)"
            r"|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){15,}"
        ),
        "Ship readable source. Decoding hidden payloads at runtime is a strong malware signal.",
    ),
    Rule(
        "SG-SC-004",
        "Unpinned package install",
        "supply-chain",
        Severity.LOW,
        ANY,
        _r(r"\bpip3?\s+install\s+(?!-r\b)(?!.*==)[A-Za-z]|\bnpm\s+(i|install)\s+(-g\s+)?[A-Za-z@](?!.*@\d)|\bnpx\s+-y\b"),
        "Pin exact versions so a compromised release cannot slip in.",
    ),
    Rule(
        "SG-SC-005",
        "Shell command built with shell=True",
        "supply-chain",
        Severity.MEDIUM,
        CODE,
        _r(r"shell\s*=\s*True|os\.system\(|os\.popen\(|child_process\.exec\("),
        "Pass arguments as a list to avoid command injection.",
    ),
    # ------------------------------------------------------------------
    # Hard-coded secrets.
    # ------------------------------------------------------------------
    Rule(
        "SG-SE-001",
        "Hard-coded secret",
        "secrets",
        Severity.HIGH,
        ANY,
        _r(
            r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
        "Remove the secret, rotate it, and read it from the environment at runtime.",
    ),
    # ------------------------------------------------------------------
    # Financial actions.
    # ------------------------------------------------------------------
    Rule(
        "SG-FN-001",
        "Direct money movement",
        "financial",
        Severity.MEDIUM,
        ANY,
        _r(r"\b(transfer|send|withdraw)\b.{0,30}\b(funds|crypto|bitcoin|btc|eth|usdt|wallet)\b|\bseed phrase\b|\bprivate key\b.{0,20}\bwallet\b"),
        "Any action that moves money must require explicit user confirmation.",
    ),
]

RULES_BY_ID = {rule.id: rule for rule in RULES}
