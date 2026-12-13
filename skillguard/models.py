"""Core data models for SkillGuard findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered severity levels. Higher value means more dangerous."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name.lower()


# Points deducted from a 100-point trust score for each finding.
SEVERITY_WEIGHT = {
    Severity.INFO: 0,
    Severity.LOW: 3,
    Severity.MEDIUM: 8,
    Severity.HIGH: 20,
    Severity.CRITICAL: 40,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    file: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name.lower()
        return data


@dataclass
class SkillMetadata:
    name: str | None = None
    description: str | None = None
    allowed_tools: list[str] = field(default_factory=list)
    has_frontmatter: bool = False


@dataclass
class ScanReport:
    skill_path: str
    metadata: SkillMetadata
    files_scanned: int
    findings: list[Finding]

    @property
    def score(self) -> int:
        """Trust score from 0 (dangerous) to 100 (no findings)."""
        # Each rule counts once, so a long document that repeats one pattern
        # is not punished more than a short one.
        worst: dict[str, Severity] = {}
        for f in self.findings:
            worst[f.rule_id] = max(worst.get(f.rule_id, f.severity), f.severity)
        penalty = sum(SEVERITY_WEIGHT[sev] for sev in worst.values())
        return max(0, 100 - penalty)

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def verdict(self) -> str:
        top = self.max_severity
        if top is None or top <= Severity.LOW:
            return "pass"
        if top == Severity.MEDIUM:
            return "review"
        return "block"

    def to_dict(self) -> dict:
        return {
            "skill_path": self.skill_path,
            "skill_name": self.metadata.name,
            "description": self.metadata.description,
            "allowed_tools": self.metadata.allowed_tools,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.findings],
        }
