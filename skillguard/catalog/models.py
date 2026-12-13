"""Catalog entry model and storage.

The catalog is link-only: it stores metadata and measurements about each
skill (name, description, source URL pinned to a commit, token footprint,
scan verdict) but never the skill's own files.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

SCHEMA_VERSION = "1.0"
BUNDLED_CATALOG = Path(__file__).parent / "data" / "catalog.json.gz"


@dataclass
class TokenCost:
    metadata: int  # Always in context while the skill is installed.
    body: int  # Loaded every time the skill triggers.
    references: int  # Loaded only when the model opens bundled docs.
    scripts: int  # Number of scripts; their code never enters context.

    @property
    def on_trigger(self) -> int:
        return self.metadata + self.body


@dataclass
class Security:
    score: int
    verdict: str  # pass | review | block
    counts: dict[str, int] = field(default_factory=dict)  # severity -> number of findings
    top: list[str] = field(default_factory=list)  # "SG-XX-000 Title" for the worst findings


@dataclass
class Entry:
    id: str  # "<owner>/<repo>/<path>", unique across the catalog
    name: str
    description: str
    repo: str
    path: str
    url: str
    commit: str
    updated: str  # ISO date of the source commit
    publisher_type: str  # official | vendor | community
    license: str | None
    domain: str
    secondary_domain: str | None
    technologies: list[str]
    tokens: TokenCost
    security: Security
    allowed_tools: list[str] = field(default_factory=list)
    has_trigger_phrase: bool = False
    has_evals: bool = False
    body_lines: int = 0
    content_hash: str = ""
    duplicate_of: str | None = None  # id of the canonical copy, when this one is an exact mirror
    vendor_of: list[str] = field(default_factory=list)  # technologies whose maker published this skill

    @classmethod
    def from_dict(cls, data: dict) -> "Entry":
        data = dict(data)
        data["tokens"] = TokenCost(**data["tokens"])
        data["security"] = Security(**data["security"])
        return cls(**data)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Catalog:
    entries: list[Entry]
    generated: str = ""
    sources: list[dict] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    @property
    def canonical(self) -> list[Entry]:
        """Entries without exact mirrors, which is what users browse."""
        return [e for e in self.entries if e.duplicate_of is None]

    def get(self, entry_id: str) -> Entry | None:
        return next((e for e in self.entries if e.id == entry_id), None)

    def save(self, path: str | Path) -> None:
        payload = {
            "schema_version": self.schema_version,
            "generated": self.generated,
            "sources": self.sources,
            "entries": [e.to_dict() for e in self.entries],
        }
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix == ".gz":
            # mtime=0 keeps the file byte-identical across rebuilds of the same data.
            with open(path, "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0) as gz:
                gz.write(raw)
        else:
            path.write_bytes(raw)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Catalog":
        path = Path(path) if path else BUNDLED_CATALOG
        raw = path.read_bytes()
        if path.suffix == ".gz":
            raw = gzip.decompress(raw)
        data = json.loads(raw)
        return cls(
            entries=[Entry.from_dict(e) for e in data["entries"]],
            generated=data.get("generated", ""),
            sources=data.get("sources", []),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )
