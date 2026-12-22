"""Core data models for orion-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
        }[self]

    def label(self, lang: str = "fr") -> str:
        labels = {
            "fr": {
                Severity.CRITICAL: "CRITIQUE",
                Severity.HIGH: "HAUTE",
                Severity.MEDIUM: "MOYENNE",
                Severity.LOW: "BASSE",
            },
            "en": {
                Severity.CRITICAL: "CRITICAL",
                Severity.HIGH: "HIGH",
                Severity.MEDIUM: "MEDIUM",
                Severity.LOW: "LOW",
            },
        }
        return labels.get(lang, labels["en"])[self]


@dataclass(frozen=True)
class LocalizedText:
    fr: str
    en: str

    def get(self, lang: str = "fr") -> str:
        return self.fr if lang == "fr" else self.en


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    category: str
    severity: Severity
    title: LocalizedText
    description: LocalizedText
    remediation: LocalizedText
    stacks: tuple[str, ...] = ("all",)
    is_secret: bool = False


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: Severity
    file_path: str
    line: int
    title: LocalizedText
    description: LocalizedText
    remediation: LocalizedText
    snippet: Optional[str] = None
    is_secret: bool = False

    def to_dict(self, lang: str = "fr") -> dict:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "severity_label": self.severity.label(lang),
            "file": self.file_path,
            "line": self.line,
            "title": self.title.get(lang),
            "description": self.description.get(lang),
            "remediation": self.remediation.get(lang),
            "snippet": self.snippet,
        }


@dataclass
class ProjectInfo:
    root: str
    stacks: list[str] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0


@dataclass
class ScanResult:
    project: ProjectInfo
    findings: list[Finding] = field(default_factory=list)
    rules_count: int = 0

    def counts_by_severity(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def has_blocking_findings(self) -> bool:
        return any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings)
