from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingKind(str, Enum):
    CODE = "code"
    NETWORK = "network"


@dataclass
class Finding:
    kind: FindingKind
    severity: Severity
    algorithm: str                  # e.g. "RSA-2048", "ECDSA-P256", "MD5"
    location: str                   # file:line  OR  host:port
    snippet: str = ""               # matched code line or cert subject
    language: Optional[str] = None  # for code findings
    key_size: Optional[int] = None
    pqc_replacement: str = ""
    migration_notes: str = ""
    references: list[str] = field(default_factory=list)
    cwe: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanReport:
    target: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    hosts_scanned: int = 0

    def by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def critical_high(self) -> int:
        return sum(1 for f in self.findings
                   if f.severity in (Severity.CRITICAL, Severity.HIGH))
