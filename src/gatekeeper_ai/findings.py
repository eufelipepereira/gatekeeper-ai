"""Finding and result types shared by every scanner."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_POINTS = {"critical": 45, "high": 25, "medium": 12, "low": 5, "info": 0}


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    evidence: str = ""
    explanation: str = ""

    @property
    def points(self) -> int:
        return SEVERITY_POINTS.get(self.severity, 0)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["points"] = self.points
        return data


def finding(code, severity, title, evidence="", explanation=""):
    return Finding(code, severity, title, str(evidence)[:240], explanation)


@dataclass
class ScanResult:
    filename: str
    detected_format: str
    size_bytes: int
    sha256: str
    findings: list = field(default_factory=list)
    quarantine_at: int = 30
    block_at: int = 70

    @property
    def risk_score(self) -> int:
        return min(100, sum(item.points for item in self.findings))

    @property
    def verdict(self) -> str:
        if self.risk_score >= self.block_at:
            return "block"
        if self.risk_score >= self.quarantine_at:
            return "quarantine"
        return "allow"

    @property
    def exit_code(self) -> int:
        return {"allow": 0, "quarantine": 2, "block": 3}[self.verdict]

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "detectedFormat": self.detected_format,
            "sizeBytes": self.size_bytes,
            "sha256": self.sha256,
            "riskScore": self.risk_score,
            "verdict": self.verdict,
            "findings": [item.to_dict() for item in self.findings],
        }
