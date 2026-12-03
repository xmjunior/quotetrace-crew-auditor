"""Typed data models for QuoteTrace Crew Auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    BLOCKER = "BLOCKER"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, Enum):
    PASS = "PASS"
    REJECT = "REJECT"
    BLOCKED_SECURITY = "BLOCKED_SECURITY"


@dataclass
class AuditFinding:
    code: str
    category: str
    severity: Severity
    blocking: bool
    message: str
    field_path: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ProvenanceResult:
    dossier_id: str
    verified: bool
    local_manifest_consistent: bool
    independent_anchor_verified: bool
    hmac_verified: Optional[bool]
    computed_root_sha256: Optional[str]
    expected_anchor_sha256: Optional[str]
    manifest_version: Optional[str]
    verified_files: List[str] = field(default_factory=list)
    findings: List[AuditFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "verified": self.verified,
            "local_manifest_consistent": self.local_manifest_consistent,
            "independent_anchor_verified": self.independent_anchor_verified,
            "hmac_verified": self.hmac_verified,
            "computed_root_sha256": self.computed_root_sha256,
            "expected_anchor_sha256": self.expected_anchor_sha256,
            "manifest_version": self.manifest_version,
            "verified_files": list(self.verified_files),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AuditReport:
    dossier_id: str
    verdict: Verdict
    audited_at_utc: str
    read_only_mode: bool
    provenance: ProvenanceResult
    findings: List[AuditFinding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    security_posture: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "verdict": self.verdict.value,
            "audited_at_utc": self.audited_at_utc,
            "read_only_mode": self.read_only_mode,
            "provenance": self.provenance.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "summary": dict(self.summary),
            "security_posture": dict(self.security_posture),
        }
