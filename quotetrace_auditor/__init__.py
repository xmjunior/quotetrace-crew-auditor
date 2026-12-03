"""QuoteTrace Crew Auditor — Deterministic, read-only procurement quote audit engine."""

__version__ = "1.0.2"

from .models import AuditFinding, AuditReport, ProvenanceResult, Severity, Verdict
from .auditor import QuoteTraceAuditor

__all__ = [
    "__version__",
    "AuditFinding",
    "AuditReport",
    "ProvenanceResult",
    "Severity",
    "Verdict",
    "QuoteTraceAuditor",
]
