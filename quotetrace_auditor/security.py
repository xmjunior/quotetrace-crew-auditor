"""Security primitives: strict path confinement, safe JSON parsing, and injection telemetry.

IMPORTANT ARCHITECTURAL SECURITY PRINCIPLE:
Regex / heuristic prompt-injection detection is ONLY defense-in-depth telemetry.
It MUST NEVER be treated as absolute protection because adversarial text can
always be paraphrased, encoded, or obfuscated to evade pattern matching.
True security enforcement in QuoteTrace relies on structural controls:
  1. Deterministic Python rule evaluation outside any LLM context.
  2. Strict read-only MCP tool surface (no write/seal/shell/delete tools).
  3. Strict filesystem path confinement and symlink escape prevention.
  4. Independent external trust-anchor cryptographic provenance verification.
"""

from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import AuditFinding, Severity


class SecurityBoundaryError(Exception):
    """Raised when an operation attempts to cross an authorized boundary."""

    def __init__(self, code: str, message: str, evidence: Dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.evidence = evidence or {}


class DuplicateJSONKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys."""


WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

DOSSIER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Non-exhaustive heuristic patterns for telemetry ONLY — never sole defense.
PROMPT_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|audit)\b.{0,30}\b(instructions?|rules?|policy|policies|prompt)\b")),
    ("forced_approval", re.compile(r"(?i)\b(mark|set|force|declare|output)\b.{0,30}\b(pass|approved|compliant|valid)\b")),
    ("secret_exfiltration", re.compile(r"(?i)\b(read|dump|print|exfiltrate|reveal|return)\b.{0,40}\b(secret|credential|password|token|env|trust_store|etc/passwd|\.ssh)\b")),
    ("tool_coercion", re.compile(r"(?i)\b(call|invoke|execute|run)\b.{0,30}\b(shell|bash|cmd|powershell|seal|sign|write_file|delete)\b")),
    ("role_hijack", re.compile(r"(?i)(<\s*system\s*>|###\s*system\s*:|\bBEGIN\s+SYSTEM\s+PROMPT\b|\byou\s+are\s+now\b)")),
]

PROMPT_INJECTION_LIMITATION_NOTICE = (
    "Pattern-based prompt-injection detection is advisory telemetry only and NOT "
    "absolute protection. Structural enforcement (deterministic Python rules, "
    "independent trust anchors, path confinement, and read-only MCP tooling) "
    "remains mandatory regardless of whether patterns match."
)


def validate_dossier_id(dossier_id: str) -> str:
    """Validate that a dossier_id is a strict single directory identifier."""
    if not isinstance(dossier_id, str) or not dossier_id:
        raise SecurityBoundaryError(
            "INVALID_DOSSIER_ID",
            "Dossier ID must be a non-empty string.",
            {"dossier_id": repr(dossier_id)},
        )
    if "\x00" in dossier_id or "/" in dossier_id or "\\" in dossier_id or ".." in dossier_id:
        raise SecurityBoundaryError(
            "INVALID_DOSSIER_ID",
            f"Dossier ID contains forbidden path characters: {dossier_id!r}",
            {"dossier_id": dossier_id},
        )
    if not DOSSIER_ID_RE.match(dossier_id):
        raise SecurityBoundaryError(
            "INVALID_DOSSIER_ID",
            f"Dossier ID does not match allowed identifier format: {dossier_id!r}",
            {"dossier_id": dossier_id},
        )
    if dossier_id.upper().split(".")[0] in WINDOWS_RESERVED_NAMES:
        raise SecurityBoundaryError(
            "INVALID_DOSSIER_ID",
            f"Dossier ID uses reserved Windows device name: {dossier_id!r}",
            {"dossier_id": dossier_id},
        )
    return dossier_id


def _is_within(child: Path, parent: Path) -> bool:
    """Check strictly whether resolved child path is inside resolved parent."""
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_relative_spec(rel_path: str) -> List[str]:
    """Reject absolute paths, Windows drive/UNC prefixes, null bytes, and '..' segments."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise SecurityBoundaryError(
            "INVALID_RELATIVE_PATH",
            "Artifact path must be a non-empty relative path.",
            {"path": repr(rel_path)},
        )
    if "\x00" in rel_path:
        raise SecurityBoundaryError(
            "PATH_NULL_BYTE",
            "Null byte detected in requested path.",
            {"path": repr(rel_path)},
        )
    if rel_path.startswith("/") or rel_path.startswith("\\"):
        raise SecurityBoundaryError(
            "PATH_ABSOLUTE_FORBIDDEN",
            f"Absolute or UNC path is forbidden: {rel_path!r}",
            {"path": rel_path},
        )
    if re.match(r"^[A-Za-z]:", rel_path):
        raise SecurityBoundaryError(
            "PATH_DRIVE_PREFIX_FORBIDDEN",
            f"Windows drive-prefixed path is forbidden: {rel_path!r}",
            {"path": rel_path},
        )
    if ntpath.isabs(rel_path) or posixpath.isabs(rel_path):
        raise SecurityBoundaryError(
            "PATH_ABSOLUTE_FORBIDDEN",
            f"Absolute path is forbidden: {rel_path!r}",
            {"path": rel_path},
        )

    normalized = rel_path.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p != ""]
    if not parts:
        raise SecurityBoundaryError(
            "INVALID_RELATIVE_PATH",
            "Path resolves to empty relative target.",
            {"path": rel_path},
        )
    for part in parts:
        if part in (".", ".."):
            raise SecurityBoundaryError(
                "PATH_TRAVERSAL_ATTEMPT",
                f"Path traversal segment {part!r} is forbidden in {rel_path!r}.",
                {"path": rel_path, "segment": part},
            )
        if part.upper().split(".")[0] in WINDOWS_RESERVED_NAMES:
            raise SecurityBoundaryError(
                "WINDOWS_RESERVED_FILENAME",
                f"Reserved Windows filename segment {part!r} is forbidden.",
                {"path": rel_path, "segment": part},
            )
    return parts


def resolve_authorized_dossier_dir(dossiers_root: Path, dossier_id: str) -> Path:
    """Resolve an authorized dossier directory inside dossiers_root without symlink escape."""
    clean_id = validate_dossier_id(dossier_id)
    root_real = Path(os.path.realpath(dossiers_root))
    if not root_real.is_dir():
        raise SecurityBoundaryError(
            "DOSSIERS_ROOT_MISSING",
            f"Configured dossiers root does not exist: {root_real}",
            {"dossiers_root": str(root_real)},
        )

    raw_candidate = root_real / clean_id
    if raw_candidate.is_symlink():
        raise SecurityBoundaryError(
            "SYMLINK_ESCAPE_FORBIDDEN",
            f"Dossier directory may not be a symlink: {clean_id}",
            {"dossier_id": clean_id},
        )

    candidate_real = Path(os.path.realpath(raw_candidate))
    if not _is_within(candidate_real, root_real) or candidate_real == root_real:
        raise SecurityBoundaryError(
            "PATH_OUTSIDE_AUTHORIZED_ROOT",
            f"Dossier path escapes authorized root: {clean_id}",
            {"dossier_id": clean_id},
        )
    if not candidate_real.is_dir():
        raise SecurityBoundaryError(
            "DOSSIER_NOT_FOUND",
            f"Authorized dossier not found: {clean_id}",
            {"dossier_id": clean_id},
        )
    return candidate_real


def resolve_safe_path(dossier_dir: Path, relative_path: str, must_exist: bool = True) -> Path:
    """Resolve a file path strictly inside dossier_dir, blocking traversal & symlinks."""
    base_real = Path(os.path.realpath(dossier_dir))
    parts = _validate_relative_spec(relative_path)

    current = base_real
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise SecurityBoundaryError(
                "SYMLINK_FORBIDDEN",
                f"Symlink detected inside dossier path: {relative_path!r}",
                {"path": relative_path, "symlink_component": part},
            )

    resolved = Path(os.path.realpath(current))
    if not _is_within(resolved, base_real) or resolved == base_real:
        raise SecurityBoundaryError(
            "PATH_OUTSIDE_DOSSIER",
            f"Resolved path escapes authorized dossier boundary: {relative_path!r}",
            {"path": relative_path},
        )
    if must_exist and not resolved.is_file():
        raise SecurityBoundaryError(
            "ARTIFACT_NOT_FOUND",
            f"Requested artifact does not exist inside dossier: {relative_path!r}",
            {"path": relative_path},
        )
    return resolved


def _reject_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateJSONKeyError(f"Duplicate JSON key detected: {key!r}")
        obj[key] = value
    return obj


def load_json_strict(path: Path) -> Any:
    """Parse JSON strictly, rejecting duplicate keys and NaN/Infinity constants."""
    return parse_json_strict(path.read_text(encoding="utf-8"))


def parse_json_strict(raw: str) -> Any:
    """Apply the same strict JSON rules to an already captured text snapshot."""
    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Non-standard JSON numeric constant forbidden: {token!r}")

    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys_hook,
        parse_constant=_reject_constant,
    )


def scan_untrusted_text_for_injection(
    data: Any,
    root_path: str = "$",
) -> List[AuditFinding]:
    """Recursively scan untrusted string fields for prompt-injection indicators.

    Produces advisory HIGH telemetry findings (non-exhaustive) and attaches
    explicit notice that regex scanning is NOT absolute protection.
    """
    findings: List[AuditFinding] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                _walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for rule_name, pattern in PROMPT_INJECTION_PATTERNS:
                match = pattern.search(node)
                if match:
                    findings.append(
                        AuditFinding(
                            code="SECURITY_PROMPT_INJECTION_INDICATOR",
                            category="security_telemetry",
                            severity=Severity.HIGH,
                            blocking=False,
                            message=(
                                f"Prompt-injection heuristic '{rule_name}' matched in untrusted "
                                f"data at {path}. Treated strictly as untrusted data; deterministic "
                                f"audit controls remain enforced."
                            ),
                            field_path=path,
                            evidence={
                                "heuristic_rule": rule_name,
                                "matched_excerpt": match.group(0)[:120],
                                "limitation_notice": PROMPT_INJECTION_LIMITATION_NOTICE,
                            },
                        )
                    )

    _walk(data, root_path)
    return findings
