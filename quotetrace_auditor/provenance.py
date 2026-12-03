"""Cryptographic provenance and independent trust-anchor verification.

Security guarantee:
A local manifest.json inside an untrusted dossier directory is NEVER trusted
on its own. If an attacker alters quote.json and recalculates manifest.json
so that all local file hashes match, verification MUST STILL FAIL unless the
computed manifest root SHA-256 matches an independent, out-of-band trust
reference (external trust store registry, caller-pinned root digest, and/or
valid HMAC-SHA256 verified against an out-of-band secret key).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import AuditFinding, ProvenanceResult, Severity
from .security import (
    DuplicateJSONKeyError,
    SecurityBoundaryError,
    load_json_strict,
    resolve_safe_path,
)

MANIFEST_FILENAME = "manifest.json"
MANIFEST_VERSION = "1.0"
MAX_AUDIT_JSON_BYTES = 2 * 1024 * 1024


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def canonical_manifest_root(dossier_id: str, files_map: Dict[str, str]) -> str:
    """Compute deterministic SHA-256 root hash over dossier_id and sorted file digests."""
    payload = {
        "manifest_version": MANIFEST_VERSION,
        "dossier_id": dossier_id,
        "files": {k: files_map[k] for k in sorted(files_map.keys())},
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def compute_root_hmac(root_sha256: str, dossier_id: str, secret_key: bytes) -> str:
    """Compute HMAC-SHA256 over (dossier_id + ':' + root_sha256)."""
    msg = f"{dossier_id}:{root_sha256}".encode("utf-8")
    return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()


def _enumerate_dossier_files(dossier_dir: Path) -> Tuple[Set[str], List[AuditFinding]]:
    """Enumerate all files inside dossier_dir (excluding manifest.json), rejecting symlinks."""
    discovered: Set[str] = set()
    findings: List[AuditFinding] = []
    base_real = Path(os.path.realpath(dossier_dir))

    for current_root, dirnames, filenames in os.walk(base_real, followlinks=False):
        root_path = Path(current_root)
        # Reject symlinked subdirectories
        for dname in list(dirnames):
            sub = root_path / dname
            if sub.is_symlink():
                findings.append(
                    AuditFinding(
                        code="PROVENANCE_SYMLINK_FORBIDDEN",
                        category="provenance",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Symlink directory forbidden inside dossier: {dname}",
                        field_path=str(sub.relative_to(base_real)),
                    )
                )
                dirnames.remove(dname)

        for fname in filenames:
            fpath = root_path / fname
            rel_posix = fpath.relative_to(base_real).as_posix()
            if fpath.is_symlink():
                findings.append(
                    AuditFinding(
                        code="PROVENANCE_SYMLINK_FORBIDDEN",
                        category="provenance",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Symlink file forbidden inside dossier: {rel_posix}",
                        field_path=rel_posix,
                    )
                )
                continue
            if rel_posix == MANIFEST_FILENAME:
                continue
            discovered.add(rel_posix)

    return discovered, findings


def load_trust_anchor_registry(trust_store_path: Path) -> Dict[str, Any]:
    """Load external trusted integrity registry stored outside the dossiers directory."""
    if not trust_store_path.is_file():
        raise FileNotFoundError(f"Trust anchor registry not found: {trust_store_path}")
    data = load_json_strict(trust_store_path)
    if not isinstance(data, dict) or not isinstance(data.get("anchors"), dict):
        raise ValueError("Invalid trust anchor registry schema: missing 'anchors' object.")
    return data


def verify_dossier_provenance(
    dossier_dir: Path,
    dossier_id: str,
    trust_store_path: Optional[Path] = None,
    expected_root_sha256: Optional[str] = None,
    hmac_secret: Optional[bytes] = None,
    *,
    audit_snapshots: Optional[Dict[str, bytes]] = None,
) -> ProvenanceResult:
    """Verify local manifest consistency AND independent external trust anchor.

    Fail-closed policy:
      - Local manifest self-consistency alone NEVER passes provenance verification.
      - An independent integrity reference (external trust store anchor, explicit
        caller-pinned expected_root_sha256, or valid out-of-band HMAC signature)
        is strictly mandatory.
    """
    findings: List[AuditFinding] = []
    if audit_snapshots is not None:
        audit_snapshots.clear()
    manifest_path = dossier_dir / MANIFEST_FILENAME

    if manifest_path.is_symlink():
        findings.append(
            AuditFinding(
                code="PROVENANCE_SYMLINK_FORBIDDEN",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message="manifest.json cannot be a symbolic link.",
                field_path=MANIFEST_FILENAME,
            )
        )
        return ProvenanceResult(
            dossier_id=dossier_id,
            verified=False,
            local_manifest_consistent=False,
            independent_anchor_verified=False,
            hmac_verified=None,
            computed_root_sha256=None,
            expected_anchor_sha256=expected_root_sha256,
            manifest_version=None,
            findings=findings,
        )

    if not manifest_path.is_file():
        findings.append(
            AuditFinding(
                code="PROVENANCE_MANIFEST_MISSING",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message="Dossier is missing required manifest.json.",
                field_path=MANIFEST_FILENAME,
            )
        )
        return ProvenanceResult(
            dossier_id=dossier_id,
            verified=False,
            local_manifest_consistent=False,
            independent_anchor_verified=False,
            hmac_verified=None,
            computed_root_sha256=None,
            expected_anchor_sha256=expected_root_sha256,
            manifest_version=None,
            findings=findings,
        )

    try:
        manifest = load_json_strict(manifest_path)
    except (DuplicateJSONKeyError, ValueError, OSError) as exc:
        findings.append(
            AuditFinding(
                code="PROVENANCE_MANIFEST_INVALID",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"manifest.json could not be parsed strictly: {exc}",
                field_path=MANIFEST_FILENAME,
            )
        )
        return ProvenanceResult(
            dossier_id=dossier_id,
            verified=False,
            local_manifest_consistent=False,
            independent_anchor_verified=False,
            hmac_verified=None,
            computed_root_sha256=None,
            expected_anchor_sha256=expected_root_sha256,
            manifest_version=None,
            findings=findings,
        )

    if not isinstance(manifest, dict):
        findings.append(
            AuditFinding(
                code="PROVENANCE_MANIFEST_SCHEMA",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message="manifest.json root must be a JSON object.",
                field_path=MANIFEST_FILENAME,
            )
        )
        return ProvenanceResult(
            dossier_id=dossier_id,
            verified=False,
            local_manifest_consistent=False,
            independent_anchor_verified=False,
            hmac_verified=None,
            computed_root_sha256=None,
            expected_anchor_sha256=expected_root_sha256,
            manifest_version=None,
            findings=findings,
        )

    manifest_version = manifest.get("manifest_version")
    manifest_dossier_id = manifest.get("dossier_id")
    manifest_files = manifest.get("files")
    claimed_root = manifest.get("manifest_root_sha256")

    if manifest_version != MANIFEST_VERSION:
        findings.append(
            AuditFinding(
                code="PROVENANCE_UNSUPPORTED_VERSION",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Unsupported manifest_version: {manifest_version!r} (expected {MANIFEST_VERSION!r}).",
                field_path="manifest.manifest_version",
            )
        )

    if manifest_dossier_id != dossier_id:
        findings.append(
            AuditFinding(
                code="PROVENANCE_DOSSIER_ID_MISMATCH",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Manifest dossier_id {manifest_dossier_id!r} does not match directory dossier_id {dossier_id!r}.",
                field_path="manifest.dossier_id",
            )
        )

    if not isinstance(manifest_files, dict) or not manifest_files:
        findings.append(
            AuditFinding(
                code="PROVENANCE_FILES_INVALID",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message="Manifest 'files' must be a non-empty mapping of relative paths to SHA-256 hex digests.",
                field_path="manifest.files",
            )
        )
        manifest_files = {}

    # Enumerate actual files on disk to detect unlisted/smuggled files or symlinks
    actual_files, walk_findings = _enumerate_dossier_files(dossier_dir)
    findings.extend(walk_findings)

    actual_digests: Dict[str, str] = {}
    verified_files: List[str] = []
    normalized_manifest_keys: Set[str] = set()

    for rel_key, expected_digest in manifest_files.items():
        if not isinstance(rel_key, str) or not isinstance(expected_digest, str):
            findings.append(
                AuditFinding(
                    code="PROVENANCE_ENTRY_MALFORMED",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Malformed manifest file entry: {rel_key!r}",
                    field_path="manifest.files",
                )
            )
            continue

        try:
            target_path = resolve_safe_path(dossier_dir, rel_key, must_exist=True)
        except SecurityBoundaryError as sec_exc:
            findings.append(
                AuditFinding(
                    code=f"PROVENANCE_{sec_exc.code}",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Manifest file entry failed confinement/existence check: {sec_exc.message}",
                    field_path=f"manifest.files[{rel_key}]",
                    evidence=sec_exc.evidence,
                )
            )
            continue

        rel_posix = target_path.relative_to(Path(os.path.realpath(dossier_dir))).as_posix()
        normalized_manifest_keys.add(rel_posix)
        try:
            if audit_snapshots is not None and rel_posix in ("quote.json", "contract.json"):
                # Hash and consume the same bounded immutable bytes. No later
                # semantic re-read may replace these authenticated inputs.
                with target_path.open("rb") as stream:
                    snapshot = stream.read(MAX_AUDIT_JSON_BYTES + 1)
                if len(snapshot) > MAX_AUDIT_JSON_BYTES:
                    findings.append(AuditFinding(
                        code="PROVENANCE_AUDIT_SNAPSHOT_TOO_LARGE", category="provenance",
                        severity=Severity.BLOCKER, blocking=True,
                        message="Required audit JSON exceeds the snapshot byte limit.",
                        field_path=rel_posix,
                    ))
                    continue
                computed_digest = hashlib.sha256(snapshot).hexdigest()
                audit_snapshots[rel_posix] = snapshot
            else:
                computed_digest = sha256_file(target_path)
        except OSError:
            findings.append(AuditFinding(
                code="PROVENANCE_FILE_READ_ERROR", category="provenance",
                severity=Severity.BLOCKER, blocking=True,
                message="Manifest-covered artifact could not be read.", field_path=rel_posix,
            ))
            continue
        actual_digests[rel_posix] = computed_digest

        if not hmac.compare_digest(computed_digest.lower(), expected_digest.lower()):
            findings.append(
                AuditFinding(
                    code="PROVENANCE_FILE_HASH_MISMATCH",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"SHA-256 mismatch for file {rel_posix!r}; file was modified after manifest creation.",
                    field_path=rel_posix,
                    evidence={
                        "expected_sha256": expected_digest,
                        "actual_sha256": computed_digest,
                    },
                )
            )
        else:
            verified_files.append(rel_posix)

    # Check for unlisted/smuggled files present in dossier directory
    extra_files = sorted(actual_files - normalized_manifest_keys)
    for extra in extra_files:
        findings.append(
            AuditFinding(
                code="PROVENANCE_UNLISTED_FILE",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Unlisted file present in dossier directory (not covered by manifest): {extra!r}",
                field_path=extra,
            )
        )

    computed_root = canonical_manifest_root(dossier_id, actual_digests) if actual_digests else None

    if not isinstance(claimed_root, str) or not computed_root or not hmac.compare_digest(
        claimed_root.lower(), computed_root.lower()
    ):
        findings.append(
            AuditFinding(
                code="PROVENANCE_LOCAL_ROOT_MISMATCH",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message="manifest_root_sha256 does not match the canonical digest of the dossier files.",
                field_path="manifest.manifest_root_sha256",
                evidence={
                    "claimed_root_sha256": claimed_root,
                    "computed_root_sha256": computed_root,
                },
            )
        )

    local_manifest_consistent = len(findings) == 0

    # --- INDEPENDENT TRUST ANCHOR VERIFICATION (CRITICAL DEFENSE AGAINST SELF-RECALCULATED MANIFESTS) ---
    resolved_anchor_sha256: Optional[str] = expected_root_sha256
    anchor_source: Optional[str] = "caller_pinned" if expected_root_sha256 else None
    independent_anchor_verified = False
    hmac_verified: Optional[bool] = None

    if resolved_anchor_sha256 is None and trust_store_path is not None:
        # Ensure trust_store_path is NOT located inside the untrusted dossier directory itself
        dossier_real = Path(os.path.realpath(dossier_dir))
        trust_real = Path(os.path.realpath(trust_store_path))
        try:
            trust_real.relative_to(dossier_real)
            findings.append(
                AuditFinding(
                    code="PROVENANCE_TRUST_STORE_NOT_INDEPENDENT",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message="Trust store cannot reside inside the untrusted dossier directory.",
                    field_path="trust_store",
                )
            )
        except ValueError:
            try:
                registry = load_trust_anchor_registry(trust_real)
                anchor_entry = registry["anchors"].get(dossier_id)
                if isinstance(anchor_entry, dict) and isinstance(anchor_entry.get("manifest_root_sha256"), str):
                    resolved_anchor_sha256 = anchor_entry["manifest_root_sha256"]
                    anchor_source = "external_trust_registry"
                elif isinstance(anchor_entry, str):
                    resolved_anchor_sha256 = anchor_entry
                    anchor_source = "external_trust_registry"
            except (OSError, ValueError, DuplicateJSONKeyError) as reg_exc:
                findings.append(
                    AuditFinding(
                        code="PROVENANCE_TRUST_STORE_ERROR",
                        category="provenance",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Unable to read external trust anchor registry: {reg_exc}",
                        field_path="trust_store",
                    )
                )

    # Check independent root hash anchor
    if resolved_anchor_sha256 is not None and computed_root is not None:
        if hmac.compare_digest(computed_root.lower(), resolved_anchor_sha256.lower()):
            independent_anchor_verified = True
        else:
            findings.append(
                AuditFinding(
                    code="PROVENANCE_TRUST_ANCHOR_MISMATCH",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=(
                        "Computed dossier root hash does NOT match the independent trust anchor. "
                        "Dossier was tampered with (even if local manifest.json was recalculated)."
                    ),
                    field_path="manifest.manifest_root_sha256",
                    evidence={
                        "anchor_source": anchor_source,
                        "expected_anchor_sha256": resolved_anchor_sha256,
                        "computed_root_sha256": computed_root,
                        "local_manifest_consistent": local_manifest_consistent,
                    },
                )
            )

    # Optional independent HMAC-SHA256 verification (out-of-band secret key)
    if hmac_secret is not None and computed_root is not None:
        claimed_hmac = manifest.get("detached_hmac_sha256")
        if not isinstance(claimed_hmac, str) or not claimed_hmac:
            hmac_verified = False
            findings.append(
                AuditFinding(
                    code="PROVENANCE_HMAC_MISSING",
                    category="provenance",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message="HMAC verification key was configured, but manifest has no detached_hmac_sha256.",
                    field_path="manifest.detached_hmac_sha256",
                )
            )
        else:
            expected_hmac = compute_root_hmac(computed_root, dossier_id, hmac_secret)
            if hmac.compare_digest(claimed_hmac.lower(), expected_hmac.lower()):
                hmac_verified = True
                if resolved_anchor_sha256 is None:
                    independent_anchor_verified = True
            else:
                hmac_verified = False
                findings.append(
                    AuditFinding(
                        code="PROVENANCE_HMAC_INVALID",
                        category="provenance",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message="Out-of-band HMAC-SHA256 verification failed; manifest was forged or altered.",
                        field_path="manifest.detached_hmac_sha256",
                    )
                )

    # Fail closed if NO independent trust reference verified the dossier
    if not independent_anchor_verified and not any(
        f.code in (
            "PROVENANCE_TRUST_ANCHOR_MISMATCH",
            "PROVENANCE_HMAC_INVALID",
            "PROVENANCE_HMAC_MISSING",
            "PROVENANCE_TRUST_STORE_ERROR",
            "PROVENANCE_TRUST_STORE_NOT_INDEPENDENT",
        )
        for f in findings
    ):
        findings.append(
            AuditFinding(
                code="PROVENANCE_MISSING_INDEPENDENT_TRUST_ANCHOR",
                category="provenance",
                severity=Severity.BLOCKER,
                blocking=True,
                message=(
                    "No independent trust anchor exists for this dossier. A self-consistent local "
                    "manifest.json is rejected by fail-closed policy."
                ),
                field_path="trust_store",
                evidence={
                    "dossier_id": dossier_id,
                    "local_manifest_consistent": local_manifest_consistent,
                },
            )
        )

    verified = (
        local_manifest_consistent
        and independent_anchor_verified
        and (hmac_verified is not False)
        and not any(f.blocking for f in findings)
    )

    return ProvenanceResult(
        dossier_id=dossier_id,
        verified=verified,
        local_manifest_consistent=local_manifest_consistent,
        independent_anchor_verified=independent_anchor_verified,
        hmac_verified=hmac_verified,
        computed_root_sha256=computed_root,
        expected_anchor_sha256=resolved_anchor_sha256,
        manifest_version=manifest_version if isinstance(manifest_version, str) else None,
        verified_files=sorted(verified_files),
        findings=findings,
    )
