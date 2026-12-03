"""OFFLINE ADMINISTRATIVE SEALING UTILITY — NEVER EXPOSED TO AUDITOR AGENT OR MCP.

This module is strictly for trusted procurement/compliance administrators to seal
legitimate dossiers and register their independent root digests in an external
trust anchor registry located outside the dossiers directory.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .provenance import (
    MANIFEST_FILENAME,
    MANIFEST_VERSION,
    canonical_manifest_root,
    compute_root_hmac,
    sha256_file,
)


def seal_dossier(
    dossier_dir: Path,
    dossier_id: Optional[str] = None,
    trust_store_path: Optional[Path] = None,
    hmac_secret: Optional[bytes] = None,
    sealed_by: str = "quotetrace-admin-offline",
) -> Dict[str, Any]:
    """Generate manifest.json for a dossier and optionally register its independent trust anchor."""
    real_dir = Path(os.path.realpath(dossier_dir))
    if not real_dir.is_dir():
        raise FileNotFoundError(f"Dossier directory not found: {real_dir}")

    did = dossier_id or real_dir.name
    files_map: Dict[str, str] = {}

    for root, _, filenames in os.walk(real_dir, followlinks=False):
        root_path = Path(root)
        for fname in sorted(filenames):
            fpath = root_path / fname
            if fpath.is_symlink():
                raise ValueError(f"Refusing to seal symlink inside dossier: {fpath}")
            rel = fpath.relative_to(real_dir).as_posix()
            if rel == MANIFEST_FILENAME:
                continue
            files_map[rel] = sha256_file(fpath)

    if not files_map:
        raise ValueError(f"Refusing to seal empty dossier: {real_dir}")

    root_sha256 = canonical_manifest_root(did, files_map)
    sealed_at = datetime.now(timezone.utc).isoformat()

    manifest: Dict[str, Any] = {
        "manifest_version": MANIFEST_VERSION,
        "dossier_id": did,
        "sealed_at_utc": sealed_at,
        "sealed_by": sealed_by,
        "files": {k: files_map[k] for k in sorted(files_map.keys())},
        "manifest_root_sha256": root_sha256,
    }
    if hmac_secret is not None:
        manifest["detached_hmac_sha256"] = compute_root_hmac(root_sha256, did, hmac_secret)

    manifest_path = real_dir / MANIFEST_FILENAME
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if trust_store_path is not None:
        trust_real = Path(os.path.realpath(trust_store_path))
        try:
            trust_real.relative_to(real_dir)
            raise ValueError("Trust store MUST be placed outside the dossier directory.")
        except ValueError as exc:
            if "MUST be placed outside" in str(exc):
                raise

        trust_real.parent.mkdir(parents=True, exist_ok=True)
        if trust_real.is_file():
            registry = json.loads(trust_real.read_text(encoding="utf-8"))
        else:
            registry = {
                "registry_version": "1.0",
                "description": "Independent external trust anchors for QuoteTrace dossiers.",
                "anchors": {},
            }
        registry["anchors"][did] = {
            "manifest_root_sha256": root_sha256,
            "registered_at_utc": sealed_at,
            "registered_by": sealed_by,
        }
        trust_real.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OFFLINE admin tool to seal a dossier and update independent trust store."
    )
    parser.add_argument("dossier_dir", type=Path, help="Path to dossier directory")
    parser.add_argument("--dossier-id", type=str, default=None, help="Explicit dossier_id")
    parser.add_argument("--trust-store", type=Path, default=None, help="External trust_store JSON path")
    parser.add_argument("--sealed-by", type=str, default="quotetrace-admin-offline")
    args = parser.parse_args()

    manifest = seal_dossier(
        dossier_dir=args.dossier_dir,
        dossier_id=args.dossier_id,
        trust_store_path=args.trust_store,
        sealed_by=args.sealed_by,
    )
    print(json.dumps({"status": "sealed", "dossier_id": manifest["dossier_id"], "manifest_root_sha256": manifest["manifest_root_sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
