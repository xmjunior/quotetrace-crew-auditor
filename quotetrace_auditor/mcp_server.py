"""Read-only MCP (Model Context Protocol) JSON-RPC 2.0 stdio server for QuoteTrace.

Design guarantees:
  - Pure Python stdlib (zero external dependencies; native Windows/Linux/macOS support).
  - Working-directory independent: resolves installation root via Path(__file__).resolve().
  - Strictly read-only tool surface: NEVER imports or exposes sealing, signing, write,
    delete, or shell execution capabilities.
  - Supports both newline-delimited JSON-RPC (MCP stdio) and Content-Length framing.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .auditor import QuoteTraceAuditor
from .security import PROMPT_INJECTION_LIMITATION_NOTICE, SecurityBoundaryError

SERVER_NAME = "quotetrace-crew-auditor"
PROTOCOL_VERSION = "2024-11-05"

INSTALL_ROOT = Path(__file__).resolve().parent.parent


def _resolve_env_path(env_var: str, default_rel: Path) -> Path:
    raw = os.environ.get(env_var, "").strip()
    if raw:
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = INSTALL_ROOT / p
        return Path(os.path.realpath(p))
    return Path(os.path.realpath(INSTALL_ROOT / default_rel))


def _load_hmac_secret() -> Optional[bytes]:
    key_file = os.environ.get("QUOTETRACE_HMAC_KEY_FILE", "").strip()
    if key_file:
        p = Path(key_file).expanduser()
        if not p.is_absolute():
            p = INSTALL_ROOT / p
        if p.is_file():
            return p.read_bytes().strip()
    raw_secret = os.environ.get("QUOTETRACE_HMAC_SECRET", "").strip()
    if raw_secret:
        return raw_secret.encode("utf-8")
    return None


def build_auditor_from_env() -> QuoteTraceAuditor:
    dossiers_root = _resolve_env_path("QUOTETRACE_DOSSIERS_ROOT", Path("demos") / "dossiers")
    trust_store_path = _resolve_env_path(
        "QUOTETRACE_TRUST_STORE",
        Path("demos") / "trust_store" / "trusted_anchors.json",
    )
    prior_quotes_path = _resolve_env_path(
        "QUOTETRACE_PRIOR_QUOTES",
        Path("demos") / "trust_store" / "prior_quotes.json",
    )
    hmac_secret = _load_hmac_secret()
    return QuoteTraceAuditor(
        dossiers_root=dossiers_root,
        trust_store_path=trust_store_path,
        hmac_secret=hmac_secret,
        prior_quotes_registry_path=prior_quotes_path,
    )


# Strictly read-only MCP tool definitions
READ_ONLY_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_authorized_dossiers",
        "description": "List dossier IDs available inside the configured authorized dossiers root directory (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "verify_dossier_provenance",
        "description": "Verify SHA-256 file integrity and independent external trust anchor for an authorized dossier (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dossier_id": {
                    "type": "string",
                    "description": "Identifier of an authorized dossier inside dossiers_root.",
                },
            },
            "required": ["dossier_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "audit_dossier",
        "description": (
            "Run full deterministic read-only provenance, financial, quantity, currency, duplicity, "
            "contractual, and security-boundary audit on an authorized dossier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dossier_id": {
                    "type": "string",
                    "description": "Identifier of an authorized dossier inside dossiers_root.",
                },
            },
            "required": ["dossier_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "read_dossier_artifact",
        "description": (
            "Read a single text artifact strictly confined inside an authorized dossier. "
            "Blocks path traversal, absolute paths, drive letters, UNC paths, and symlinks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dossier_id": {
                    "type": "string",
                    "description": "Authorized dossier identifier.",
                },
                "relative_path": {
                    "type": "string",
                    "description": "Relative file path strictly inside the dossier directory.",
                },
            },
            "required": ["dossier_id", "relative_path"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_audit_policy",
        "description": "Return active read-only security posture, confinement roots, and integrity verification policy.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class QuoteTraceMCPServer:
    """JSON-RPC 2.0 stdio MCP server exposing strictly read-only auditing tools."""

    def __init__(self, auditor: Optional[QuoteTraceAuditor] = None) -> None:
        self.auditor = auditor or build_auditor_from_env()

    def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        if name == "list_authorized_dossiers":
            dossiers = self.auditor.list_authorized_dossiers()
            return {"dossiers": dossiers, "count": len(dossiers)}, False

        if name == "verify_dossier_provenance":
            dossier_id = arguments.get("dossier_id", "")
            result = self.auditor.verify_provenance(
                dossier_id=dossier_id,
            )
            return result.to_dict(), False

        if name == "audit_dossier":
            dossier_id = arguments.get("dossier_id", "")
            demo_root = (INSTALL_ROOT / "demos" / "dossiers").resolve()
            demo_mode = self.auditor.dossiers_root == demo_root
            ref_date = date(2026, 6, 15) if demo_mode else datetime.now(timezone.utc).date()
            report = self.auditor.audit_dossier(dossier_id=dossier_id, reference_date=ref_date)
            payload = report.to_dict()
            payload["audit_reference_date"] = ref_date.isoformat()
            payload["evaluation_mode"] = "SYNTHETIC_HISTORICAL_REPLAY" if demo_mode else "LIVE_UTC_DATE"
            return payload, False

        if name == "read_dossier_artifact":
            dossier_id = arguments.get("dossier_id", "")
            relative_path = arguments.get("relative_path", "")
            artifact = self.auditor.read_artifact(
                dossier_id=dossier_id,
                relative_path=relative_path,
            )
            return artifact, False

        if name == "get_audit_policy":
            return {
                "server_name": SERVER_NAME,
                "version": __version__,
                "install_root": str(INSTALL_ROOT),
                "read_only_mode": True,
                "sealing_or_write_tools_exposed": False,
                "exposed_tools": [t["name"] for t in READ_ONLY_TOOLS],
                "independent_trust_anchor_mandatory": True,
                "path_confinement_enforced": True,
                "prompt_injection_policy": PROMPT_INJECTION_LIMITATION_NOTICE,
            }, False

        raise KeyError(f"Unknown or forbidden tool: {name!r}")

    def handle_request(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        jsonrpc = message.get("jsonrpc")
        method = message.get("method")
        req_id = message.get("id")
        params = message.get("params") or {}

        # Notifications (no id) do not receive a JSON-RPC response
        if req_id is None and method and method.startswith("notifications/"):
            return None

        if jsonrpc != "2.0" or not isinstance(method, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."},
            }

        if method == "initialize":
            client_proto = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = client_proto if isinstance(client_proto, str) else PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": READ_ONLY_TOOLS}}

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "tools/call requires 'name' string."},
                }
            tool_name = params["name"]
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "'arguments' must be an object."},
                }
            # Tool inputs are not trusted sources of integrity anchors.
            spec = next((t for t in READ_ONLY_TOOLS if t["name"] == tool_name), None)
            if spec is not None:
                schema = spec["inputSchema"]
                fields = schema.get("properties", {})
                if (set(arguments) - set(fields) or
                    set(schema.get("required", [])) - set(arguments) or
                    any(not isinstance(v, str) for v in arguments.values())):
                    return {"jsonrpc": "2.0", "id": req_id,
                            "error": {"code": -32602, "message": "Unexpected, missing or invalid tool arguments. Trust anchors are configured outside the agent."}}
            try:
                payload, is_error = self._call_tool(tool_name, arguments)
            except SecurityBoundaryError as sec_exc:
                payload = {
                    "error_code": sec_exc.code,
                    "message": sec_exc.message,
                    "evidence": sec_exc.evidence,
                    "blocked_by_security_boundary": True,
                }
                is_error = True
            except KeyError as key_exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": str(key_exc)},
                }
            except Exception as exc:
                payload = {"error_code": "INTERNAL_ERROR", "message": str(exc)}
                is_error = True

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=False),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": is_error,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _read_message(stdin_buf: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """Read either a Content-Length framed message or newline-delimited JSON-RPC line."""
    while True:
        line_bytes = stdin_buf.readline()
        if not line_bytes:
            return None, "jsonl"
        stripped = line_bytes.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            content_length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(content_length)
            if not body:
                return None, "lsp"
            return json.loads(body.decode("utf-8")), "lsp"

        return json.loads(stripped.decode("utf-8")), "jsonl"


def _write_message(stdout_buf: Any, message: Dict[str, Any], mode: str) -> None:
    encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if mode == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stdout_buf.write(header + encoded)
    else:
        stdout_buf.write(encoded + b"\n")
    stdout_buf.flush()


def main() -> int:
    server = QuoteTraceMCPServer()
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        try:
            msg, mode = _read_message(stdin_buf)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(stdout_buf, err_resp, "jsonl")
            continue

        if msg is None:
            break

        response = server.handle_request(msg)
        if response is not None:
            _write_message(stdout_buf, response, mode)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
