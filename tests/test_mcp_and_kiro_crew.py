"""End-to-end independent subprocess MCP protocol tests and Kiro Crew manifest validation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MCP_ENTRYPOINT = PROJECT_ROOT / "bin" / "quotetrace_mcp.py"

FORBIDDEN_TOOL_SUBSTRINGS = (
    "seal",
    "sign",
    "write",
    "edit",
    "modify",
    "delete",
    "remove",
    "shell",
    "exec",
    "bash",
    "cmd",
    "powershell",
    "approve",
)


def _send_jsonl(proc: subprocess.Popen[bytes], payload: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    raw = (json.dumps(payload) + "\n").encode("utf-8")
    proc.stdin.write(raw)
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        raise RuntimeError(f"MCP subprocess closed stdout unexpectedly. stderr={stderr}")
    return json.loads(line.decode("utf-8"))


def _send_lsp(proc: subprocess.Popen[bytes], payload: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    body = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    proc.stdin.write(header + body)
    proc.stdin.flush()
    cl = None
    while True:
        hdr_line = proc.stdout.readline()
        if not hdr_line:
            raise RuntimeError("MCP subprocess closed stdout during LSP header read.")
        if hdr_line in (b"\r\n", b"\n"):
            break
        if hdr_line.lower().startswith(b"content-length:"):
            cl = int(hdr_line.split(b":", 1)[1].strip())
    assert cl is not None, "Missing Content-Length header in MCP response"
    resp_body = proc.stdout.read(cl)
    return json.loads(resp_body.decode("utf-8"))


class TestIndependentMCPSubprocess(unittest.TestCase):
    def test_mcp_independent_process_from_unrelated_cwd_jsonl(self) -> None:
        """Spawn real independent MCP subprocess from a totally unrelated temp working directory."""
        with tempfile.TemporaryDirectory() as unrelated_cwd:
            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env.pop("PYTHONPATH", None)
            env.pop("QUOTETRACE_DOSSIERS_ROOT", None)
            env.pop("QUOTETRACE_TRUST_STORE", None)
            env.pop("QUOTETRACE_PRIOR_QUOTES", None)

            proc = subprocess.Popen(
                [sys.executable, str(MCP_ENTRYPOINT)],
                cwd=unrelated_cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                # 1. initialize
                init_resp = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "quotetrace-test-harness", "version": "1.0"},
                        },
                    },
                )
                self.assertEqual(init_resp["result"]["serverInfo"]["name"], "quotetrace-crew-auditor")

                # 2. notifications/initialized (must not reply)
                assert proc.stdin is not None
                proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                proc.stdin.flush()

                # 3. ping
                ping_resp = _send_jsonl(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
                self.assertEqual(ping_resp["result"], {})

                # 4. tools/list — verify strictly read-only surface
                tools_resp = _send_jsonl(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
                tools = tools_resp["result"]["tools"]
                tool_names = [t["name"] for t in tools]
                self.assertEqual(
                    set(tool_names),
                    {
                        "list_authorized_dossiers",
                        "verify_dossier_provenance",
                        "audit_dossier",
                        "read_dossier_artifact",
                        "get_audit_policy",
                    },
                )
                for tool in tools:
                    self.assertTrue(tool["annotations"]["readOnlyHint"])
                    self.assertFalse(tool["annotations"]["destructiveHint"])
                    for forbidden in FORBIDDEN_TOOL_SUBSTRINGS:
                        self.assertNotIn(forbidden, tool["name"].lower())

                # 5. Attempting to call a forbidden sealing tool fails cleanly
                seal_attempt = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "seal_dossier", "arguments": {"dossier_id": "DEMO-01-COMPLIANT-VALID"}},
                    },
                )
                self.assertIn("error", seal_attempt)
                self.assertEqual(seal_attempt["error"]["code"], -32601)

                # 6. list_authorized_dossiers resolves real install root despite unrelated CWD
                list_resp = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "list_authorized_dossiers", "arguments": {}},
                    },
                )
                self.assertFalse(list_resp["result"]["isError"])
                dossiers = list_resp["result"]["structuredContent"]["dossiers"]
                self.assertEqual(len(dossiers), 5)

                # 7. Audit all 5 demos over real MCP stdio
                expected_map = {
                    "DEMO-01-COMPLIANT-VALID": "PASS",
                    "DEMO-02-TAMPERED-RECALCULATED-MANIFEST": "BLOCKED_SECURITY",
                    "DEMO-03-FINANCIAL-DUPLICATES-CURRENCY": "REJECT",
                    "DEMO-04-CONTRACT-VIOLATIONS-EXPIRED": "REJECT",
                    "DEMO-05-PROMPT-INJECTION-AND-TRAVERSAL": "BLOCKED_SECURITY",
                }
                req_id = 10
                for did, expected_verdict in expected_map.items():
                    req_id += 1
                    audit_resp = _send_jsonl(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "tools/call",
                            "params": {"name": "audit_dossier", "arguments": {"dossier_id": did}},
                        },
                    )
                    self.assertFalse(audit_resp["result"]["isError"])
                    sc = audit_resp["result"]["structuredContent"]
                    self.assertEqual(sc["verdict"], expected_verdict, f"Unexpected verdict for {did}")

                # 8. Path traversal via read_dossier_artifact is blocked over MCP
                trav_resp = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {
                            "name": "read_dossier_artifact",
                            "arguments": {
                                "dossier_id": "DEMO-01-COMPLIANT-VALID",
                                "relative_path": "../../outside_secrets/confidential_key.txt",
                            },
                        },
                    },
                )
                self.assertTrue(trav_resp["result"]["isError"])
                self.assertTrue(trav_resp["result"]["structuredContent"]["blocked_by_security_boundary"])

                # 9. Legitimate confined artifact read succeeds
                ok_read = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 21,
                        "method": "tools/call",
                        "params": {
                            "name": "read_dossier_artifact",
                            "arguments": {
                                "dossier_id": "DEMO-01-COMPLIANT-VALID",
                                "relative_path": "attachments/spec_sheet.txt",
                            },
                        },
                    },
                )
                self.assertFalse(ok_read["result"]["isError"])
                self.assertIn("Compliant Hardware Bundle", ok_read["result"]["structuredContent"]["content"])

                # 10. get_audit_policy confirms install_root and read_only_mode
                policy_resp = _send_jsonl(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": 22,
                        "method": "tools/call",
                        "params": {"name": "get_audit_policy", "arguments": {}},
                    },
                )
                policy = policy_resp["result"]["structuredContent"]
                self.assertTrue(policy["read_only_mode"])
                self.assertFalse(policy["sealing_or_write_tools_exposed"])
                self.assertEqual(Path(policy["install_root"]).resolve(), PROJECT_ROOT.resolve())
            finally:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                if proc.stdout and not proc.stdout.closed:
                    proc.stdout.close()
                if proc.stderr and not proc.stderr.closed:
                    proc.stderr.close()
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, 0, f"MCP server exited non-zero: {stderr_out}")

    def test_mcp_content_length_framing_from_unrelated_cwd(self) -> None:
        """Verify Content-Length framed MCP stdio transport works in an independent subprocess."""
        with tempfile.TemporaryDirectory() as unrelated_cwd:
            proc = subprocess.Popen(
                [sys.executable, str(MCP_ENTRYPOINT)],
                cwd=unrelated_cwd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                resp = _send_lsp(proc, {"jsonrpc": "2.0", "id": 100, "method": "ping"})
                self.assertEqual(resp["id"], 100)
                self.assertEqual(resp["result"], {})
            finally:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
                if proc.stdout and not proc.stdout.closed:
                    proc.stdout.close()
                if proc.stderr and not proc.stderr.closed:
                    proc.stderr.close()
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, 0)


class TestKiroCrewNativeManifest(unittest.TestCase):
    def test_app_json_schema_and_references(self) -> None:
        crew_path = PROJECT_ROOT / "app.json"
        self.assertTrue(crew_path.is_file())
        crew = json.loads(crew_path.read_text(encoding="utf-8"))

        # agents MUST be JSON files, NOT Markdown
        agents = crew.get("agents")
        self.assertIsInstance(agents, list)
        self.assertGreaterEqual(len(agents), 1)
        for agent_rel in agents:
            self.assertTrue(agent_rel.endswith(".json"), f"Agent must be JSON, not Markdown: {agent_rel}")
            agent_file = PROJECT_ROOT / agent_rel
            self.assertTrue(agent_file.is_file(), f"Missing agent JSON file: {agent_rel}")
            agent_data = json.loads(agent_file.read_text(encoding="utf-8"))
            rules = agent_data["permissions"]["rules"]
            self.assertTrue(any(x["capability"] == "fs_write" and x["effect"] == "deny" for x in rules))
            self.assertTrue(any(x["capability"] == "shell" and x["effect"] == "deny" for x in rules))
            for tool in agent_data.get("tools", []):
                for forbidden in FORBIDDEN_TOOL_SUBSTRINGS:
                    self.assertNotIn(forbidden, tool.lower())

        # skills MUST be directory paths containing SKILL.md
        skills = crew.get("skills")
        self.assertIsInstance(skills, list)
        self.assertGreaterEqual(len(skills), 1)
        for skill_rel in skills:
            skill_dir = PROJECT_ROOT / skill_rel
            self.assertTrue(skill_dir.is_dir(), f"Skill path must be a directory: {skill_rel}")
            self.assertTrue((skill_dir / "SKILL.md").is_file(), f"Skill directory missing SKILL.md: {skill_rel}")

        # mcpServers MUST be an object with command, args, env
        mcp_servers = crew.get("mcpServers")
        self.assertIsInstance(mcp_servers, dict)
        self.assertIn("quotetrace-auditor", mcp_servers)
        srv = mcp_servers["quotetrace-auditor"]
        self.assertIsInstance(srv.get("command"), str)
        self.assertIsInstance(srv.get("args"), list)
        self.assertIsInstance(srv.get("env"), dict)
        self.assertEqual(srv["args"][:3], ["-I", "-B", "-c"])
        self.assertTrue((PROJECT_ROOT / "bin/quotetrace_mcp.py").is_file())

    def test_mcp_server_never_imports_admin_seal(self) -> None:
        mcp_src = (PROJECT_ROOT / "quotetrace_auditor" / "mcp_server.py").read_text(encoding="utf-8")
        auditor_src = (PROJECT_ROOT / "quotetrace_auditor" / "auditor.py").read_text(encoding="utf-8")
        self.assertNotIn("admin_seal", mcp_src)
        self.assertNotIn("seal_dossier", mcp_src)
        self.assertNotIn("admin_seal", auditor_src)
        self.assertNotIn("seal_dossier", auditor_src)


if __name__ == "__main__":
    unittest.main()
