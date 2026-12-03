# Windows Native Setup & Verification Guide

QuoteTrace Crew Auditor is implemented in pure Python 3.10+ standard library with zero third-party runtime dependencies, providing native compatibility on Windows 10/11 without WSL.

## Prerequisites
- Windows 10 or Windows 11
- Python 3.10+ installed with the `py` launcher or `python` on `PATH`
- PowerShell 5.1+ or PowerShell 7+

## Step 1: Extract the Package
Extract `QUOTETRACE_CREW_AUDITOR_FINAL.zip` to a permanent local path, for example:
`C:\Tools\quotetrace_crew_auditor`

## Step 2: Generate CWD-Independent Kiro MCP Configuration
Run the PowerShell setup script from any directory:

```powershell
powershell -File "C:\Tools\quotetrace_crew_auditor\scripts\configure_windows.ps1"
```

To write directly into a workspace `.kiro\settings\mcp.json`:

```powershell
powershell -File "C:\Tools\quotetrace_crew_auditor\scripts\configure_windows.ps1" `
  -OutputPath "C:\Path\To\Workspace\.kiro\settings\mcp.json"
```

### Why the MCP Server Works Independently of Working Directory
- `bin\quotetrace_mcp.py` computes `INSTALL_ROOT = Path(__file__).resolve().parent.parent` and prepends it to `sys.path`.
- `quotetrace_auditor\mcp_server.py` resolves default paths (`demos\dossiers`, `demos\trust_store\trusted_anchors.json`, `demos\trust_store\prior_quotes.json`) relative to `INSTALL_ROOT`, never `os.getcwd()`.
- `bin\quotetrace_mcp.bat` resolves its own directory via `%~dp0` and invokes `py -3` (falling back to `python`).

## Step 3: Run Verification Suite on Windows
```powershell
powershell -File "C:\Tools\quotetrace_crew_auditor\scripts\verify_windows.ps1"
```

This compiles all Python modules, runs the full `unittest` suite (including launching `bin\quotetrace_mcp.py` as an independent subprocess from `%TEMP%`), and executes all 5 demonstration dossiers.

## Step 4: Kiro Crew Lab Validation Note
This package was built and tested in an isolated Python runtime without an authentic Kiro Crew desktop/CLI host. Final integration validation against a real Kiro Crew installation must be executed in your Windows/Kiro lab environment.


**LAB2 1.0.1:** agent MCP requests cannot supply an expected root; anchors are configured by the trusted operator outside the agent. Bundled demo MCP audits explicitly replay June 15, 2026 (synthetic historical evaluation); external dossier roots use the current UTC date. This does not establish authenticated supplier provenance. Crew runtime installation and agent policy enforcement remain unverified.
