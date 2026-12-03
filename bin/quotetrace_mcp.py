#!/usr/bin/env python3
"""CWD-independent entrypoint for QuoteTrace Crew Auditor read-only MCP server."""

from __future__ import annotations

import sys
from pathlib import Path

INSTALL_ROOT = Path(__file__).resolve().parent.parent
if str(INSTALL_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALL_ROOT))

from quotetrace_auditor.mcp_server import main

if __name__ == "__main__":
    raise SystemExit(main())
