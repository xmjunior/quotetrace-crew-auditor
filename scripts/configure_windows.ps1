<#
.SYNOPSIS
    Configures QuoteTrace Crew Auditor MCP paths using the real absolute Windows installation directory.
.DESCRIPTION
    Generates a ready-to-use Kiro MCP configuration file (.kiro/settings/mcp.json or user-level config)
    pointing directly to the installed bin\quotetrace_mcp.py so the MCP server runs independently of the
    active working directory on Windows.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = "",
    [string]$PythonCommand = ""
)

$ErrorActionPreference = "Stop"
$InstallRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServerScript = Join-Path $InstallRoot "bin\quotetrace_mcp.py"
$DossiersRoot = Join-Path $InstallRoot "demos\dossiers"
$TrustStore = Join-Path $InstallRoot "demos\trust_store\trusted_anchors.json"
$PriorQuotes = Join-Path $InstallRoot "demos\trust_store\prior_quotes.json"

if (-not (Test-Path $ServerScript)) {
    throw "MCP entrypoint not found at $ServerScript"
}

if ([string]::IsNullOrWhiteSpace($PythonCommand)) {
    if (Get-Command "py" -ErrorAction SilentlyContinue) {
        $PythonCommand = "py"
        $ArgsList = @("-3", $ServerScript)
    } elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
        $PythonCommand = (Get-Command "python").Source
        $ArgsList = @($ServerScript)
    } else {
        throw "Python 3.10+ was not found on PATH. Install Python 3.10+ and retry."
    }
} else {
    $ArgsList = @($ServerScript)
}

$ConfigObject = @{
    mcpServers = @{
        "quotetrace-auditor" = @{
            command = $PythonCommand
            args = $ArgsList
            env = @{
                PYTHONUTF8 = "1"
                PYTHONDONTWRITEBYTECODE = "1"
                QUOTETRACE_READ_ONLY = "1"
                QUOTETRACE_DOSSIERS_ROOT = $DossiersRoot
                QUOTETRACE_TRUST_STORE = $TrustStore
                QUOTETRACE_PRIOR_QUOTES = $PriorQuotes
            }
            disabled = $false
            autoApprove = @(
                "list_authorized_dossiers",
                "verify_dossier_provenance",
                "audit_dossier",
                "get_audit_policy"
            )
        }
    }
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $InstallRoot "mcp.windows.generated.json"
}

$ParentDir = Split-Path -Parent $OutputPath
if (-not (Test-Path $ParentDir)) {
    New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
}

$ConfigObject | ConvertTo-Json -Depth 10 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "Windows Kiro MCP configuration written to: $OutputPath"
Write-Host "Install root resolved to: $InstallRoot"
