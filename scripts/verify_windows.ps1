<#
.SYNOPSIS
    Runs Python compilation check, full unit/security/MCP test suite, and demo runner on Windows.
#>
$ErrorActionPreference = "Stop"
$InstallRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$PyExe = if (Get-Command "py" -ErrorAction SilentlyContinue) { "py" } else { "python" }
$PyPrefix = if ($PyExe -eq "py") { @("-3") } else { @() }

Write-Host "[1/3] Compiling all Python source files..."
& $PyExe @PyPrefix -m compileall -q (Join-Path $InstallRoot "quotetrace_auditor") (Join-Path $InstallRoot "bin") (Join-Path $InstallRoot "tests") (Join-Path $InstallRoot "scripts")

Write-Host "[2/3] Running full test suite (including independent subprocess MCP from %TEMP%)..."
Push-Location $InstallRoot
try {
    & $PyExe @PyPrefix -m unittest discover -s tests -p "test_*.py" -v
    Write-Host "[3/3] Running 5 demonstration dossiers..."
    & $PyExe @PyPrefix (Join-Path $InstallRoot "scripts\run_demos.py")
} finally {
    Pop-Location
}
Write-Host "ALL WINDOWS VERIFICATION CHECKS PASSED."
