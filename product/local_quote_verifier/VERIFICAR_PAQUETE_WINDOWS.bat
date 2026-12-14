@echo off
setlocal
cd /d "%~dp0"
if not exist "SHA256SUMS.txt" (
  echo ERROR: falta SHA256SUMS.txt
  pause
  exit /b 1
)
set "MB_VERIFY_ROOT=%~dp0"
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';$root=$env:MB_VERIFY_ROOT;$bad=0;Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS.txt') -Encoding UTF8 | ForEach-Object { if ($_ -match '^([a-fA-F0-9]{64})  (.+)$') {$expected=$matches[1].ToLowerInvariant();$relative=$matches[2];$f=Join-Path $root $relative;if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {Write-Host ('FALTA: '+$relative);$bad++}else{$actual=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant();if($actual -ne $expected){Write-Host ('CAMBIADO: '+$relative);$bad++}}} }; if($bad -gt 0){Write-Host ('FALLO: '+$bad+' archivos sin verificar');exit 1};Write-Host 'PASS: todos los archivos listados coinciden con SHA256SUMS.txt';exit 0"
if errorlevel 1 (
  echo Verificacion de integridad FALLIDA. No alteres el paquete.
  pause
  exit /b 1
)
endlocal
