@echo off
setlocal
cd /d "%~dp0"
if not exist "index.html" (
  echo ERROR: falta index.html. Extrae el ZIP completo en una carpeta.
  pause
  exit /b 1
)
if not exist "src\engine.js" (
  echo ERROR: falta el motor de auditoria. No se abre una aplicacion incompleta.
  pause
  exit /b 1
)
if not exist "src\ui.js" (
  echo ERROR: falta el modulo de interfaz. No se abre una aplicacion incompleta.
  pause
  exit /b 1
)
echo Abriendo el verificador local. No se necesitan claves, servidor ni instalaciones.
start "" "%~dp0index.html"
endlocal
