# Builds dist\NSMK Library.exe (Windows, single file, no console window).
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File build_desktop.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path .venv)) { py -3.12 -m venv .venv }
.\.venv\Scripts\python.exe -m pip install --quiet -r requirements-desktop.txt pyinstaller==6.22.3

.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name "NSMK Library" `
    --add-data "nsmk/templates;nsmk/templates" `
    --add-data "nsmk/static;nsmk/static" `
    --add-data "nsmk/schema.sql;nsmk" `
    run_desktop.py

Write-Host "Built: $PSScriptRoot\dist\NSMK Library.exe"
