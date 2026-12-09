<#
  Lanceur local Windows (PowerShell) pour NetOps TSSR Studio
  Permet d'exécuter le serveur Node/Express localement sur http://localhost:3000
  (avec sondes TCP réelles sur le LAN RFC1918 et mode fenêtre Bureau Edge/Chrome).
#>
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js (>= 20) est requis pour lancer NetOps TSSR Studio en local."
    exit 1
}

if (-not (Test-Path "node_modules")) {
    Write-Host "Installation des dépendances npm..." -ForegroundColor Cyan
    npm install
}

if (-not (Test-Path "dist")) {
    Write-Host "Compilation du build de production..." -ForegroundColor Cyan
    npm run build
}

$env:NODE_ENV = "production"
$env:PORT = "3000"

$EdgePath = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$ChromePath = "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe"

Start-Job -ScriptBlock {
    Start-Sleep -Seconds 2
    if (Test-Path $using:EdgePath) {
        Start-Process $using:EdgePath "--app=http://localhost:3000"
    } elseif (Test-Path $using:ChromePath) {
        Start-Process $using:ChromePath "--app=http://localhost:3000"
    } else {
        Start-Process "http://localhost:3000"
    }
} | Out-Null

Write-Host "NetOps TSSR Studio démarré sur http://localhost:3000 (Ctrl+C pour arrêter)" -ForegroundColor Green
npx tsx server.ts
