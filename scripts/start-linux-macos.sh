#!/usr/bin/env bash
# Lanceur local Linux & macOS pour NetOps TSSR Studio
# Permet d'exécuter le serveur localement sur http://localhost:3000
# avec sondes TCP réelles sur le LAN et ouverture en mode application Bureau.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

if ! command -v node >/dev/null 2>&1; then
  echo "Erreur : Node.js (>= 20) est requis pour exécuter NetOps TSSR Studio." >&2
  exit 1
fi

if [ ! -d "node_modules" ]; then
  echo "Installation des dépendances npm..."
  npm install
fi

if [ ! -d "dist" ]; then
  echo "Compilation du build de production..."
  npm run build
fi

export NODE_ENV="production"
export PORT="3000"

(
  sleep 2
  URL="http://localhost:3000"
  if [[ "$OSTYPE" == "darwin"* ]]; then
    if [ -d "/Applications/Google Chrome.app" ]; then
      open -na "Google Chrome" --args --app="$URL"
    else
      open "$URL"
    fi
  else
    if command -v google-chrome >/dev/null 2>&1; then
      google-chrome --app="$URL" >/dev/null 2>&1 &
    elif command -v chromium >/dev/null 2>&1; then
      chromium --app="$URL" >/dev/null 2>&1 &
    elif command -v microsoft-edge >/dev/null 2>&1; then
      microsoft-edge --app="$URL" >/dev/null 2>&1 &
    elif command -v xdg-open >/dev/null 2>&1; then
      xdg-open "$URL" >/dev/null 2>&1 &
    fi
  fi
) &

echo "NetOps TSSR Studio démarré sur http://localhost:3000 (Ctrl+C pour arrêter)"
exec npx tsx server.ts
