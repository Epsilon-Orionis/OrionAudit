#!/bin/bash
cd "$(dirname "$0")" || exit 1

if ! command -v python3 >/dev/null 2>&1; then
  echo "======================================================================"
  echo " [!] Python 3 n'est pas installé sur ce Mac."
  echo "     Téléchargez Python ici : https://www.python.org/downloads/"
  echo ""
  echo " [!] Python 3 is not installed on this Mac."
  echo "     Download Python at: https://www.python.org/downloads/"
  echo "======================================================================"
  echo ""
  read -r -p "Appuyez sur Entrée pour fermer / Press Enter to close..."
  exit 1
fi

python3 scanner.py
echo ""
read -r -p "Appuyez sur Entrée pour fermer / Press Enter to close..."
