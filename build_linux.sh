#!/usr/bin/env bash
# NACGate single file (Linux x86_64) — no pip/venv download; output dist/nacgate-linux-x64
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if ! python3 -c "import PyInstaller" 2>/dev/null; then
  echo "PyInstaller is missing. Kali: sudo apt install python3-pyinstaller"
  echo "or: python3 -m pip install --break-system-packages pyinstaller"
  exit 1
fi

python3 -m PyInstaller nacgate.spec --noconfirm --clean
BIN="$ROOT/dist/nacgate-linux-x64"
if [[ ! -f "$BIN" ]]; then
  echo "Build failed: $BIN was not created"
  exit 1
fi
chmod 0755 "$BIN"
cp -f "$BIN" "$ROOT/nacgate-linux-x64"
echo ""
echo "[+] Single file: $ROOT/nacgate-linux-x64"
echo "    Run:     sudo ./nacgate-linux-x64"
echo "    Reports are written to report/ next to the binary."
