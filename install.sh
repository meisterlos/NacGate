#!/usr/bin/env bash
# NACGate — Kali Linux system install (no venv)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this script as root:"
  echo "  sudo ./install.sh"
  exit 1
fi

if ! grep -qi kali /etc/os-release 2>/dev/null; then
  echo "[!] Warning: this script is written for Kali Linux (/etc/os-release)."
fi

echo "[*] Installing packages (--no-upgrade: will not upgrade installed versions)..."
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-upgrade --no-install-recommends \
  python3 python3-pip python3-tk libpcap-dev \
  || {
    echo "[*] Updating package index for missing packages (only if needed)..."
    apt-get update -qq
    apt-get install -y --no-install-recommends python3 python3-pip python3-tk libpcap-dev
  }

PIP_FLAGS=()
if python3 -m pip install --help 2>&1 | grep -q break-system-packages; then
  PIP_FLAGS+=(--break-system-packages)
fi

echo "[*] Installing NACGate (--force-reinstall over any older version)..."
python3 -m pip install --force-reinstall --no-cache-dir "${PIP_FLAGS[@]}" "$ROOT"

cat > /usr/local/bin/nacgate <<EOF
#!/usr/bin/env bash
set -euo pipefail
export NACGATE_HOME="$ROOT"
export PYTHONPATH="\$NACGATE_HOME/src\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m nacgate "\$@"
EOF
chmod 0755 /usr/local/bin/nacgate

echo ""
echo "[+] Source install complete (development)."
echo "    Product delivery is a single file:  sudo ./nacgate-linux-x64"
echo "    Build:                              ./build_linux.sh"
echo "    Source:                             sudo ./nacgate"
echo "    Reports:                            $ROOT/report/"
command -v nacgate || true
ls -l /usr/local/bin/nacgate 2>/dev/null || true
