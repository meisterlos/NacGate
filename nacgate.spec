# PyInstaller — single-file Linux: nacgate-linux-x64
#   ./build_linux.sh
from __future__ import annotations

from pathlib import Path

from PyInstaller.building.api import COLLECT, EXE, PYZ
from PyInstaller.building.build_main import Analysis
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve()
SRC = ROOT / "src"
datas: list = []
binaries: list = []
hiddenimports: list = []

for pkg in ("scapy", "jinja2", "requests", "urllib3", "charset_normalizer", "dns", "psutil", "certifi"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

hiddenimports += [
    h for h in collect_submodules("nacgate") if not h.startswith("nacgate.gui")
]
datas += [
    (str(SRC / "nacgate" / "templates"), "nacgate/templates"),
    (str(SRC / "nacgate" / "assets"), "nacgate/assets"),
]

exe_name = "nacgate-linux-x64"

a = Analysis(
    [str(SRC / "nacgate" / "__main__.py")],
    pathex=[str(SRC)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "customtkinter",
        "tkinter",
        "matplotlib",
        "numpy",
        "PIL",
        "IPython",
        "pytest",
        "pygame",
        "nacgate.gui",
        "psutil.tests",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=exe_name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
