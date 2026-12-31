#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 BanmaBypass.dylib 注入 14.0.6.ipa（主程序 LC_LOAD_DYLIB + Frameworks 拷贝）。

需要: pip install lief

示例:
  python tools/inject_ipa_dylib.py ^
    --ipa 14.0.6.ipa ^
    --dylib tools/build/ios/BanmaBypass.dylib ^
    --out tools/build/14.0.6-inject.ipa
"""
from __future__ import annotations

import argparse
import io
import shutil
import tempfile
import zipfile
from pathlib import Path

try:
    import lief
except ImportError as e:
    raise SystemExit("请先: pip install lief") from e

APP_BIN = Path("Payload/banma_iOS_crowdsource.app/banma_iOS_crowdsource")
DYLIB_FRAMEWORK_PATH = "@executable_path/Frameworks/BanmaBypass.dylib"
DYLIB_ZIP_PATH = "Payload/banma_iOS_crowdsource.app/Frameworks/BanmaBypass.dylib"


def inject_macho(macho: Path, install_name: str) -> None:
    parsed = lief.parse(str(macho))
    if parsed is None:
        raise SystemExit("无法解析 Mach-O: " + str(macho))
    parsed.add_library(install_name)
    parsed.write(str(macho))
    rebuilt = lief.parse(str(macho))
    if rebuilt is None:
        raise SystemExit("注入后无法重新解析 Mach-O")
    lib_names: list[str] = []
    for lib in rebuilt.libraries:
        name = getattr(lib, "name", None)
        if name is None:
            name = str(lib)
        lib_names.append(name)
    if install_name not in lib_names and not any(
        install_name in n or n.endswith("BanmaBypass.dylib") for n in lib_names
    ):
        raise SystemExit("LC_LOAD_DYLIB 注入失败: " + ", ".join(lib_names[:8]))


def repack_ipa(ipa_in: Path, apk_out: Path, dylib: Path, work: Path) -> None:
    with zipfile.ZipFile(ipa_in, "r") as zin:
        zin.extractall(work)
    app = work / APP_BIN.parent
    fw = app / "Frameworks"
    fw.mkdir(exist_ok=True)
    shutil.copy2(dylib, fw / "BanmaBypass.dylib")
    inject_macho(work / APP_BIN, DYLIB_FRAMEWORK_PATH)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for p in sorted(work.rglob("*")):
            if p.is_file():
                arc = p.relative_to(work).as_posix()
                zout.write(p, arc)
    apk_out.write_bytes(buf.getvalue())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipa", type=Path, required=True)
    ap.add_argument("--dylib", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if not args.dylib.is_file():
        raise SystemExit("缺少 dylib，请先在 Mac 上编译 ios/banma_bypass (make)")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        repack_ipa(args.ipa, args.out, args.dylib, Path(td))
    print("written:", args.out, args.out.stat().st_size)


if __name__ == "__main__":
    main()