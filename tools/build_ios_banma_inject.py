#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一键：注入 bypass dylib → 产出待全能签/ipa 安装的包。"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IPA = ROOT / "14.0.6.ipa"
DEFAULT_DYLIB = ROOT / "tools" / "build" / "ios" / "BanmaBypass.dylib"
OUT = ROOT / "tools" / "build" / "14.0.6-banma-bypass-unsigned.ipa"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipa", type=Path, default=DEFAULT_IPA)
    ap.add_argument("--dylib", type=Path, default=DEFAULT_DYLIB)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()

    if not args.dylib.is_file():
        raise SystemExit(
            f"未找到 {args.dylib}\n"
            "在 macOS 上: cd ios/banma_bypass && make\n"
            "复制: cp .theos/obj/debug/BanmaBypass.dylib "
            f"{DEFAULT_DYLIB.parent}/"
        )

    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "inject_ipa_dylib.py"),
            "--ipa",
            str(args.ipa),
            "--dylib",
            str(args.dylib),
            "--out",
            str(args.out),
        ],
        check=True,
    )
    print("\n下一步（iPhone）:")
    print(" 1) 用全能签导入:", args.out)
    print(" 2) 选自己的证书签名安装")
    print(" 3) 设置→通用→VPN与设备管理 → 信任证书")
    print(" 4) 关 VPN / iCloud 私人接力，再打开众包登录")
    print(" 5) 仍异常时用 macOS 控制台看 [BanmaBypass] 日志，发我 mtgsig/SAKGuard 相关行")


if __name__ == "__main__":
    main()