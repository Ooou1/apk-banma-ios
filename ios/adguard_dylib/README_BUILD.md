# libAdGuard.dylib 编译（必须用 macOS）

本机 Windows **不能**编 arm64 iOS dylib。源码与 CI 已放在仓库：

- 源码：`ios/adguard_dylib/AdGuardDylib.m`
- 工作流：`.github/workflows/ios-adguard-dylib.yml`
- 产物名：**AdGuard-dylib** → `libAdGuard.dylib`

## 方式 A：GitHub Actions（推荐）

1. 把 `ios/adguard_dylib/` 和 `.github/workflows/ios-adguard-dylib.yml` 推到 `https://github.com/Ooou1/apk-banma-ios`（或你的 AdGuard 仓库根目录放 `AdGuardDylib.m` + 原 workflow）。
2. GitHub → **Actions** → **Build AdGuard.dylib** → **Run workflow**。
3. 跑完后打开该 run → **Artifacts** → 下载 **AdGuard-dylib.zip**。
4. 在本机：

```powershell
.\tools\fetch_adguard_dylib_build.ps1 -DylibZip "下载路径\AdGuard-dylib.zip"
```

得到：`F:\AI\apk\tools\build\ios\libAdGuard.dylib`

## 方式 B：自有 Mac + Theos

```bash
export THEOS=~/theos
cd ios/adguard_dylib
make
# 产物在 .theos/.../AdGuard.dylib
```