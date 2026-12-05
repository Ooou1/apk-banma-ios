# 推到 GitHub 并编译 BanmaBypass.dylib

本机若无 `gh`、未登录 GitHub，用网页即可。

## 1. 新建 GitHub 仓库

网页： [https://github.com/new](https://github.com/new) → 仓库名例如 `apk-banma-ios` → 选 **Private**。

## 2. 上传代码（首次）

在本机 `F:\AI\apk` PowerShell：

```powershell
cd F:\AI\apk
git init
git add .github/workflows/ios-banma-bypass.yml ios/banma_bypass tools/inject_ipa_dylib.py tools/fetch_dylib_and_inject.ps1 tools/build_ios_banma_inject.py ios/README_全能签.md
git commit -m "Add iOS BanmaBypass CI"
git branch -M main
git remote add origin https://github.com/你的用户名/apk-banma-ios.git
git push -u origin main
```

（也可把整个 `F:\AI\apk` 推上去；`14.0.6.ipa` 太大可不要 `git add`，留在本机 `tools\build\14.0.6.ipa`。）

## 3. 跑 Actions

仓库 → **Actions** → **Build BanmaBypass.dylib** → **Run workflow** → 等约 5–10 分钟绿色。

## 4. 下载产物

该次运行页面最下方 **Artifacts** → **BanmaBypass-dylib.zip**。

## 5. 本机打注入 IPA

```powershell
cd F:\AI\apk
.\tools\fetch_dylib_and_inject.ps1 -DylibZip "下载路径\BanmaBypass-dylib.zip"
```

产物：`tools\build\14.0.6-banma-bypass-unsigned.ipa` → **全能签** 签名安装。