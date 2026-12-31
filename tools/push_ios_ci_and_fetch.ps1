# 推送 iOS CI 源码到 GitHub，并提示拉取 libAdGuard.dylib 产物
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "需要 git" }

$env:GIT_AUTHOR_NAME = "xq"
$env:GIT_AUTHOR_EMAIL = "xq@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = $env:GIT_AUTHOR_NAME
$env:GIT_COMMITTER_EMAIL = $env:GIT_AUTHOR_EMAIL

git add ios/adguard_dylib .github/workflows/ios-banma-bypass.yml ios/banma_bypass tools/fetch_adguard_dylib_build.ps1 2>$null
$dirty = git status --porcelain
if ($dirty) {
    git commit -m "Build AdGuard and BanmaBypass dylibs on macOS CI"
}

Write-Host "正在拉取远端 main 并合并（可能需要你在弹窗里登录 GitHub）..."
git fetch origin main 2>&1 | Write-Host
git pull origin main --allow-unrelated-histories --no-edit 2>&1 | Write-Host

Write-Host "正在 push（若卡住请在系统/Git 凭据窗口完成登录）..."
git push -u origin main 2>&1 | Write-Host

Write-Host ""
Write-Host "推送成功后："
Write-Host "  1) 打开 https://github.com/Ooou1/apk-banma-ios/actions"
Write-Host "  2) 等最新的 Build BanmaBypass.dylib 变绿"
Write-Host "  3) 下载 Artifacts: ios-dylibs.zip"
Write-Host "  4) 运行: .\tools\fetch_adguard_dylib_build.ps1 -DylibZip `"下载路径\ios-dylibs.zip`""
Write-Host "     （zip 内应有 libAdGuard.dylib 和 BanmaBypass.dylib）"