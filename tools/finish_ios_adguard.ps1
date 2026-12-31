# 一键：Release 下载 libAdGuard.dylib（或从本地 ios-dylibs.zip 解包）
param(
    [string]$DylibZip = "",
    [switch]$SkipDownload
)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Dest = Join-Path $Root "tools\build\ios\libAdGuard.dylib"

if ($DylibZip) {
    & (Join-Path $PSScriptRoot "fetch_adguard_dylib_build.ps1") -DylibZip $DylibZip
} elseif (-not $SkipDownload) {
  if (Test-Path $Dest) { Remove-Item $Dest -Force }
  & (Join-Path $PSScriptRoot "download_libadguard_release.ps1")
} else {
    if (-not (Test-Path $Dest)) { throw "缺少 $Dest，请去掉 -SkipDownload 或提供 -DylibZip" }
}

Write-Host "`n=== 完成 ==="
Write-Host "全能签 / 注入用 dylib:" $Dest
Write-Host "若仍提示请安装最新版: 服务器执行 clear_dylib_bind.py <卡密> 并重绑本机 IDFV"