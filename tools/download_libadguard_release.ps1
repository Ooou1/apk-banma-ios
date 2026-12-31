# 从 GitHub Releases 拉取 libAdGuard.dylib（无需 Actions artifact 权限）
param(
    [string]$Repo = "Ooou1/apk-banma-ios",
    [string]$Tag = "libAdGuard-latest",
    [string]$AssetName = "libAdGuard.dylib",
    [int]$WaitMinutes = 25
)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$OutDir = Join-Path $Root "tools\build\ios"
$Dest = Join-Path $OutDir $AssetName
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$url = "https://github.com/$Repo/releases/download/$Tag/$AssetName"
$deadline = (Get-Date).AddMinutes($WaitMinutes)

Write-Host "目标:" $Dest
Write-Host "URL:" $url

while ($true) {
    try {
        curl.exe -fSL -o $Dest $url
        if ((Test-Path $Dest) -and (Get-Item $Dest).Length -gt 1000) {
            Write-Host "已下载, 大小:" (Get-Item $Dest).Length "bytes"
            exit 0
        }
    } catch {
        # curl -f prints to stderr; continue retry
    }
    if ((Get-Date) -gt $deadline) {
        throw "超时：Release 尚无 $AssetName。请在 Actions 跑完后重试，或手动下载 zip 后执行 .\tools\fetch_adguard_dylib_build.ps1"
    }
    Write-Host "等待 CI Release ... 30s"
    Start-Sleep -Seconds 30
}