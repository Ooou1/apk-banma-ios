# 从 GitHub Actions 产物注入 IPA（全能签用）
# 用法:
#   .\tools\fetch_dylib_and_inject.ps1 -DylibZip "C:\Downloads\BanmaBypass-dylib.zip"
param(
    [Parameter(Mandatory = $true)]
    [string]$DylibZip
)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$IosDir = Join-Path $Root "tools\build\ios"
$IpaIn  = Join-Path $Root "tools\build\14.0.6.ipa"
if (-not (Test-Path $IpaIn)) { $IpaIn = Join-Path $Root "14.0.6.ipa" }
$Out    = Join-Path $Root "tools\build\14.0.6-banma-bypass-unsigned.ipa"

New-Item -ItemType Directory -Force -Path $IosDir | Out-Null
Expand-Archive -Path $DylibZip -DestinationPath $IosDir -Force
$dy = Get-ChildItem $IosDir -Recurse -Filter BanmaBypass.dylib | Select-Object -First 1
if (-not $dy) { throw "zip 里没有 BanmaBypass.dylib" }
$destDy = Join-Path $IosDir "BanmaBypass.dylib"
if ($dy.FullName -ne (Resolve-Path $destDy -ErrorAction SilentlyContinue)) {
    Copy-Item $dy.FullName $destDy -Force
}

python (Join-Path $Root "tools\inject_ipa_dylib.py") `
    --ipa $IpaIn `
    --dylib (Join-Path $IosDir "BanmaBypass.dylib") `
    --out $Out

Write-Host "完成，全能签导入:" $Out