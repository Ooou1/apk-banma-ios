# 从 GitHub Actions 产物解包 libAdGuard.dylib
# 用法: .\tools\fetch_adguard_dylib_build.ps1 -DylibZip "C:\Downloads\AdGuard-dylib.zip"
param(
    [Parameter(Mandatory = $true)]
    [string]$DylibZip
)

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$IosDir = Join-Path $Root "tools\build\ios"
New-Item -ItemType Directory -Force -Path $IosDir | Out-Null

$Stage = Join-Path $env:TEMP ("adguard-dylib-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Stage | Out-Null
try {
    Expand-Archive -Path $DylibZip -DestinationPath $Stage -Force
    $dy = Get-ChildItem $Stage -Recurse -Filter "libAdGuard.dylib" | Select-Object -First 1
    if (-not $dy) { $dy = Get-ChildItem $Stage -Recurse -Filter "AdGuard.dylib" | Select-Object -First 1 }
    if (-not $dy) { throw "zip 里没有 libAdGuard.dylib / AdGuard.dylib" }
    $dest = Join-Path $IosDir "libAdGuard.dylib"
    Copy-Item $dy.FullName $dest -Force
    Write-Host "已写出:" $dest
    $bb = Get-ChildItem $Stage -Recurse -Filter "BanmaBypass.dylib" | Select-Object -First 1
    if ($bb) {
        $bbDest = Join-Path $IosDir "BanmaBypass.dylib"
        Copy-Item $bb.FullName $bbDest -Force
        Write-Host "已写出:" $bbDest
    }
    Write-Host "全能签 / inject: 用 tools\inject_ipa_dylib.py --dylib 指向上述文件"
}
finally {
    Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue
}