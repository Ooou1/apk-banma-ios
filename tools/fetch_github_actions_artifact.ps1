# 用本机已保存的 Git 凭据下载 GitHub Actions artifact zip（需对该仓库有读权限）
param(
    [Parameter(Mandatory = $true)]
    [long]$ArtifactId,
    [string]$OutZip = ""
)

if (-not $OutZip) {
    $OutZip = Join-Path $PSScriptRoot "build\ios\artifact-$ArtifactId.zip"
}
New-Item -ItemType Directory -Force -Path (Split-Path $OutZip) | Out-Null

$credOut = cmd /c "(echo protocol=https&& echo host=github.com&& echo.) 2>nul | git credential fill" 2>&1
if (-not $credOut) { throw "git credential fill 无输出（请确认已登录 github.com）" }
$token = ($credOut | Where-Object { $_ -match '^password=' } | Select-Object -First 1) -replace '^password=', ''
if (-not $token) { throw "未拿到 GitHub token，请在 Git 凭据管理器登录 github.com" }

$url = "https://api.github.com/repos/Ooou1/apk-banma-ios/actions/artifacts/$ArtifactId/zip"
curl.exe -fSL -H "Authorization: Bearer $token" -H "Accept: application/vnd.github+json" -o $OutZip $url
Write-Host "已保存:" $OutZip