[CmdletBinding()]
param(
    [ValidateSet('x64', 'ARM64')]
    [string]$Architecture = 'x64',
    [string]$Version = 'v1.19.34',
    [string]$OutputDirectory = 'bin\core',
    [string]$ExpectedSha256 = ''
)

$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not [IO.Path]::IsPathRooted($OutputDirectory)) {
    $OutputDirectory = Join-Path $root $OutputDirectory
}

$pinnedArchiveSha256 = @{
    'v1.19.34|x64'   = 'cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79'
    'v1.19.34|ARM64' = '076cb04a21377675bcf009b8d1dd83006ce2464aa537e37bce1faf6d3504f554'
}

$assetMap = @{
    'x64'   = "mihomo-windows-amd64-compatible-$Version.zip"
    'ARM64' = "mihomo-windows-arm64-$Version.zip"
}

$assetName = $assetMap[$Architecture]
$downloadUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$Version/$assetName"
$licenseUrl = "https://raw.githubusercontent.com/MetaCubeX/mihomo/$Version/LICENSE"
$cacheDir = Join-Path $root 'build\deps\mihomo'
New-Item -ItemType Directory -Path $cacheDir, $OutputDirectory -Force | Out-Null

$zipPath = Join-Path $cacheDir $assetName
$licenseCachePath = Join-Path $cacheDir "$Version-LICENSE"

if (-not (Test-Path -LiteralPath $zipPath)) {
    Write-Host "Downloading $downloadUrl ..."
    curl.exe -fsSL -o $zipPath $downloadUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $downloadUrl" }
}
if (-not (Test-Path -LiteralPath $licenseCachePath)) {
    Write-Host "Downloading $licenseUrl ..."
    curl.exe -fsSL -o $licenseCachePath $licenseUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $licenseUrl" }
}

$pinKey = "$Version|$Architecture"
if ($pinnedArchiveSha256.ContainsKey($pinKey)) {
    $expectedZipSha = $pinnedArchiveSha256[$pinKey]
    $actualZipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualZipSha -ne $expectedZipSha) {
        Remove-Item -LiteralPath $zipPath -Force
        throw "Archive SHA-256 mismatch for ${zipPath}: expected $expectedZipSha, got $actualZipSha"
    }
}

$extractDir = Join-Path $cacheDir ("extract-" + $Version + "-" + $Architecture)
if (Test-Path -LiteralPath $extractDir) {
    Remove-Item -LiteralPath $extractDir -Recurse -Force
}
Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

$exeSrc = Get-ChildItem -Path $extractDir -Filter 'mihomo*.exe' | Select-Object -First 1
if (-not $exeSrc) {
    throw "mihomo executable not found inside $zipPath"
}

$mihomoDst = Join-Path $OutputDirectory 'mihomo.exe'
Copy-Item -LiteralPath $exeSrc.FullName -Destination $mihomoDst -Force
Copy-Item -LiteralPath $licenseCachePath -Destination (Join-Path $OutputDirectory 'LICENSE') -Force

$mihomoSha = (Get-FileHash -LiteralPath $mihomoDst -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256) -and $mihomoSha -ne $ExpectedSha256.ToLowerInvariant()) {
    Remove-Item -LiteralPath $mihomoDst -Force
    throw "mihomo.exe SHA-256 mismatch: expected $ExpectedSha256, got $mihomoSha"
}

# Write sibling mihomo.exe.sha256 so VerifyCoreBinary() validates core\mihomo.exe at runtime.
Set-Content -LiteralPath "$mihomoDst.sha256" -Value "$mihomoSha  mihomo.exe" -Encoding ASCII
Write-Host "Prepared mihomo $Version ($Architecture): $mihomoDst"
Write-Host "SHA-256: $mihomoSha"
