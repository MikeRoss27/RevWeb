<#
.SYNOPSIS
Download and install the latest WebRev CLI + TUI release.
.EXAMPLE
irm https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.ps1 | iex
.EXAMPLE
.\install.ps1 -Version 0.2.1 -InstallDir C:\Tools\webrev
#>
[CmdletBinding()]
param(
    [string]$Version = $env:WEBREV_VERSION,
    [string]$InstallDir,
    [switch]$NoPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'WebRev requires 64-bit Windows.'
}

$repo = 'MikeRoss27/RevWeb'
$headers = @{ 'User-Agent' = 'webrev-installer' }

if (-not $InstallDir) {
    if ($env:WEBREV_INSTALL_DIR) {
        $InstallDir = $env:WEBREV_INSTALL_DIR
    } else {
        $InstallDir = Join-Path $env:USERPROFILE '.cargo\bin'
    }
}

if (-not $Version) {
    $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases?per_page=30" -Headers $headers
    $release = $releases |
        Where-Object { $_.tag_name -match '^v[0-9]+(\.[0-9]+)*$' -and -not $_.draft -and -not $_.prerelease } |
        Select-Object -First 1
    if (-not $release) {
        throw 'Could not determine the latest WebRev release. Set WEBREV_VERSION or pass -Version.'
    }
    $Version = $release.tag_name
}

if ($Version -notmatch '^v') {
    $Version = "v$Version"
}
if ($Version -notmatch '^v[0-9]+(\.[0-9]+)*$') {
    throw "Invalid version: $Version"
}

$number = $Version.Substring(1)
$target = 'x86_64-pc-windows-msvc'
$archive = "webrev-$number-$target.zip"
$base = "https://github.com/$repo/releases/download/$Version"
$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('webrev-' + [guid]::NewGuid().ToString('N'))

New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
try {
    $archivePath = Join-Path $tempDir $archive
    $checksumPath = "$archivePath.sha256"

    Write-Host "Downloading WebRev $Version for Windows x64..."
    Invoke-WebRequest -Uri "$base/$archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$base/$archive.sha256" -OutFile $checksumPath -UseBasicParsing

    $expected = ((Get-Content -LiteralPath $checksumPath -Raw).Trim() -split '\s+')[0]
    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
    if ($actual -ne $expected) {
        throw "Checksum mismatch for $archive."
    }

    Expand-Archive -LiteralPath $archivePath -DestinationPath $tempDir -Force
    $bundle = Join-Path $tempDir "webrev-$number-$target"
    $installer = Join-Path $bundle 'scripts\install.ps1'
    if (!(Test-Path -LiteralPath $installer -PathType Leaf)) {
        throw "Missing installer in $archive."
    }

    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $installer, '-InstallDir', $InstallDir)
    if (!$NoPath) {
        $arguments += '-AddToPath'
    }
    & powershell.exe @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Installer failed with exit code $LASTEXITCODE."
    }
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
