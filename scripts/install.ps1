<#
.SYNOPSIS
Build and install both webrev binaries, or install a downloaded local bundle.
.EXAMPLE
./scripts/install.ps1
.EXAMPLE
./scripts/install.ps1 -BinaryDir ./target/release -InstallDir ./tools
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:USERPROFILE '.cargo\bin'),
    [string]$BinaryDir,
    [switch]$AddToPath
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$bundleBin = Join-Path $projectRoot 'bin'

if (!$BinaryDir) {
    if (Test-Path -LiteralPath $bundleBin -PathType Container) {
        $BinaryDir = $bundleBin
    } else {
        foreach ($tool in @('cargo', 'rustc', 'cmake')) {
            if (!(Get-Command $tool -ErrorAction SilentlyContinue)) {
                throw "Missing $tool. See docs/installation.md (Rust 1.89+, Visual Studio C++ build tools, CMake)."
            }
        }
        $rustOutput = & rustc --version
        if ($LASTEXITCODE -ne 0 -or $rustOutput -notmatch 'rustc (\d+\.\d+\.\d+)') {
            throw 'Cannot determine the Rust version.'
        }
        if ([version]$Matches[1] -lt [version]'1.89.0') {
            throw 'Rust 1.89+ is required. Run rustup update stable.'
        }
        $targetDir = $env:CARGO_TARGET_DIR
        if (!$targetDir) { $targetDir = $env:CARGO_BUILD_TARGET_DIR }
        if (!$targetDir) { $targetDir = 'target' }
        Push-Location $projectRoot
        try {
            & cargo build --release --locked --target-dir $targetDir --package webrev-cli --package webrev-tui
            if ($LASTEXITCODE -ne 0) {
                throw 'Build failed. Check Visual Studio C++ tools/CMake/NASM; see docs/installation.md.'
            }
            $BinaryDir = (Resolve-Path -LiteralPath (Join-Path $targetDir 'release')).Path
        } finally { Pop-Location }
    }
}
$BinaryDir = (Resolve-Path -LiteralPath $BinaryDir).Path
$manifest = Join-Path (Split-Path $BinaryDir -Parent) 'SHA256SUMS'
$manifestLines = $null
if (Test-Path -LiteralPath $manifest -PathType Leaf) {
    $manifestLines = @(Get-Content -LiteralPath $manifest)
} elseif ($BinaryDir -eq $bundleBin) {
    throw "Missing bundle checksum manifest: $manifest"
}

[void](New-Item -ItemType Directory -Path $InstallDir -Force)
$InstallDir = (Resolve-Path -LiteralPath $InstallDir).Path
$stagingDir = Join-Path $InstallDir ('.webrev-install.' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $stagingDir)
$names = @('webrev.exe', 'webrev-tui.exe')
try {
    foreach ($name in $names) {
        $source = Join-Path $BinaryDir $name
        $staged = Join-Path $stagingDir $name
        $destination = Join-Path $InstallDir $name
        if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing binary: $source" }
        if (Test-Path -LiteralPath $destination -PathType Container) { throw "Destination is a directory: $destination" }
        Copy-Item -LiteralPath $source -Destination $staged
        if ($null -ne $manifestLines) {
            $pattern = '^([0-9a-f]{64})  bin/' + [regex]::Escape($name) + '$'
            $entry = @($manifestLines | Where-Object { $_ -match $pattern })
            if ($entry.Count -ne 1) { throw "Missing, invalid or ambiguous checksum: $name" }
            $expected = $entry[0].Substring(0, 64)
            if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash -ne $expected) {
                throw "Checksum mismatch: $name"
            }
        }
    }

    # Validate both staged files before modifying either installed executable.
    foreach ($name in $names) {
        $staged = Join-Path $stagingDir $name
        try {
            & $staged --version
        } catch {
            throw "Version check failed: $name. $($_.Exception.Message)"
        }
        if ($LASTEXITCODE -ne 0) { throw "Version check failed: $name (exit $LASTEXITCODE)" }
    }
    if ($BinaryDir -ne $InstallDir) {
        foreach ($name in $names) {
            $staged = Join-Path $stagingDir $name
            $destination = Join-Path $InstallDir $name
            if (Test-Path -LiteralPath $destination -PathType Leaf) {
                $backup = Join-Path $stagingDir "$name.previous"
                [IO.File]::Replace($staged, $destination, $backup)
            } else {
                [IO.File]::Move($staged, $destination)
            }
        }
    }
} finally {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force
}
if ($AddToPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($InstallDir -notin ($userPath -split ';')) {
        [Environment]::SetEnvironmentVariable('Path', "$InstallDir;$userPath", 'User')
    }
    if ($InstallDir -notin ($env:Path -split ';')) { $env:Path = "$InstallDir;$env:Path" }
}
Write-Host "Installed CLI + TUI in $InstallDir"
if ($InstallDir -notin ($env:Path -split ';')) {
    Write-Host 'Add this directory to PATH, or rerun with -AddToPath. Open a new terminal afterwards.'
}
Write-Host 'Static scans are ready. Dynamic scans additionally need Chrome/Chromium (CHROME can point to it).'
