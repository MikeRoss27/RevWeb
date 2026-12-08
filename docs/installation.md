# Installation

> This guide covers the full CLI and TUI edition. The optional WebRev Passive
> edition is a separate local-file inspector: it installs only
> `webrev-passive`, does not provide `webrev`, and cannot scan URLs. See
> [passive.md](passive.md).

Install the CLI and the standalone TUI together. Static and active HTTP scans
need no browser. Dynamic scanning requires an installed Chrome/Chromium; set
`CHROME` to its executable if automatic discovery fails.

## Prebuilt binaries

Supported platforms:

- Linux x86-64 (glibc; built on Ubuntu 24.04)
- macOS Intel (`x86_64-apple-darwin`)
- macOS Apple Silicon (`aarch64-apple-darwin`)
- Windows x64 (`x86_64-pc-windows-msvc`)

No Rust toolchain is needed. Each archive contains `bin/webrev`,
`bin/webrev-tui` (with `.exe` on Windows), install scripts, this guide, the
license and `SHA256SUMS`.

### Linux and macOS

```sh
curl -fsSL https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.sh | sh
```

The installer detects the platform, downloads the matching archive, verifies
its SHA-256, and installs `webrev` and `webrev-tui` in `~/.local/bin`. It prints
the `PATH` line to add if that directory is not already in your shell path.

Inspect the script before running it:

```sh
curl -fsSLO https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.sh
less install.sh
sh install.sh
```

Pin a release or choose another directory:

```sh
curl -fsSL https://github.com/MikeRoss27/RevWeb/releases/download/v0.2.1/install.sh \
  | sh -s -- --version 0.2.1 --install-dir "$HOME/.local/bin"
```

### Windows

Open PowerShell and run:

```powershell
irm https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.ps1 | iex
```

The installer detects Windows x64, downloads the matching ZIP, verifies its
SHA-256, installs `webrev.exe` and `webrev-tui.exe` in
`%USERPROFILE%\.cargo\bin`, and adds that directory to your user `PATH`. Open a
new terminal afterwards.

Inspect the script before running it:

```powershell
irm https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.ps1 -OutFile install.ps1
notepad install.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Pin a release:

```powershell
$env:WEBREV_VERSION = '0.2.1'
irm https://github.com/MikeRoss27/RevWeb/releases/download/v0.2.1/install.ps1 | iex
```

The Windows binaries are not code-signed, so SmartScreen may warn. Verify the
SHA-256 shown by the installer, or use the manual steps below.

### Manual installation

Use these steps to verify the archive yourself, or when your platform is not
covered by the installers.

Linux x86-64:

```sh
version=0.2.1
target=x86_64-unknown-linux-gnu
base=https://github.com/MikeRoss27/RevWeb/releases/download/v$version
curl -fsSLO "$base/webrev-$version-$target.tar.gz"
curl -fsSLO "$base/webrev-$version-$target.tar.gz.sha256"
sha256sum -c "webrev-$version-$target.tar.gz.sha256"
tar -xzf "webrev-$version-$target.tar.gz"
sh "webrev-$version-$target/scripts/install.sh"
```

macOS Apple Silicon (use `x86_64-apple-darwin` on Intel):

```sh
version=0.2.1
target=aarch64-apple-darwin
base=https://github.com/MikeRoss27/RevWeb/releases/download/v$version
curl -fsSLO "$base/webrev-$version-$target.tar.gz"
curl -fsSLO "$base/webrev-$version-$target.tar.gz.sha256"
shasum -a 256 -c "webrev-$version-$target.tar.gz.sha256"
tar -xzf "webrev-$version-$target.tar.gz"
sh "webrev-$version-$target/scripts/install.sh"
```

Windows x64 (PowerShell):

```powershell
$version = '0.2.1'
$archive = "webrev-$version-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/MikeRoss27/RevWeb/releases/download/v$version"
Invoke-WebRequest "$base/$archive" -OutFile $archive
Invoke-WebRequest "$base/$archive.sha256" -OutFile "$archive.sha256"
$expected = (Get-Content "$archive.sha256" -Raw).Trim().Split()[0]
$actual = (Get-FileHash $archive -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'Checksum mismatch' }
Expand-Archive $archive -DestinationPath .
.\webrev-$version-x86_64-pc-windows-msvc\scripts\install.ps1 -AddToPath
```

The `.sha256` file contains the expected hash and the archive name. Compare the
`Get-FileHash` value with the first field before extracting. The installers
verify both staged binaries against the bundle's `SHA256SUMS` and run their
version checks before replacing either installed file. A checksum supplied with
the archive verifies integrity; publisher identity requires a separate trust
source. You can also run the binaries directly from `bin/` after verifying the
archive.

## Build from source

From a checkout, use the installer for your platform. Both installers require
Rust 1.89+, a C compiler and CMake.

Windows PowerShell:

```powershell
./scripts/install.ps1
# Optional: add the installation directory to your user PATH
./scripts/install.ps1 -AddToPath
```

Linux/macOS:

```sh
sh scripts/install.sh
```

Each script builds both binaries once using `Cargo.lock`, installs them in a
user-owned directory, then checks `--version`. No administrator access is needed
for installing the binaries. Windows defaults to `~/.cargo/bin`, Unix to
`~/.local/bin`. The Unix script prints the PATH line to add to your shell profile.
Choose another directory with `-InstallDir DIR` / `--install-dir DIR`.

Build requirements: Rust 1.89+ with Cargo, a C compiler and CMake. On Windows,
install Visual Studio Build Tools with the C++ workload and Windows SDK, plus
CMake. NASM is recommended for the TLS dependency's assembly; supported builds
can also use its bundled assembly objects. See the
[official aws-lc-rs Windows requirements](https://aws.github.io/aws-lc-rs/requirements/windows.html).
On Debian/Ubuntu the native build packages are `build-essential` and `cmake`;
on macOS use Xcode Command Line Tools and CMake. OpenSSL is not required.

If the build succeeded earlier, install those binaries without rebuilding:

```powershell
./scripts/install.ps1 -BinaryDir ./target/release
```

```sh
sh scripts/install.sh --binary-dir ./target/release
```

For maintainers, package locally after a release build:

```sh
python scripts/package.py --target x86_64-pc-windows-msvc
```

## Verify and start

```sh
webrev --version
webrev-tui --version
webrev scan --seed https://your-authorized-target.example/
webrev tui --seed https://your-authorized-target.example/
```

Default scans show a prioritized triage summary and save the full `webrev-report.json`. For active
checks use `scan --active` or press `a` in the TUI. IDOR signals need mission
authentication (`--cookie`, `--bearer` or `--header`). XSS/SQLi/IDOR findings are
signals requiring manual verification. No RCE detector is implemented.

Reports can be sent directly to another tool without creating a file:

```sh
webrev scan --seed https://your-authorized-target.example/ --format jsonl --report -
webrev scan --seed https://your-authorized-target.example/ --format urls-exact --report - | httpx
```

For missing browser errors, install Chrome/Chromium and set `CHROME`. For a
missing command after installation, open a new terminal and check PATH. For a
build error, check the native requirements above and the original Cargo error.
