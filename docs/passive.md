# WebRev Passive

Version 0.2.2 adds a Linux shortcut so `webrev -h` works on a fresh
installation. The shortcut launches the passive executable.

WebRev Passive inspects explicitly supplied local HTML, JavaScript, JSON,
source map and WebAssembly files. It writes one JSON report to stdout with
findings and a summary per file. It reads files up to 16 MiB each. Text inputs
must be UTF-8. JavaScript and WebAssembly are parsed as data.

The executable has no crawler, browser, probe engine or network client. An
endpoint in the report is a reference found in a file. The report omits
detected secret plaintext and applies credential masking to finding fields.
Review reports before sharing them because they can still contain private
paths or other source data.

## Install

### Linux x86-64

The installer verifies the pinned archive checksum before replacing the
executable in `~/.local/bin`. It adds a `webrev` shortcut when the name is
free and preserves existing executables and links. Use `webrev-passive -h`
for help. Set `WEBREV_INSTALL_DIR` to choose another directory.

```sh
curl -fsSLo install.sh https://github.com/MikeRoss27/RevWeb/releases/download/passive-v0.2.2/install.sh && sh install.sh
```

For manual installation, download the Linux archive and `SHA256SUMS` to
the same directory and verify them before extracting. [Release files](https://github.com/MikeRoss27/RevWeb/releases/tag/passive-v0.2.2)

```sh
sha256sum -c SHA256SUMS && tar -xzf webrev-passive-0.2.2-x86_64-unknown-linux-gnu.tar.gz
```

### Windows x64

Download the Windows ZIP and its `.sha256` file from the release. Compare
the value from `Get-FileHash -Algorithm SHA256 <zip-file>` to the downloaded
checksum, then extract the ZIP. Run `.\webrev-passive.exe --version` in the
extracted directory.

## Use

```sh
webrev-passive ./index.html ./app.js > report.json
```

The source archive attached to the tag contains a standalone Cargo workspace.
Build it with `cargo build --release --locked -p webrev-passive`.
