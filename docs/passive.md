# WebRev Passive

> **This is the passive edition, not the `webrev` scanner.** It installs only
> `webrev-passive`. It has no crawler, browser, probe engine or network client,
> and it does not accept `scan` or `--seed`. For the full toolkit, install the
> [CLI and TUI edition](installation.md).

WebRev Passive inspects explicitly supplied local HTML, JavaScript, JSON,
source map and WebAssembly files. It writes one JSON report to stdout with
findings and a summary per file. It reads files up to 16 MiB each. Text inputs
must be UTF-8. JavaScript and WebAssembly are parsed as data.

An endpoint in the report is a reference found in a file. The report omits
detected secret plaintext and applies credential masking to finding fields.
Review reports before sharing them because they can still contain private
paths or other source data.

## Install

### Linux x86-64

The latest published passive binary is
[passive-v0.2.1](https://github.com/MikeRoss27/RevWeb/releases/tag/passive-v0.2.1).
The installer verifies the pinned archive checksum and installs only
`webrev-passive`; it does not create a `webrev` command. Use
`webrev-passive -h` for help. Set `WEBREV_INSTALL_DIR` to choose another
directory.

```sh
curl -fsSLo install.sh https://github.com/MikeRoss27/RevWeb/releases/download/passive-v0.2.1/install.sh && sh install.sh
```

For manual installation, download the Linux archive and `SHA256SUMS` to
the same directory and verify them before extracting.
[Release files](https://github.com/MikeRoss27/RevWeb/releases/tag/passive-v0.2.1)

```sh
sha256sum -c SHA256SUMS && tar -xzf webrev-passive-0.2.1-x86_64-unknown-linux-gnu.tar.gz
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
