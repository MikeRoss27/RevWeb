# WebRev Passive

WebRev Passive inspects explicitly supplied local HTML, JavaScript, JSON,
source map and WebAssembly files. It writes one JSON report to stdout with
findings and a summary per file. It reads files up to 16 MiB each. Text inputs
must be UTF-8. JavaScript and WebAssembly are parsed as data.

The executable has no crawler, browser, probe engine or network client. An
endpoint in the report is a reference found in a file. The report omits
detected secret plaintext and applies credential masking to finding fields.
Review reports before sharing them because they can still contain private
paths or other source data.

## Use

The release supplies the `webrev-passive` executable for Linux x86-64 with
glibc. Download and verify the archive in an empty directory.
[Passive release](https://github.com/MikeRoss27/RevWeb/releases/tag/passive-v0.2.0)

```sh
(
  set -eu
  release=https://github.com/MikeRoss27/RevWeb/releases/download/passive-v0.2.0
  curl -q --proto '=https' --proto-redir '=https' -fsSLO \
    "$release/webrev-passive-0.2.0-x86_64-unknown-linux-gnu.tar.gz"
  curl -q --proto '=https' --proto-redir '=https' -fsSLO "$release/SHA256SUMS"
  sha256sum -c SHA256SUMS
  tar -xzf webrev-passive-0.2.0-x86_64-unknown-linux-gnu.tar.gz
  ./webrev-passive --version
  ./webrev-passive ./index.html ./app.js > report.json
)
```

The source archive attached to the tag contains a standalone Cargo workspace.
Build it with `cargo build --release --locked -p webrev-passive`.
