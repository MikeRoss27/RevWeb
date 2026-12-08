#!/bin/sh
# Download and install a WebRev CLI + TUI release.
#
# Usage:
#   curl -fsSL https://github.com/MikeRoss27/RevWeb/releases/latest/download/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --version 0.2.2
#
# Environment:
#   WEBREV_VERSION       Release to install (default: latest full release)
#   WEBREV_INSTALL_DIR   Installation directory (default: ~/.local/bin)
set -eu

repo=MikeRoss27/RevWeb
version=${WEBREV_VERSION:-}
install_dir=${WEBREV_INSTALL_DIR:-"$HOME/.local/bin"}

usage() {
    cat <<'EOF'
Usage: install.sh [--version VERSION] [--install-dir DIR]

Environment:
  WEBREV_VERSION       Release to install (default: latest full release)
  WEBREV_INSTALL_DIR   Installation directory (default: ~/.local/bin)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo 'Missing value for --version' >&2; exit 1; }
            version=$2
            shift 2
            ;;
        --install-dir)
            [ "$#" -ge 2 ] || { echo 'Missing value for --install-dir' >&2; exit 1; }
            install_dir=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

command -v curl >/dev/null 2>&1 || {
    echo 'curl is required. Install curl or download a release manually.' >&2
    exit 1
}

os=$(uname -s)
case "$os" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *)
        echo "Unsupported operating system: $os" >&2
        echo "Download a release manually: https://github.com/$repo/releases" >&2
        exit 1
        ;;
esac

arch=$(uname -m)
case "$arch" in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=aarch64 ;;
    *)
        echo "Unsupported architecture: $arch" >&2
        echo "Download a release manually: https://github.com/$repo/releases" >&2
        exit 1
        ;;
esac

case "$os/$arch" in
    linux/x86_64) target=x86_64-unknown-linux-gnu ;;
    macos/x86_64) target=x86_64-apple-darwin ;;
    macos/aarch64) target=aarch64-apple-darwin ;;
    *)
        echo "No prebuilt archive for $os/$arch." >&2
        echo "See https://github.com/$repo/releases or build from source." >&2
        exit 1
        ;;
esac

if [ -z "$version" ]; then
    version=$(curl -fsSL "https://api.github.com/repos/$repo/releases?per_page=30" \
        | sed -n 's/.*"tag_name": *"\(v[0-9][0-9.]*\)".*/\1/p' \
        | head -n 1)
    [ -n "$version" ] || {
        echo 'Could not determine the latest release. Set WEBREV_VERSION or pass --version.' >&2
        exit 1
    }
fi

case "$version" in
    v*) tag=$version ;;
    *) tag=v$version ;;
esac
number=${tag#v}

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/webrev.XXXXXXXX")
trap 'rm -rf "$work_dir"' EXIT
trap 'exit 1' HUP INT TERM

archive="webrev-$number-$target.tar.gz"
release_url="https://github.com/$repo/releases/download/$tag"

echo "Downloading WebRev $tag for $target..."
curl -fsSL -o "$work_dir/$archive" "$release_url/$archive"
curl -fsSL -o "$work_dir/$archive.sha256" "$release_url/$archive.sha256"

(
    cd "$work_dir"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$archive.sha256"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -c "$archive.sha256"
    else
        echo 'A SHA-256 tool (sha256sum or shasum) is required.' >&2
        exit 1
    fi
)

tar -xzf "$work_dir/$archive" -C "$work_dir"
bundle="$work_dir/webrev-$number-$target"
[ -f "$bundle/scripts/install.sh" ] || {
    echo "Missing installer in $archive" >&2
    exit 1
}

sh "$bundle/scripts/install.sh" --install-dir "$install_dir"
