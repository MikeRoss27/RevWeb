#!/bin/sh
# Source checkout: build once, install CLI + TUI. Bundles use their bin/ directly.
set -eu
project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
install_dir="${HOME}/.local/bin"
binary_dir=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --install-dir|--binary-dir)
            [ "$#" -ge 2 ] || { echo "Missing value for $1" >&2; exit 1; }
            case "$1" in
                --install-dir) install_dir=$2 ;;
                --binary-dir) binary_dir=$2 ;;
            esac
            shift 2 ;;
        -h|--help)
            echo 'Usage: sh scripts/install.sh [--install-dir DIR] [--binary-dir DIR]'; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done
if [ -z "$binary_dir" ]; then
    if [ -d "$project_root/bin" ]; then
        binary_dir="$project_root/bin"
    else
        for tool in cargo rustc cmake; do
            command -v "$tool" >/dev/null 2>&1 || {
                echo "Missing $tool. See docs/installation.md (Rust 1.89+, C compiler, CMake)." >&2; exit 1;
            }
        done
        rustc --version | awk '{split($2,v,"."); exit !(v[1]>1 || (v[1]==1 && v[2]>=89))}' || {
            echo 'Rust 1.89+ required. Run rustup update stable.' >&2; exit 1;
        }
        target_dir=${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}
        case "$target_dir" in
            /*) ;;
            *) target_dir="$project_root/$target_dir" ;;
        esac
        (cd "$project_root" && cargo build --release --locked --target-dir "$target_dir" --package webrev-cli --package webrev-tui)
        binary_dir="$target_dir/release"
    fi
fi
binary_dir=$(CDPATH='' cd -- "$binary_dir" && pwd)
manifest="$(dirname -- "$binary_dir")/SHA256SUMS"
verify_manifest=false
if [ -f "$manifest" ]; then
    verify_manifest=true
    if command -v sha256sum >/dev/null 2>&1; then
        hash_file() { sha256sum < "$1"; }
    elif command -v shasum >/dev/null 2>&1; then
        hash_file() { shasum -a 256 < "$1"; }
    else
        echo 'A SHA-256 tool (sha256sum or shasum) is required to verify the bundle.' >&2
        exit 1
    fi
elif [ "$binary_dir" = "$project_root/bin" ]; then
    echo "Missing bundle checksum manifest: $manifest" >&2
    exit 1
fi

mkdir -p -- "$install_dir"
install_dir=$(CDPATH='' cd -- "$install_dir" && pwd)
staging_dir=$(mktemp -d "$install_dir/.webrev-install.XXXXXXXX")
trap 'rm -r -- "$staging_dir"' EXIT
trap 'exit 1' HUP INT TERM
for name in webrev webrev-tui; do
    [ -f "$binary_dir/$name" ] || { echo "Missing binary: $binary_dir/$name" >&2; exit 1; }
    [ ! -d "$install_dir/$name" ] || { echo "Destination is a directory: $install_dir/$name" >&2; exit 1; }
    install -m 755 "$binary_dir/$name" "$staging_dir/$name"
    if "$verify_manifest"; then
        expected=$(awk -v name="bin/$name" '
            $2 == name { count++; hash = $1 }
            END {
                if (count != 1 || length(hash) != 64 || hash !~ /^[[:xdigit:]]+$/) exit 1
                print tolower(hash)
            }
        ' "$manifest") || { echo "Missing/invalid/ambiguous checksum: $name" >&2; exit 1; }
        actual=$(hash_file "$staging_dir/$name")
        [ "${actual%% *}" = "$expected" ] || { echo "Checksum mismatch: $name" >&2; exit 1; }
    fi
done
# Both staged copies must run successfully before either installed binary is replaced.
for name in webrev webrev-tui; do
    "$staging_dir/$name" --version || { echo "Version check failed: $name" >&2; exit 1; }
done
if [ "$binary_dir" != "$install_dir" ]; then
    for name in webrev webrev-tui; do
        mv -f -- "$staging_dir/$name" "$install_dir/$name"
    done
fi
echo "Installed CLI + TUI in $install_dir"
case ":$PATH:" in
    *":$install_dir:"*) ;;
    *) printf 'Add to your shell profile: export PATH="%s:$PATH"\n' "$install_dir" ;;
esac
echo 'Static scans are ready. Dynamic scans need Chrome/Chromium (CHROME can point to it).'
