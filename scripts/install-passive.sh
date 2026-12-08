#!/bin/sh
set -eu

main() {
    # Defaults for local runs; the release workflow replaces both values.
    version=0.2.0
    archive="webrev-passive-$version-x86_64-unknown-linux-gnu.tar.gz"
    digest=f783def4157486fba74b9e60feca80477053ce6f734969191a75bdf028b20d71
    release_url="https://github.com/MikeRoss27/RevWeb/releases/download/passive-v$version"
    install_dir="${WEBREV_INSTALL_DIR:-$HOME/.local/bin}"

    if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
        printf '%s\n' 'This installer requires Linux x86-64 with glibc.' >&2
        exit 1
    fi

    mkdir -p -- "$install_dir"
    install_dir=$(CDPATH='' cd -- "$install_dir" && pwd)
    work_dir=$(mktemp -d "$install_dir/.webrev-passive.XXXXXXXX")
    trap 'rm -r -- "$work_dir"' EXIT
    trap 'exit 1' HUP INT TERM

    curl -q --proto '=https' --proto-redir '=https' -fsSL \
        -o "$work_dir/$archive" "$release_url/$archive"
    (
        cd "$work_dir"
        printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
        tar -xzf "$archive" webrev-passive
    )
    if [ "$("$work_dir/webrev-passive" --version)" != "webrev-passive $version" ]; then
        printf '%s\n' 'The downloaded executable failed its version check.' >&2
        exit 1
    fi
    mv -fT -- "$work_dir/webrev-passive" "$install_dir/webrev-passive"
    printf 'Installed %s\n' "$install_dir/webrev-passive"
    printf '%s\n' 'Installed the passive edition only; it does not provide the webrev scanner.'

    legacy_shortcut="$install_dir/webrev"
    if [ -L "$legacy_shortcut" ] && [ "$(readlink -- "$legacy_shortcut")" = webrev-passive ]; then
        rm -- "$legacy_shortcut"
        printf 'Removed the legacy WebRev Passive shortcut %s\n' "$legacy_shortcut"
    fi

    case ":$PATH:" in
        *":$install_dir:"*) printf 'Run webrev-passive -h for help.\n' ;;
        *) printf 'Run "%s/webrev-passive" -h or add %s to PATH.\n' "$install_dir" "$install_dir" ;;
    esac
}

main "$@"
