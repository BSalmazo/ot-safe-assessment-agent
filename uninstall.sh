#!/usr/bin/env bash
# Remove only this installer's application files; preserve operator data.
set -euo pipefail
data=${OTSAFE_DATA_DIR:-${XDG_DATA_HOME:-"$HOME/.local/share"}/otsafe}
bin=${OTSAFE_BIN_DIR:-"$HOME/.local/bin"}
if (($#)); then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi
if [[ -d "$data/versions" ]]; then
    versions=$(cd -- "$data/versions" && pwd -P)
    entry="$bin/otsafe"
    if [[ -L "$entry" ]]; then
        old=$(readlink -f -- "$entry" || true)
        case "$old" in
            "$versions/"*/bin/otsafe) rm -- "$entry" ;;
        esac
    fi
    for directory in "$versions"/rc1.* "$versions"/rc2.* "$versions"/rc3.* "$versions"/rc4.* "$versions"/rc5.* "$versions"/rc6.* "$versions"/rc7.* "$versions"/rc8.* "$versions"/rc9.* "$versions"/rc10.* "$versions"/rc11.* "$versions"/rc12.* "$versions"/rc13.* "$versions"/rc14.* "$versions"/rc15.* "$versions"/rc16.* "$versions"/rc17.* "$versions"/rc18.*; do
        if [[ -d "$directory" && ! -L "$directory" && -f "$directory/.otsafe-managed" ]]; then
            rm -rf -- "$directory"
        fi
    done
fi
printf 'Managed application copies removed. Local configuration and reports were preserved.\n'
