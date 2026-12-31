#!/bin/sh
# Installs the `veribom` command on macOS and Linux:
#   curl -LsSf https://raw.githubusercontent.com/DeltaCodec/AIBOM-CLI/main/install.sh | sh
# It needs neither Python nor sudo. It installs uv (https://docs.astral.sh/uv) if it is not there, and then veribom
# in a place of its own. To remove it: uv tool uninstall veribom
# Everything is in a function, so a cut download runs nothing.
set -eu

install_veribom() {
    case "${LC_ALL:-${LANG:-}}" in pt*) pt=1 ;; *) pt=0 ;; esac
    say() { if [ "$pt" = 1 ]; then echo "$1"; else echo "$2"; fi; }
    find_uv() {
        if command -v uv 2>/dev/null; then return; fi
        if [ -x "$HOME/.local/bin/uv" ]; then echo "$HOME/.local/bin/uv"; fi
    }

    uv=$(find_uv)
    if [ -z "$uv" ]; then
        say "Instalando o uv..." "Installing uv..."
        script=$(curl -LsSf https://astral.sh/uv/install.sh) || { echo "uv could not be downloaded. See https://docs.astral.sh/uv" >&2; exit 1; }
        echo "$script" | sh
        uv=$(find_uv)
        [ -n "$uv" ] || { echo "uv was installed, but not found. Open another terminal and try again" >&2; exit 1; }
    fi

    say "Instalando o veribom..." "Installing veribom..."
    "$uv" tool install --force --upgrade "${VERIBOM_FROM:-veribom}"      # a folder or an address, to test a version
    "$uv" tool update-shell || true
    bin=$("$uv" tool dir --bin)

    echo
    case ":$PATH:" in
        *":$bin:"*) say "Pronto. Para abrir, digite: veribom" "Done. To open it, type: veribom" ;;
        *) say "Pronto. Abra outro terminal e digite: veribom" "Done. Open another terminal and type: veribom" ;;
    esac
}

install_veribom
