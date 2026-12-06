#!/bin/sh
# Installs Kinglet for the current user: the program, its icon, and its desktop entry, so it
# shows up in the app menu.
#
#   ./install-linux.sh              install into ~/.local (from a source checkout it builds first)
#   PREFIX=/usr/local sudo -E ./install-linux.sh   install for every user
#   ./install-linux.sh --uninstall  remove what it installed
set -eu

cd "$(dirname "$0")"
PREFIX="${PREFIX:-$HOME/.local}"
BIN="$PREFIX/bin/kinglet"
ICONS="$PREFIX/share/icons/hicolor"
DESKTOP="$PREFIX/share/applications/kinglet.desktop"

refresh() {
    # Let the desktop notice the change now rather than at the next login.
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$PREFIX/share/applications" || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t "$ICONS" 2>/dev/null || true
}

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$BIN" "$DESKTOP" "$ICONS/scalable/apps/kinglet.svg" "$ICONS/256x256/apps/kinglet.png"
    refresh
    echo "Removed Kinglet from $PREFIX."
    exit 0
fi

if [ -x ./kinglet ] && [ ! -f Cargo.toml ]; then
    PROGRAM=./kinglet # a release download: the program comes ready-built
else
    PROGRAM=target/release/kinglet
    if [ ! -x "$PROGRAM" ] || [ -n "$(find src assets Cargo.toml Cargo.lock -newer "$PROGRAM" 2>/dev/null | head -n 1)" ]; then
        echo "Building Kinglet (the first build also compiles libghostty and needs Zig 0.17)…"
        cargo build --release
    fi
fi

install -Dm755 "$PROGRAM" "$BIN"
install -Dm644 assets/kinglet.svg "$ICONS/scalable/apps/kinglet.svg"
install -Dm644 assets/kinglet.png "$ICONS/256x256/apps/kinglet.png"
# The menu starts the program by its full path, so it works even when $PREFIX/bin isn't on PATH.
mkdir -p "$(dirname "$DESKTOP")"
sed "s|^Exec=kinglet\$|Exec=$BIN|" assets/kinglet.desktop > "$DESKTOP"
chmod 644 "$DESKTOP"
refresh

echo "Installed Kinglet:"
echo "  program       $BIN"
echo "  icon          $ICONS/scalable/apps/kinglet.svg"
echo "  menu entry    $DESKTOP"
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "Note: $PREFIX/bin isn't on your PATH, so type the full path to start it from a terminal." ;;
esac
