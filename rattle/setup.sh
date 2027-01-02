#!/usr/bin/env bash
set -euo pipefail

# Clone and bootstrap the pinned upstream Rattle toolchain into third_party/rattle.
PINNED_REPO="https://github.com/anthropics/rattle.git"
PINNED_COMMIT="3237c1496bb7566637d2bacf51c67d8c984d4e56"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-$ROOT/third_party/rattle}"

if [ ! -d "$DEST/.git" ]; then
    mkdir -p "$(dirname "$DEST")"
    git clone "$PINNED_REPO" "$DEST"
fi

if ! git -C "$DEST" diff --quiet HEAD; then
    echo "Refusing to reuse dirty Rattle checkout at $DEST" >&2
    exit 1
fi

git -C "$DEST" fetch --quiet origin "$PINNED_COMMIT" || true
git -C "$DEST" checkout --quiet "$PINNED_COMMIT"

ACTUAL="$(git -C "$DEST" rev-parse HEAD)"
if [ "$ACTUAL" != "$PINNED_COMMIT" ]; then
    echo "Expected Rattle commit $PINNED_COMMIT, got $ACTUAL" >&2
    exit 1
fi

STAMP="$DEST/rattle/build/.pinned-commit"
if [ ! -x "$DEST/rattle/build/rattle" ] || [ "$(cat "$STAMP" 2>/dev/null || true)" != "$PINNED_COMMIT" ]; then
    rm -f "$DEST/rattle/build/rattle" "$STAMP"
    echo "Bootstrapping Rattle compiler at $DEST/rattle (see upstream rattle/README.md)..."
    (cd "$DEST/antt" && rustup target add x86_64-unknown-linux-musl)
    (cd "$DEST/rattle" && ./bootstrap.sh)
    printf '%s\n' "$PINNED_COMMIT" > "$STAMP"
fi

echo "Pinned Rattle toolchain ready at $DEST/rattle ($PINNED_COMMIT)."
