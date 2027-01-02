#!/usr/bin/env bash
set -euo pipefail

# Clone and bootstrap the pinned upstream Rattle toolchain into third_party/rattle.
# Prerequisites (per upstream rattle/README.md): x86-64 Linux with AVX2, 32 GiB RAM,
# git, gcc, rustup, and Bazel 9.
PINNED_REPO="https://github.com/anthropics/rattle.git"
PINNED_COMMIT="3237c1496bb7566637d2bacf51c67d8c984d4e56"
PINNED_COMPILER_SHA256="f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-$ROOT/third_party/rattle}"

require_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Missing required tool '$1' (needed to clone/bootstrap Rattle; see rattle/README.md)" >&2
        exit 1
    fi
}

require_tool git
require_tool sha256sum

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

COMPILER="$DEST/rattle/build/rattle"
compiler_matches() {
    [ -x "$COMPILER" ] && [ "$(sha256sum "$COMPILER" | awk '{print $1}')" = "$PINNED_COMPILER_SHA256" ]
}

if ! compiler_matches; then
    require_tool gcc
    require_tool rustup
    rm -f "$COMPILER"
    echo "Bootstrapping Rattle compiler at $DEST/rattle (see upstream rattle/README.md)..."
    (cd "$DEST/antt" && rustup target add x86_64-unknown-linux-musl)
    (cd "$DEST/rattle" && ./bootstrap.sh)
    if ! compiler_matches; then
        echo "Bootstrapped compiler sha256 did not match pinned $PINNED_COMPILER_SHA256" >&2
        exit 1
    fi
fi

echo "Pinned Rattle toolchain ready at $DEST/rattle ($PINNED_COMMIT)."
