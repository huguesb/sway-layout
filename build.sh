#!/bin/sh
# Reproducible build: the same tag gives the same bytes, whatever the machine,
# directory or installed version of Go (1.21 or later). Go derives the version
# from git tags, so an untagged commit also depends on which tags the clone has.
#
#   ./build.sh        build the working tree into ./sway-layout
#   ./build.sh REV    build a tag or commit instead, from a clean clone
set -eu
cd "$(dirname "$0")"
out=$PWD/sway-layout

if [ $# -gt 0 ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    git clone --quiet --no-checkout . "$tmp/src"
    git -C "$tmp/src" checkout --quiet --detach "$1"
    cd "$tmp/src"
fi

# Exactly the pinned toolchain: go.mod alone would accept a newer one, or a
# distribution's variant of the same version.
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' go.mod)
if [ -z "$GOTOOLCHAIN" ]; then
    echo "build.sh: no toolchain in go.mod: this commit predates reproducible builds" >&2
    exit 1
fi
export GOTOOLCHAIN GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0
export GOFLAGS= GOEXPERIMENT= GODEBUG= GOFIPS140=off GOWORK=off GOENV=off

go build -trimpath -buildvcs=true -ldflags="-s -w" -o "$out" .
"$out" version
sha256sum "$out"
