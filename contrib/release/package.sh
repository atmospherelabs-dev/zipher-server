#!/usr/bin/env bash
# Package a built zipherd binary as a release tarball.
#
#   contrib/release/package.sh <binary> <version> <arch> <outdir>
#
# Writes <outdir>/zipherd-<version>-<arch>-linux-gnu.tar.gz, whose single top
# directory holds the binary, zipherd.rev (the source commit), the licences,
# README, CHANGELOG and the systemd files. Run from the repository root.
# The archive is reproducible for the same inputs (sorted names, fixed owner
# and the commit time as mtime).
set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "usage: $0 <binary> <version> <arch> <outdir>" >&2
    exit 2
fi
binary=$1 version=$2 arch=$3 outdir=$4

case "$arch" in
    x86_64 | aarch64) ;;
    *) echo "unsupported arch: $arch" >&2; exit 2 ;;
esac
case "$version" in
    *[!A-Za-z0-9.+-]* | '') echo "bad version: $version" >&2; exit 2 ;;
esac

name="zipherd-${version}-${arch}-linux-gnu"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name/contrib/systemd" "$outdir"

install -m 0755 "$binary" "$stage/$name/zipherd"
git rev-parse HEAD > "$stage/$name/zipherd.rev"
for f in README.md CHANGELOG.md LICENSE-APACHE LICENSE-MIT THIRD-PARTY-NOTICES; do
    install -m 0644 "$f" "$stage/$name/$f"
done
install -m 0644 contrib/systemd/zipherd.service contrib/systemd/zipherd.env.example \
    "$stage/$name/contrib/systemd/"

mtime=$(git log -1 --format=%ct)
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    tar --sort=name --mtime="@${mtime}" --owner=0 --group=0 --numeric-owner \
        -C "$stage" -cf - "$name" | gzip -n -9 > "$outdir/$name.tar.gz"
else
    # Not GNU tar (a local test on macOS): same layout, not reproducible.
    tar --uid 0 --gid 0 --numeric-owner -C "$stage" -cf - "$name" | gzip -n -9 > "$outdir/$name.tar.gz"
fi
if command -v sha256sum > /dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
(cd "$outdir" && $sum "$name.tar.gz" > "$name.tar.gz.sha256")
cat "$outdir/$name.tar.gz.sha256"
