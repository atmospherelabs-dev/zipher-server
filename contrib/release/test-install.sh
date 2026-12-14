#!/usr/bin/env bash
# Test install.sh against a fake release served from a local HTTP server.
#
#   contrib/release/test-install.sh            # binary install cases
#   contrib/release/test-install.sh --systemd  # also the --systemd setup
#                                              # (Linux, needs sudo; for CI)
#
# Builds release tarballs with contrib/release/package.sh around a stand-in
# binary (a script printing "zipherd <version>"), serves them the way GitHub
# Releases does (/latest redirects to /tag/<tag>, assets under
# /download/<tag>/), and checks that install.sh installs the right file and
# refuses a bad checksum, a missing asset and a wrong version.
set -euo pipefail

cd "$(dirname "$0")/../.."
root=$(pwd)
with_systemd=0
[ "${1:-}" = "--systemd" ] && with_systemd=1

tmp=$(mktemp -d)
server_pid=""
cleanup() {
    if [ -n "$server_pid" ]; then kill "$server_pid" 2> /dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT

case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) echo "unsupported test host" >&2; exit 1 ;;
esac
if [ "$arch" = x86_64 ]; then other=aarch64; else other=x86_64; fi
export ZIPHERD_INSTALL_OS=Linux # lets the binary cases run on a macOS laptop too

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok - $*"; }

# A release: tarballs for both architectures plus SHA256SUMS.
make_release() {
    local version=$1 dir="$tmp/site/download/v$1" a
    mkdir -p "$dir" "$tmp/bin-$version"
    printf '#!/bin/sh\necho "zipherd %s"\n' "${2:-$version}" > "$tmp/bin-$version/zipherd"
    chmod +x "$tmp/bin-$version/zipherd"
    for a in x86_64 aarch64; do
        contrib/release/package.sh "$tmp/bin-$version/zipherd" "$version" "$a" "$dir" > /dev/null
    done
    (cd "$dir" && cat ./*.tar.gz.sha256 > SHA256SUMS && rm ./*.tar.gz.sha256)
}
make_release 0.8.0
make_release 0.9.0
make_release 0.9.1 0.9.0-wrong # binary reports the wrong version
make_release 0.9.2
# 0.9.2's SHA256SUMS does not match its tarball.
# Change each hash's first digit (to 1 if it is 0, else to 0).
(cd "$tmp/site/download/v0.9.2" && awk '{ $1 = (substr($1, 1, 1) == "0" ? "1" : "0") substr($1, 2); print $1 "  " $2 }' \
    SHA256SUMS > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS)
mkdir -p "$tmp/site/download/v0.9.3" && cp "$tmp/site/download/v0.9.0/SHA256SUMS" "$tmp/site/download/v0.9.3/"

cat > "$tmp/server.py" << 'EOF'
import http.server, os, sys
root, latest = sys.argv[1], sys.argv[2]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=root, **k)
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.path == "/latest":
            self.send_response(302)
            self.send_header("Location", "/tag/" + latest)
            self.end_headers()
        elif self.path.startswith("/tag/"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"release page")
        else:
            super().do_GET()
    do_HEAD = do_GET
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
EOF
python3 -I "$tmp/server.py" "$tmp/site" v0.9.0 > "$tmp/port" &
server_pid=$!
for _ in $(seq 50); do [ -s "$tmp/port" ] && break; sleep 0.1; done
url="http://127.0.0.1:$(cat "$tmp/port")"

# A stand-in gh: FAKE_GH=ok (verifies), bad (attestation fails) or nologin.
mkdir -p "$tmp/gh"
cat > "$tmp/gh/gh" << 'EOF'
#!/bin/sh
case "$1 ${FAKE_GH:-}" in
    "auth nologin") exit 1 ;;
    "auth "*) exit 0 ;;
    "attestation ok") echo "verified" ;;
    *) echo "no matching attestation" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/gh/gh"
export PATH="$tmp/gh:$PATH" FAKE_GH=ok

# A local mirror is http, so it is accepted only with --attestation require.
inst() { sh "$root/install.sh" --releases-url "$url" --attestation require --yes "$@"; }

# Latest release into a user-writable prefix.
mkdir -p "$tmp/p1"
inst --prefix "$tmp/p1" > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "latest install"; }
[ "$("$tmp/p1/zipherd" --version)" = "zipherd 0.9.0" ] || fail "latest is not 0.9.0"
grep -q "SHA-256 ok" "$tmp/log" || fail "no checksum line"
grep -q '\[root\]' "$tmp/log" && fail "user-writable prefix used root"
[ "$(find "$tmp/p1" -mindepth 1)" = "$tmp/p1/zipherd" ] || fail "leftover files in prefix"
pass "latest release installs into a writable prefix without root"

# A pinned version, with and without the v prefix, upgrading in place.
inst --prefix "$tmp/p1" --version v0.8.0 > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "pinned v0.8.0"; }
[ "$("$tmp/p1/zipherd" --version)" = "zipherd 0.8.0" ] || fail "not 0.8.0"
inst --prefix "$tmp/p1" --version 0.9.0 > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "pinned 0.9.0"; }
grep -q "was: zipherd 0.8.0" "$tmp/log" || fail "previous version not reported"
pass "pinned versions install and replace the previous binary"

# A prefix that does not exist yet is created.
inst --prefix "$tmp/p2/bin" --version 0.9.0 > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "new prefix"; }
[ -x "$tmp/p2/bin/zipherd" ] || fail "new prefix not created"
pass "a missing prefix is created"

# Dry run: verifies, installs nothing.
mkdir -p "$tmp/p3"
inst --prefix "$tmp/p3" --dry-run > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "dry run"; }
[ ! -e "$tmp/p3/zipherd" ] || fail "dry run installed"
grep -q "nothing was installed" "$tmp/log" || fail "dry run message"
pass "--dry-run verifies and installs nothing"

# The other architecture is downloaded and verified but not run.
inst --prefix "$tmp/p3" --arch "$other" > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "other arch"; }
grep -q "not run on this" "$tmp/log" || fail "other arch was run"
pass "--arch $other installs without running the binary"

expect_fail() {
    local what=$1 pattern=$2
    shift 2
    if inst "$@" > "$tmp/log" 2>&1; then cat "$tmp/log"; fail "$what: succeeded"; fi
    grep -q "$pattern" "$tmp/log" || { cat "$tmp/log"; fail "$what: no '$pattern'"; }
    pass "$what is refused"
}
mkdir -p "$tmp/p4"
expect_fail "a checksum mismatch" "SHA-256 mismatch" --prefix "$tmp/p4" --version 0.9.2
expect_fail "a binary reporting another version" "expected 'zipherd 0.9.1'" --prefix "$tmp/p4" --version 0.9.1
expect_fail "a missing tarball" "download of zipherd-0.9.3" --prefix "$tmp/p4" --version 0.9.3
expect_fail "an unknown release" "download of SHA256SUMS" --prefix "$tmp/p4" --version 1.0.0
expect_fail "a malformed version" "not a release version" --prefix "$tmp/p4" --version 'latest;rm'
expect_fail "an unknown architecture" "no release build" --prefix "$tmp/p4" --arch riscv64
expect_fail "a relative prefix" "absolute path" --prefix bin
expect_fail "a --systemd prefix under /home" "ProtectHome" --prefix /home/op/bin --systemd
expect_fail "a --systemd prefix with odd characters" "may only hold" --prefix '/opt/a|b' --systemd
[ ! -e "$tmp/p4/zipherd" ] || fail "a refused install left a binary"

# A mirror is trusted only through the attestation.
mir() { sh "$root/install.sh" --releases-url "$url" --yes --prefix "$tmp/p5" "$@"; }
expect_mir_fail() {
    local what=$1 pattern=$2
    shift 2
    if mir "$@" > "$tmp/log" 2>&1; then cat "$tmp/log"; fail "$what: succeeded"; fi
    grep -q "$pattern" "$tmp/log" || { cat "$tmp/log"; fail "$what: no '$pattern'"; }
    pass "$what is refused"
}
mkdir -p "$tmp/p5"
expect_mir_fail "an http mirror without an explicit --attestation require" "not https"
expect_mir_fail "an http mirror with --attestation auto" "not https" --attestation auto
expect_mir_fail "an http mirror with --attestation skip" "not https" --attestation skip
expect_fail "an https mirror with --attestation skip" "skip is refused" \
    --releases-url "https://mirror.invalid/releases" --attestation skip
FAKE_GH=nologin expect_mir_fail "a mirror with gh logged out" "logged in" --attestation require
FAKE_GH=bad expect_mir_fail "a mirror whose attestation fails" "attestation check failed" --attestation require
mkdir -p "$tmp/nogh"
for c in sh curl tar gzip awk grep sed sha256sum shasum mktemp uname id dirname wc tr cat mkdir rm install mv; do
    if p=$(command -v "$c"); then ln -sf "$p" "$tmp/nogh/$c"; fi
done
PATH="$tmp/nogh" expect_mir_fail "a mirror without gh" "needs the GitHub CLI" --attestation require
[ ! -e "$tmp/p5/zipherd" ] || fail "a refused mirror install left a binary"
mir --attestation require > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "mirror with attestation"; }
grep -q "attestation ok" "$tmp/log" || fail "mirror attestation not checked"
pass "a mirror installs once the attestation checks out"
[ ! -e "$tmp/p4/zipherd" ] || fail "a refused install left a binary"

ZIPHERD_INSTALL_OS=Darwin expect_fail "a non-Linux host" "built for Linux" --prefix "$tmp/p4"

# Root steps are never run without a confirmation or --yes.
if sh "$root/install.sh" --releases-url "$url" --attestation require --prefix /nonexistent-root-only/bin \
    < /dev/null > "$tmp/log" 2>&1 && [ "$(id -u)" != 0 ]; then
    cat "$tmp/log"
    fail "root step ran without confirmation"
fi
if [ "$(id -u)" != 0 ]; then
    grep -q "The next steps run as root" "$tmp/log" || { cat "$tmp/log"; fail "root steps not listed"; }
    pass "root steps are listed and need confirmation"
fi

if [ "$with_systemd" = 1 ]; then
    inst --version 0.9.0 --systemd > "$tmp/log" 2>&1 || { cat "$tmp/log"; fail "systemd install"; }
    cat "$tmp/log"
    [ "$(/usr/local/bin/zipherd --version)" = "zipherd 0.9.0" ] || fail "systemd: binary"
    getent passwd zipherd > /dev/null || fail "systemd: no zipherd user"
    [ "$(sudo stat -c '%U %a' /var/lib/zipherd)" = "zipherd 700" ] || fail "systemd: datadir"
    [ "$(sudo stat -c '%U %a' /etc/zipherd/zipherd.env)" = "root 600" ] || fail "systemd: env file"
    systemctl cat zipherd.service > /dev/null || fail "systemd: unit not found"
    sudo systemd-analyze verify /usr/local/lib/systemd/system/zipherd.service || fail "systemd: unit does not verify"
    pass "--systemd creates the user, directories and a unit that verifies"
fi
echo "all install.sh tests passed"
