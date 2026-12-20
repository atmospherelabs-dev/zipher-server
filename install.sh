#!/bin/sh
# Install zipherd from a GitHub release on Linux (x86_64 or aarch64).
#
# Download it and read it before running it:
#
#   curl -fsSLO https://raw.githubusercontent.com/atmospherelabs-dev/zipher-server/main/install.sh
#   less install.sh
#   sh install.sh --help
#
# What it does, in order:
#   1. picks the release (--version, or the latest) and the tarball for this
#      machine's architecture;
#   2. downloads the tarball and SHA256SUMS into a temporary directory and
#      checks the tarball's SHA-256 against SHA256SUMS;
#   3. if the GitHub CLI (gh) is installed and logged in, checks the
#      tarball's build provenance attestation (--attestation require makes
#      that mandatory, --attestation skip turns it off; a --releases-url
#      other than GitHub's always requires it);
#   4. checks that the binary runs here and reports the expected version;
#   5. installs it as <prefix>/zipherd (default /usr/local/bin);
#   6. with --systemd only: creates the `zipherd` system user, the data
#      directory /var/lib/zipherd (mode 700), /etc/zipherd for secrets, and
#      the systemd unit, then reloads systemd. It does not start anything.
#
# Steps that need root are listed first and run through sudo (or directly
# when run as root) only after you confirm, or with --yes. --dry-run shows
# them without running them.
#
# It never asks for, reads or stores a seed phrase or wallet passphrase:
# `zipherd init` does that, and you run it yourself afterwards.
set -eu

REPO="atmospherelabs-dev/zipher-server"
DEFAULT_RELEASES_URL="https://github.com/${REPO}/releases"
RELEASES_URL="${ZIPHERD_RELEASES_URL:-$DEFAULT_RELEASES_URL}"
PREFIX="/usr/local/bin"
VERSION=""
ATTESTATION="auto"
ATTESTATION_GIVEN=0
ARCH=""
SYSTEMD=0
ASSUME_YES=0
DRY_RUN=0

SERVICE_USER="zipherd"
DATADIR="/var/lib/zipherd"
ETCDIR="/etc/zipherd"
UNIT_DIR="/usr/local/lib/systemd/system"

usage() {
    cat <<EOF
Usage: sh install.sh [options]

  --version X.Y.Z      Release to install (default: the latest release)
  --prefix DIR         Install the binary in DIR (default: /usr/local/bin)
  --systemd            Also create the zipherd user, ${DATADIR},
                       ${ETCDIR} and the systemd unit (needs root)
  --attestation MODE   auto (default: check with gh when it is installed and
                       logged in), require, or skip
  --arch ARCH          x86_64 or aarch64 (default: this machine's)
  --yes                Run the root steps without asking
  --dry-run            Download and verify, then only print what would be
                       installed and which commands would run as root
  --releases-url URL   Download from a mirror of the GitHub releases page
                       (default: ${DEFAULT_RELEASES_URL}); also
                       ZIPHERD_RELEASES_URL. A mirror needs the attestation
                       check (gh, logged in); an http:// mirror also needs
                       --attestation require given explicitly
  -h, --help           Show this help
EOF
}

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] || die "--version needs a value"; VERSION=$2; shift 2 ;;
        --version=*) VERSION=${1#*=}; shift ;;
        --prefix) [ "$#" -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift 2 ;;
        --prefix=*) PREFIX=${1#*=}; shift ;;
        --attestation) [ "$#" -ge 2 ] || die "--attestation needs a value"; ATTESTATION=$2; ATTESTATION_GIVEN=1; shift 2 ;;
        --attestation=*) ATTESTATION=${1#*=}; ATTESTATION_GIVEN=1; shift ;;
        --arch) [ "$#" -ge 2 ] || die "--arch needs a value"; ARCH=$2; shift 2 ;;
        --arch=*) ARCH=${1#*=}; shift ;;
        --releases-url) [ "$#" -ge 2 ] || die "--releases-url needs a value"; RELEASES_URL=$2; shift 2 ;;
        --releases-url=*) RELEASES_URL=${1#*=}; shift ;;
        --systemd) SYSTEMD=1; shift ;;
        --yes | -y) ASSUME_YES=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

case "$ATTESTATION" in auto | require | skip) ;; *) die "--attestation must be auto, require or skip" ;; esac
case "$PREFIX" in /*) ;; *) die "--prefix must be an absolute path" ;; esac
if [ "$SYSTEMD" = 1 ]; then
    # The unit names the binary in ExecStart, and its sandbox hides home
    # directories (ProtectHome).
    case "$PREFIX" in
        *[!A-Za-z0-9/._+-]*) die "--systemd: --prefix may only hold letters, digits and / . _ + -" ;;
        /home | /home/* | /root | /root/* | /run/user/*) die "--systemd: the unit cannot run a binary under $PREFIX (ProtectHome=yes); use a prefix such as /usr/local/bin" ;;
    esac
fi
RELEASES_URL=${RELEASES_URL%/}

# Files from anywhere but GitHub's own releases page are trusted only through
# the attestation: SHA256SUMS comes from the same place as the tarball.
if [ "$RELEASES_URL" != "$DEFAULT_RELEASES_URL" ]; then
    case "$RELEASES_URL" in
        https://*) ;;
        *)
            if [ "$ATTESTATION_GIVEN" != 1 ] || [ "$ATTESTATION" != require ]; then
                die "$RELEASES_URL is not https: pass --attestation require to accept it on the attestation alone"
            fi
            ;;
    esac
    case "$ATTESTATION" in
        skip) die "--releases-url $RELEASES_URL is not GitHub's releases page: the attestation check is required there, so --attestation skip is refused" ;;
        auto) ATTESTATION=require; say "$RELEASES_URL is not GitHub's releases page: the attestation check is required" ;;
    esac
fi

# --- platform ---------------------------------------------------------------

os=${ZIPHERD_INSTALL_OS:-$(uname -s)}
[ "$os" = "Linux" ] || die "zipherd releases are built for Linux; this is $os (build from source instead)"

host_arch=$(uname -m)
case "$host_arch" in
    x86_64 | amd64) host_arch=x86_64 ;;
    aarch64 | arm64) host_arch=aarch64 ;;
esac
[ -n "$ARCH" ] || ARCH=$host_arch
case "$ARCH" in
    x86_64 | aarch64) ;;
    *) die "no release build for architecture '$ARCH' (x86_64 and aarch64 only); build from source instead" ;;
esac

need() { command -v "$1" > /dev/null 2>&1 || die "$1 is required"; }
need curl
need tar
need gzip
need awk
if command -v sha256sum > /dev/null 2>&1; then
    sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum > /dev/null 2>&1; then
    sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
    die "sha256sum (coreutils) is required"
fi

curl_opts="-fsSL --retry 3"
case "$RELEASES_URL" in
    https://*) curl_opts="$curl_opts --proto =https --proto-redir =https --tlsv1.2" ;;
    *) say "warning: $RELEASES_URL is not https; relying on the attestation" ;;
esac

# --- which release ----------------------------------------------------------

if [ -z "$VERSION" ]; then
    # GitHub redirects .../releases/latest to .../releases/tag/vX.Y.Z.
    # shellcheck disable=SC2086
    final=$(curl $curl_opts -o /dev/null -w '%{url_effective}' "$RELEASES_URL/latest") ||
        die "could not find the latest release at $RELEASES_URL/latest"
    case "$final" in
        */tag/*) VERSION=${final##*/tag/} ;;
        *) die "no release found at $RELEASES_URL (got $final)" ;;
    esac
fi
VERSION=${VERSION#v}
if ! printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    die "not a release version: $VERSION"
fi
TAG="v$VERSION"
NAME="zipherd-${VERSION}-${ARCH}-linux-gnu"
ASSET="$NAME.tar.gz"
say "zipherd $TAG for $ARCH-linux-gnu"

# --- download and verify ----------------------------------------------------

work=$(mktemp -d "${TMPDIR:-/tmp}/zipherd-install.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM

fetch() {
    say "downloading $RELEASES_URL/download/$TAG/$1"
    # shellcheck disable=SC2086
    curl $curl_opts -o "$work/$1" "$RELEASES_URL/download/$TAG/$1" || die "download of $1 failed"
}
fetch SHA256SUMS
fetch "$ASSET"

expected=$(awk -v f="$ASSET" '{ n = $2; sub(/^\*/, "", n) } n == f { print $1 }' "$work/SHA256SUMS")
[ -n "$expected" ] || die "$ASSET is not listed in SHA256SUMS"
[ "$(printf '%s\n' "$expected" | wc -l | tr -d ' ')" = 1 ] || die "$ASSET is listed more than once in SHA256SUMS"
actual=$(sha256 "$work/$ASSET")
[ "$actual" = "$expected" ] || die "SHA-256 mismatch for $ASSET: expected $expected, got $actual"
say "SHA-256 ok: $actual"

attest() {
    gh attestation verify "$work/$ASSET" --repo "$REPO" \
        --signer-workflow "$REPO/.github/workflows/release.yml" > "$work/attestation.log" 2>&1
}
case "$ATTESTATION" in
    skip) say "attestation: skipped (--attestation skip)" ;;
    require)
        command -v gh > /dev/null 2>&1 || die "the attestation check needs the GitHub CLI (gh)"
        gh auth status > /dev/null 2>&1 || die "the attestation check needs gh to be logged in (gh auth login)"
        attest || { cat "$work/attestation.log" >&2; die "attestation check failed"; }
        say "attestation ok: built by $REPO's release workflow"
        ;;
    auto)
        if ! command -v gh > /dev/null 2>&1; then
            say "attestation: not checked (gh not installed; --attestation require to insist)"
        elif ! gh auth status > /dev/null 2>&1; then
            say "attestation: not checked (gh is not logged in; --attestation require to insist)"
        elif attest; then
            say "attestation ok: built by $REPO's release workflow"
        else
            cat "$work/attestation.log" >&2
            die "attestation check failed (--attestation skip to install anyway)"
        fi
        ;;
esac

mkdir "$work/x"
tar -xzf "$work/$ASSET" -C "$work/x"
src="$work/x/$NAME"
[ -f "$src/zipherd" ] || die "$ASSET does not hold $NAME/zipherd"

if [ "$ARCH" = "$host_arch" ]; then
    got=$("$src/zipherd" --version 2> "$work/version.err") || {
        cat "$work/version.err" >&2
        die "the binary does not run on this host (a glibc older than 2.35?); build from source instead"
    }
    [ "$got" = "zipherd $VERSION" ] || die "binary reports '$got', expected 'zipherd $VERSION'"
    say "binary ok: $got"
else
    say "binary for $ARCH not run on this $host_arch host"
fi

# --- install ----------------------------------------------------------------

is_root=0
[ "$(id -u)" = 0 ] && is_root=1
# The binary needs root only where this user cannot write.
bin_dir=$PREFIX
while [ ! -d "$bin_dir" ]; do bin_dir=$(dirname "$bin_dir"); done
if [ -w "$bin_dir" ]; then bin_root=0; else bin_root=1; fi
[ "$is_root" = 1 ] && bin_root=0

if [ "$SYSTEMD" = 1 ]; then
    command -v systemctl > /dev/null 2>&1 || die "--systemd: systemctl not found"
fi

# Commands that need root, listed before any of them runs.
root_steps=""
plan() { root_steps="${root_steps}    $*
"; }
if [ "$bin_root" = 1 ]; then
    plan "install the binary as $PREFIX/zipherd"
fi
if [ "$SYSTEMD" = 1 ]; then
    getent passwd "$SERVICE_USER" > /dev/null 2>&1 || plan "create the system user $SERVICE_USER (no login shell, home $DATADIR)"
    plan "create $DATADIR (owner $SERVICE_USER, mode 700) and $ETCDIR (root, mode 700)"
    [ -e "$ETCDIR/zipherd.env" ] || plan "create an empty $ETCDIR/zipherd.env (root, mode 600)"
    plan "install the systemd unit as $UNIT_DIR/zipherd.service and run systemctl daemon-reload"
fi

if [ -n "$root_steps" ] && [ "$is_root" = 0 ] && [ "$DRY_RUN" = 0 ]; then
    command -v sudo > /dev/null 2>&1 || die "these steps need root and sudo is not installed; run as root:
$root_steps"
fi
if [ -n "$root_steps" ]; then
    if [ "$is_root" = 1 ]; then how="as root"; else how="as root through sudo"; fi
    say ""
    say "The next steps run $how:"
    printf '%s' "$root_steps" >&2
    if [ "$DRY_RUN" = 0 ] && [ "$ASSUME_YES" = 0 ]; then
        if [ -r /dev/tty ] && [ -w /dev/tty ]; then
            printf 'Continue? [y/N] ' > /dev/tty
            read -r answer < /dev/tty || answer=""
            case "$answer" in y | Y | yes | YES) ;; *) die "stopped; nothing was installed" ;; esac
        else
            die "no terminal to confirm on; pass --yes to run them"
        fi
    fi
fi

# Run a command, as root when $1 is 1; every root command is printed first.
run() {
    r=$1
    shift
    if [ "$r" = 1 ]; then
        say "+ [root] $*"
    else
        say "+ $*"
    fi
    [ "$DRY_RUN" = 1 ] && return 0
    if [ "$r" = 1 ] && [ "$is_root" = 0 ]; then
        sudo "$@"
    else
        "$@"
    fi
}

say ""
previous=""
[ -x "$PREFIX/zipherd" ] && previous=$("$PREFIX/zipherd" --version 2> /dev/null || true)
if [ ! -d "$PREFIX" ]; then
    run "$bin_root" mkdir -p "$PREFIX"
fi
# Copy under a temporary name, then rename: a running zipherd keeps its file.
run "$bin_root" install -m 0755 "$src/zipherd" "$PREFIX/.zipherd.new"
run "$bin_root" mv -f "$PREFIX/.zipherd.new" "$PREFIX/zipherd"

if [ "$SYSTEMD" = 1 ]; then
    if ! getent passwd "$SERVICE_USER" > /dev/null 2>&1; then
        nologin=$(command -v nologin 2> /dev/null || echo /usr/sbin/nologin)
        run 1 useradd --system --user-group --home-dir "$DATADIR" --no-create-home \
            --shell "$nologin" --comment "zipherd wallet server" "$SERVICE_USER"
    fi
    run 1 install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATADIR"
    run 1 install -d -m 0700 -o root -g root "$ETCDIR"
    if [ ! -e "$ETCDIR/zipherd.env" ]; then
        run 1 install -m 0600 -o root -g root "$src/contrib/systemd/zipherd.env.example" "$ETCDIR/zipherd.env"
    fi
    unit="$work/zipherd.service"
    sed "s|^ExecStart=/usr/local/bin/zipherd |ExecStart=$PREFIX/zipherd |" \
        "$src/contrib/systemd/zipherd.service" > "$unit"
    run 1 install -d -m 0755 "$UNIT_DIR"
    run 1 install -m 0644 "$unit" "$UNIT_DIR/zipherd.service"
    run 1 systemctl daemon-reload
fi

say ""
if [ "$DRY_RUN" = 1 ]; then
    say "Dry run: verified $ASSET; nothing was installed."
    exit 0
fi
if [ -n "$previous" ]; then
    say "Installed zipherd $VERSION as $PREFIX/zipherd (was: $previous)."
else
    say "Installed zipherd $VERSION as $PREFIX/zipherd."
fi

if [ "$SYSTEMD" = 1 ]; then
    if systemctl is-active --quiet zipherd 2> /dev/null; then
        say "zipherd is running the old binary; restart it when ready: sudo systemctl restart zipherd"
    else
        cat >&2 <<EOF

Next steps (you run these; zipherd asks for the wallet passphrase itself):

  # 1. Write $DATADIR/zipherd.toml first (owner $SERVICE_USER, mode 600)
  #    with at least chain and node_rpc, plus the node's cookie or login if
  #    it needs one: init contacts the node. README: "Configure and connect".

  # 2. Create (or --restore) the wallet as the service user.
  sudo -u $SERVICE_USER -H $PREFIX/zipherd --datadir $DATADIR init

  # 3. Check the settings, then start zipherd and follow its log.
  sudo -u $SERVICE_USER -H $PREFIX/zipherd --datadir $DATADIR config
  sudo systemctl enable --now zipherd
  journalctl -u zipherd -f

Local changes to the unit belong in a drop-in: sudo systemctl edit zipherd
EOF
    fi
else
    cat >&2 <<EOF

Next steps: create the wallet (zipherd asks for the passphrase), then run it.

  zipherd init           # or: zipherd --testnet init
  zipherd                # runs the daemon in the foreground

Run this script again with --systemd to set up a service.
EOF
fi
