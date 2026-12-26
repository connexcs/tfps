#!/bin/sh
# Installs or upgrades TFPS on the machine it runs on.
#
#   One line, on the target, as root or with sudo:
#       curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | sh
#
#   From a checkout (builds the binaries first if they are not there):
#       sudo ./packaging/install.sh
#
# Where the binaries come from, in order:
#   1. TFPS_TARBALL=<file or URL>   a release tarball you already have (air-gapped hosts,
#                                   or a build from another machine). A URL must be https
#                                   and needs a checksum: TFPS_SHA256, or <URL>.sha256
#   2. a checkout                   when this file is run from one (never because the
#                                   current directory looks like one)
#   3. the GitHub release           TFPS_VERSION=latest (default) or a tag such as v0.3.1
#   4. the source (master)          only when there is no release, TFPS_ALLOW_SOURCE=1 is
#                                   set and the host can afford it
#
# TFPS_SHA256=<64 hex digits> is checked against the tarball in cases 1 and 3.
#
# Everything is idempotent: run it again to upgrade. /etc/tfps/config.json is written
# only when absent and is never overwritten. INSTALL.md has the long version.
set -eu

REPO="connexcs/tfps"
VERSION="${TFPS_VERSION:-latest}"
ASSET="tfps-x86_64-linux-musl"
MUSL_TARGET="x86_64-unknown-linux-musl"
BIN_DST=/usr/local/bin
OBJ_DST=/usr/local/lib/tfps/tfps_xdp.o
UNIT_DST=/etc/systemd/system/tfps.service
API_UNIT_DST=/etc/systemd/system/tfps-api.service
CONF_DST=/etc/tfps/config.json
# A source build on a small box can starve the softswitch it is meant to protect.
BUILD_MIN_MEM_MB=1500

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

TMP=$(mktemp -d)
# set -eu means a failure anywhere must not leave the download or vmlinux.h behind.
trap 'rm -rf "$TMP"' EXIT INT TERM

# ---------------------------------------------------------------- 0. preflight
[ "$(uname -s)" = Linux ] || die "TFPS runs on Linux only"
[ "$(uname -m)" = x86_64 ] || die "the prebuilt binaries are x86_64; on $(uname -m) build from source (INSTALL.md)"
if [ "$(id -u)" -ne 0 ]; then
    die "run as root:  curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | sudo sh"
fi
have curl || die "curl is required"
have systemctl && [ -d /run/systemd/system ] || die "systemd is required (the service is a systemd unit)"
[ -r /sys/kernel/btf/vmlinux ] || die "no /sys/kernel/btf/vmlinux: TFPS needs kernel 5.15 or newer built with BTF"
kver=$(uname -r | cut -d- -f1)
kmaj=${kver%%.*}; krest=${kver#*.}; kmin=${krest%%.*}
if [ "$kmaj" -lt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -lt 15 ]; }; then
    die "kernel $kver is too old: TFPS needs 5.15 or newer"
fi

# --------------------------------------------------------- 1. build tools for XDP
# The XDP program is compiled here, against this kernel's BTF, so clang and bpftool
# are needed on every install. They are installed only when missing.
os_id=$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")
apt_install() {
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
}
pkg_install() {
    if have apt-get; then
        apt-get update -qq >/dev/null
        apt_install "$@"
    elif have dnf; then
        dnf install -y -q "$@" >/dev/null
    else
        die "install these yourself, then run again: $*"
    fi
}
if ! have clang || ! have bpftool; then
    say "installing clang and bpftool"
    if have apt-get; then
        if [ "$os_id" = ubuntu ]; then
            # Ubuntu ships bpftool inside the kernel-versioned tools package.
            pkg_install clang linux-tools-common "linux-tools-$(uname -r)"
        else
            pkg_install clang bpftool
        fi
    else
        pkg_install clang bpftool
    fi
    have clang || die "clang is still missing after the install"
    have bpftool || die "bpftool is still missing after the install"
fi
# tfps_xdp.c includes <bpf/bpf_helpers.h> and <bpf/bpf_endian.h>, the libbpf headers. clang
# and bpftool do not bring them: Debian 13 compiled nothing without libbpf-dev.
if [ ! -f /usr/include/bpf/bpf_helpers.h ]; then
    say "installing the libbpf headers"
    if have apt-get; then
        pkg_install libbpf-dev
    else
        pkg_install libbpf-devel
    fi
    [ -f /usr/include/bpf/bpf_helpers.h ] || die "the libbpf headers (bpf/bpf_helpers.h) are still missing after the install"
fi

# ----------------------------------------------------------- 2. get the binaries
# On exit from this section: $SRC has ebpf/tfps_xdp.c and packaging/, $BIN has tfps and
# tfps_ctl, and $ORIGIN says where they came from, for the summary line.
SRC=""; BIN=""; ORIGIN=""

read_sha256() {
    # $1: a checksum file (`<hex>  <name>`, or the bare hex). Prints the hex, lower case.
    sum=$(head -n 1 "$1" | cut -d' ' -f1 | tr -d '\r' | tr A-F a-f)
    is_sha256 "$sum" || die "the downloaded checksum file has no SHA-256 in it"
    printf '%s' "$sum"
}
is_sha256() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}
verify_sha256() {
    # $1: file, $2: expected digest in lower-case hex.
    got=$(sha256sum "$1" | cut -d' ' -f1)
    [ "$got" = "$2" ] || die "checksum mismatch on ${1##*/}: expected $2, got $got"
}
WANT_SHA256=$(printf '%s' "${TFPS_SHA256:-}" | tr A-F a-f)
[ -z "$WANT_SHA256" ] || is_sha256 "$WANT_SHA256" || die "TFPS_SHA256 must be 64 hexadecimal digits"
case "$VERSION" in
    *[!A-Za-z0-9._-]*|.*|-*) die "TFPS_VERSION is not a release tag: $VERSION" ;;
esac

find_checkout() {
    # Prints the top of the checkout this very file is part of, or nothing. Only the
    # script's own path counts: piped into sh, or downloaded by the one-liner, it is not
    # <top>/packaging/install.sh, and the current directory is never consulted.
    # Piped into sh, $0 is a bare name such as "sh", which a file of that name in the
    # current directory must not be able to answer for.
    case "${0##*/}" in install.sh) ;; *) return 0 ;; esac
    [ -f "$0" ] && [ ! -L "$0" ] || return 0
    self=$(readlink -f -- "$0") || return 0
    case "$self" in */packaging/install.sh) ;; *) return 0 ;; esac
    top=${self%/packaging/install.sh}
    if [ -f "$top/Cargo.toml" ] && [ -f "$top/ebpf/tfps_xdp.c" ] && [ -f "$top/packaging/tfps.service" ]; then
        printf '%s' "$top"
    fi
}
require_trusted_checkout() {
    # $1: top of the checkout. What is installed as root from it must not have been
    # writable by anyone but root and the user who ran sudo.
    rel="$1/target/$MUSL_TARGET/release"
    for p in "$1" "$1/Cargo.toml" "$1/ebpf" "$1/ebpf/tfps_xdp.c" "$1/packaging" "$1"/packaging/* \
        "$1/target" "$1/target/$MUSL_TARGET" "$rel" "$rel/tfps" "$rel/tfps_ctl"; do
        [ -e "$p" ] || continue
        owner=$(stat -L -c %u -- "$p") || die "cannot check who owns $p"
        [ "$owner" = 0 ] || [ "$owner" = "${SUDO_UID:-0}" ] \
            || die "$p belongs to uid $owner, not to root or to the user running this; refusing to install from it"
        [ -z "$(find -L "$p" -prune \( -perm -020 -o -perm -002 \))" ] \
            || die "$p is writable by its group or by everyone; refusing to install from it.
           If you trust what is in the checkout:  chmod -R go-w '$1'"
    done
    # The same for everything beneath it: a build from this checkout runs its build
    # scripts as root, so any file in the tree counts, not only the ones named above.
    bad=$(find "$1" ! -type l \( \( ! -user 0 ! -user "${SUDO_UID:-0}" \) -o -perm -020 -o -perm -002 \) -print -quit) \
        || die "cannot check the files in $1"
    [ -z "$bad" ] || die "$bad is writable by its group or by everyone, or belongs to another user; refusing to install from this checkout.
           If you trust what is in the checkout:  chmod -R go-w '$1'"
    # A link is followed by the build, so what it points at must be inside the checkout,
    # where the scan above has already looked at it.
    real=$(readlink -f -- "$1") || die "cannot resolve $1"
    find "$1" -type l -print > "$TMP/links" || die "cannot check the links in $1"
    while IFS= read -r l; do
        t=$(readlink -f -- "$l") || die "cannot resolve the link $l"
        case "$t" in
            "$real"/*) ;;
            *) die "$l is a link to $t, outside the checkout; refusing to install from this checkout" ;;
        esac
    done < "$TMP/links"
    # Whoever can write a directory above the checkout can swap the checkout itself.
    # A sticky directory such as /tmp only lets an owner rename, so it passes.
    d=$(dirname -- "$real")
    while :; do
        owner=$(stat -c %u -- "$d") || die "cannot check who owns $d"
        [ "$owner" = 0 ] || [ "$owner" = "${SUDO_UID:-0}" ] \
            || die "$d, above the checkout, belongs to uid $owner; refusing to install from $1"
        [ -z "$(find "$d" -prune \( -perm -020 -o -perm -002 \) ! -perm -1000)" ] \
            || die "$d, above the checkout, is writable by its group or by everyone; refusing to install from $1"
        [ "$d" = / ] && break
        d=$(dirname -- "$d")
    done
}

unpack_tarball() {
    # $1: tarball path. Layout: tfps-x86_64-linux-musl/{tfps,tfps_ctl,ebpf/,packaging/}
    mkdir -p "$TMP/rel"
    # Only plain files and directories, under relative paths. A link in the archive
    # would have what follows read, and install as root, a file from outside it, and
    # unpacking through one could write outside $TMP. Checked on the listing, before
    # anything is unpacked, and again on what was unpacked.
    tar -tvzf "$1" > "$TMP/listing" || die "could not read the tarball"
    awk '{ c = substr($0, 1, 1); if (c != "-" && c != "d") bad = 1 } END { exit bad }' "$TMP/listing" \
        || die "the tarball contains a link or a special file; refusing it"
    tar -tzf "$1" > "$TMP/names" || die "could not read the tarball"
    if grep -Eq '^/|(^|/)\.\.(/|$)' "$TMP/names"; then
        die "the tarball contains a path that leaves it; refusing it"
    fi
    tar -xzf "$1" -C "$TMP/rel" || die "could not unpack the tarball"
    odd=$(find "$TMP/rel" ! -type f ! -type d -print -quit) || die "could not check the tarball"
    [ -z "$odd" ] || die "the tarball contains ${odd#"$TMP/rel/"}, which is neither a file nor a directory; refusing it"
    SRC="$TMP/rel/$ASSET"
    BIN="$SRC"
    [ -x "$BIN/tfps" ] && [ -x "$BIN/tfps_ctl" ] && [ -f "$SRC/ebpf/tfps_xdp.c" ] \
        || die "the tarball does not have the expected layout ($ASSET/tfps, tfps_ctl, ebpf/tfps_xdp.c)"
}

fetch_release() {
    # Returns 1 quietly when there is no such release, which only a 404 says; the caller
    # decides what next. Any other failure stops here: a network problem must not turn
    # into a different way of installing. (`set -e` is off in here, as the caller tests us.)
    if [ "$VERSION" = latest ]; then
        base="https://github.com/$REPO/releases/latest/download"
    else
        base="https://github.com/$REPO/releases/download/$VERSION"
    fi
    code=$(curl -sSL --proto '=https' -o "$TMP/$ASSET.tar.gz" -w '%{http_code}' "$base/$ASSET.tar.gz") \
        || die "could not download $base/$ASSET.tar.gz; TFPS was not installed"
    case "$code" in
        200) ;;
        404) return 1 ;;
        *) die "HTTP $code from $base/$ASSET.tar.gz; TFPS was not installed" ;;
    esac
    curl -fsSL --proto '=https' -o "$TMP/$ASSET.tar.gz.sha256" "$base/$ASSET.tar.gz.sha256" \
        || die "could not download the release's checksum; refusing to install unverified binaries"
    sum=$(read_sha256 "$TMP/$ASSET.tar.gz.sha256") || exit 1
    verify_sha256 "$TMP/$ASSET.tar.gz" "$sum"
    [ -z "$WANT_SHA256" ] || verify_sha256 "$TMP/$ASSET.tar.gz" "$WANT_SHA256"
    unpack_tarball "$TMP/$ASSET.tar.gz"
    ORIGIN="release $VERSION"
}

build_from_source() {
    # $1: directory with Cargo.toml. Builds the static musl binaries in place.
    mem_avail=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
    if [ "$mem_avail" -lt "$BUILD_MIN_MEM_MB" ] && [ "${TFPS_FORCE_BUILD:-0}" != 1 ]; then
        die "only ${mem_avail} MB of memory is available and a Rust build wants more; a build here could starve
           the SIP service this host runs. Build on another machine and pass TFPS_TARBALL=<file>
           (INSTALL.md shows how), or set TFPS_FORCE_BUILD=1 if you accept the risk."
    fi
    have gcc || pkg_install gcc
    if have apt-get; then have musl-gcc || pkg_install musl-tools; fi
    have musl-gcc || die "musl-gcc is needed to build the static binaries (Debian/Ubuntu: apt install musl-tools)"
    cargo_bin=""
    for c in cargo "$HOME/.cargo/bin/cargo" /root/.cargo/bin/cargo; do
        if have "$c" || [ -x "$c" ]; then cargo_bin=$c; break; fi
    done
    if [ -z "$cargo_bin" ]; then
        say "installing a temporary Rust toolchain (nothing is left behind)"
        export CARGO_HOME="$TMP/cargo" RUSTUP_HOME="$TMP/rustup"
        curl -fsSL https://sh.rustup.rs | sh -s -- -y -q --profile minimal --no-modify-path \
            --target "$MUSL_TARGET" >/dev/null
        cargo_bin="$CARGO_HOME/bin/cargo"
    else
        "$(dirname "$cargo_bin")/rustup" target add "$MUSL_TARGET" >/dev/null 2>&1 || true
    fi
    say "building the static binaries (this takes a while on a small machine)"
    ( cd "$1" && "$cargo_bin" build --locked --quiet --release --target "$MUSL_TARGET" )
    SRC="$1"
    BIN="$1/target/$MUSL_TARGET/release"
}

CHECKOUT=$(find_checkout)
if [ -n "${TFPS_TARBALL:-}" ]; then
    case "$TFPS_TARBALL" in
        https://*)
            curl -fsSL --proto '=https' -o "$TMP/$ASSET.tar.gz" "$TFPS_TARBALL" \
                || die "could not download $TFPS_TARBALL"
            if [ -z "$WANT_SHA256" ]; then
                curl -fsSL --proto '=https' -o "$TMP/$ASSET.tar.gz.sha256" "$TFPS_TARBALL.sha256" \
                    || die "no checksum for $TFPS_TARBALL: set TFPS_SHA256, or publish $TFPS_TARBALL.sha256"
                WANT_SHA256=$(read_sha256 "$TMP/$ASSET.tar.gz.sha256")
            fi ;;
        *://*)
            die "TFPS_TARBALL must be an https:// URL or a file: $TFPS_TARBALL" ;;
        *)
            [ -f "$TFPS_TARBALL" ] || die "no such file: $TFPS_TARBALL"
            # Copied first, so that what is verified is what is unpacked.
            cp "$TFPS_TARBALL" "$TMP/$ASSET.tar.gz" ;;
    esac
    [ -z "$WANT_SHA256" ] || verify_sha256 "$TMP/$ASSET.tar.gz" "$WANT_SHA256"
    unpack_tarball "$TMP/$ASSET.tar.gz"
    ORIGIN="tarball $TFPS_TARBALL"
elif [ -n "$CHECKOUT" ]; then
    require_trusted_checkout "$CHECKOUT"
    if [ -x "$CHECKOUT/target/$MUSL_TARGET/release/tfps" ] \
        && [ -x "$CHECKOUT/target/$MUSL_TARGET/release/tfps_ctl" ]; then
        SRC="$CHECKOUT"; BIN="$SRC/target/$MUSL_TARGET/release"
    else
        build_from_source "$CHECKOUT"
    fi
    ORIGIN="checkout $(git -C "$CHECKOUT" rev-parse --short HEAD 2>/dev/null || echo '(not a git checkout)')"
elif fetch_release; then
    :
else
    if [ "$VERSION" != latest ]; then
        die "no release named $VERSION has a $ASSET.tar.gz asset"
    fi
    if [ "${TFPS_ALLOW_SOURCE:-0}" != 1 ]; then
        die "$REPO has no release with prebuilt binaries. To build the tip of master
           here instead (unreleased code, with no checksum), set TFPS_ALLOW_SOURCE=1."
    fi
    say "no release with prebuilt binaries; building master from source (TFPS_ALLOW_SOURCE=1)"
    curl -fsSL --proto '=https' -o "$TMP/src.tar.gz" "https://github.com/$REPO/archive/refs/heads/master.tar.gz" \
        || die "could not download the source"
    mkdir -p "$TMP/src" && tar -xzf "$TMP/src.tar.gz" -C "$TMP/src" --strip-components=1
    build_from_source "$TMP/src"
    ORIGIN="source (master)"
fi

# --------------------------------------------- 3. compile XDP against this kernel
say "1/4 compiling the XDP program against this kernel's BTF"
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$TMP/vmlinux.h"
cp "$SRC/ebpf/tfps_xdp.c" "$TMP/"
( cd "$TMP" && clang -O2 -g -target bpf -c tfps_xdp.c -o tfps_xdp.o )

# ------------------------------------------------------------------- 4. install
say "2/4 installing binaries and the BPF object"
install -m755 "$BIN/tfps" "$BIN/tfps_ctl" "$BIN_DST/"
install -D -m644 "$TMP/tfps_xdp.o" "$OBJ_DST"

say "3/4 installing the unit and, only if absent, a starting configuration"
install -D -m644 "$SRC/packaging/tfps.service" "$UNIT_DST"
# The optional HTTP API's unit: installed, never enabled here. Older tarballs lack it.
if [ -f "$SRC/packaging/tfps-api.service" ]; then
    install -D -m644 "$SRC/packaging/tfps-api.service" "$API_UNIT_DST"
fi
[ -f "$CONF_DST" ] || install -D -m600 "$SRC/packaging/config.example.json" "$CONF_DST"

say "4/4 starting"
systemctl daemon-reload
systemctl enable -q tfps
# `enable --now` does nothing when the service is already up, so an upgrade would install
# the new binary and leave the old process running — with the script reporting success.
systemctl restart tfps
sleep 2
if systemctl -q is-active tfps; then
    say "tfps is running (from $ORIGIN)"
else
    systemctl --no-pager --lines=20 status tfps || true
    die "tfps did not come up; the unit's last lines are above"
fi
say ""
say "Watch it work:   journalctl -u tfps -f"
say "Ask it what it knows:  tfps_ctl status"
if systemctl -q is-active tfps-api 2>/dev/null; then
    # An upgrade must not leave the old API binary answering.
    systemctl restart tfps-api
fi
