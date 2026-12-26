#!/bin/sh
# https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh — the one-line installer.
#
#     curl -fsSL https://raw.githubusercontent.com/connexcs/tfps/master/docs/install.sh | sh
#
# This file only fetches the real installer (packaging/install.sh in the repository) and
# runs it as root, so the same script serves the one-liner, a checkout and a release
# tarball. Read that one to see what is installed and where.
#
# With TFPS_VERSION=<tag> the installer comes from that tag, so pinning a version also pins
# the script that runs as root. Only `latest`, the default, takes it from master.
# This file is not pinned by that: to pin it too, fetch it from the tag instead of master
# (.../connexcs/tfps/<tag>/docs/install.sh).
set -eu

REPO="connexcs/tfps"

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || die "curl is required"

VERSION="${TFPS_VERSION:-latest}"
case "$VERSION" in
    latest) REF="refs/heads/master" ;;
    *[!A-Za-z0-9._-]*|.*|-*) die "TFPS_VERSION is not a release tag: $VERSION" ;;
    *) REF="refs/tags/$VERSION" ;;
esac
SCRIPT="https://raw.githubusercontent.com/$REPO/$REF/packaging/install.sh"

# A private directory (mktemp makes it 0700), which is also the working directory of the
# installer: nothing in the caller's directory may influence what is installed as root.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
curl -fsSL --proto '=https' -o "$TMP/install.sh" "$SCRIPT" || die "could not download $SCRIPT"
# The tags up to v0.3.5 carry an installer that downloads from the upstream project.
grep -qxF "REPO=\"$REPO\"" "$TMP/install.sh" \
    || die "the installer in $VERSION does not install from $REPO; to install that release, unset TFPS_VERSION and set
           TFPS_TARBALL=https://github.com/$REPO/releases/download/$VERSION/tfps-x86_64-linux-musl.tar.gz"

# A relative tarball path is relative to the caller's directory, which is left below.
case "${TFPS_TARBALL:-}" in
    ''|/*|*://*) ;;
    *) TFPS_TARBALL="$(pwd)/$TFPS_TARBALL"; export TFPS_TARBALL ;;
esac
cd "$TMP"

# Environment knobs (TFPS_VERSION, TFPS_TARBALL, TFPS_SHA256, TFPS_ALLOW_SOURCE,
# TFPS_FORCE_BUILD) pass through sudo explicitly, because sudo resets the environment by
# default.
if [ "$(id -u)" -eq 0 ]; then
    sh "$TMP/install.sh"; exit $?
fi
command -v sudo >/dev/null 2>&1 || die "not root and sudo is not available; run as root"
sudo env \
    ${TFPS_VERSION:+TFPS_VERSION="$TFPS_VERSION"} \
    ${TFPS_TARBALL:+TFPS_TARBALL="$TFPS_TARBALL"} \
    ${TFPS_SHA256:+TFPS_SHA256="$TFPS_SHA256"} \
    ${TFPS_ALLOW_SOURCE:+TFPS_ALLOW_SOURCE="$TFPS_ALLOW_SOURCE"} \
    ${TFPS_FORCE_BUILD:+TFPS_FORCE_BUILD="$TFPS_FORCE_BUILD"} \
    sh "$TMP/install.sh"
