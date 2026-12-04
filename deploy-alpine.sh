#!/bin/sh
#
# Usage: ./deploy-alpine.sh <host>
#
# Deploy plexproxy to Alpine Linux with OpenRC. This script must be able to ssh
# into the target host as root. The target host is assumed to be x86-64. For
# ARM64, use `ARCH=arm64 ./deploy-alpine.sh <host>`.
#
# Before deploying, review plexproxy.initd in this checkout.
#
# On a fresh host, this script creates the `plexproxy` user. PMS must have a
# custom certificate configured (Settings → Network); the proxy serves the
# same one. The certificate must be compatible with the advertised PMS
# hostname.
#
# Each run of this script installs the `plexproxy` binary and `plexproxy.initd`
# script, enables the `plexproxy` service, restarts it and checks its status.
set -eu

usage() {
    echo "Usage: $0 HOST" >&2
    exit 2
}

[ "$#" -eq 1 ] || usage
host=$1
case "$host" in ""|-*) usage ;; esac
arch="${ARCH:-amd64}"

cd "$(dirname "$0")"
make linux ARCH="$arch"

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
COPYFILE_DISABLE=1 tar -cf "$archive" "plexproxy-linux-$arch" plexproxy.initd

# Pass the archive on stdin. Stage each file on its destination filesystem
# so replacing a running executable never truncates it.
ssh "$host" "set -- $arch;"'
    set -eu
    mkdir -p /usr/local/bin
    bindir=$(mktemp -d /usr/local/bin/.plexproxy.XXXXXX)
    initdir=
    cleanup() {
        rm -rf "$bindir"
        if [ -n "$initdir" ]; then rm -rf "$initdir"; fi
    }
    trap cleanup EXIT
    initdir=$(mktemp -d /etc/init.d/.plexproxy.XXXXXX)

    tar -xf - -C "$bindir"
    mv "$bindir/plexproxy.initd" "$initdir/plexproxy"
    binary="$bindir/plexproxy-linux-$1"
    chown root:root "$binary" "$initdir/plexproxy"
    chmod 0755 "$binary" "$initdir/plexproxy"

    if ! grep -q "^plexproxy:" /etc/group; then addgroup -S plexproxy; fi
    if ! id plexproxy >/dev/null 2>&1; then adduser -S -D -H -h /var/empty -G plexproxy plexproxy; fi

    mv -f "$binary" /usr/local/bin/plexproxy
    mv -f "$initdir/plexproxy" /etc/init.d/plexproxy
    if [ ! -L /etc/runlevels/default/plexproxy ]; then
        rc-update add plexproxy default
    fi
    rc-service plexproxy restart
    rc-service plexproxy status
' < "$archive"
