#!/bin/sh
# Deploy plexproxy to Alpine Linux with OpenRC. Replace "plex" in the example
# with an SSH destination that logs in as root. The local build defaults to
# x86-64. For ARM64, set ARCH=arm64 or pass arm64 after the hostname.
# The command-line architecture overrides ARCH.
#
# Before deploying, review plexproxy.initd in this checkout. Each deploy installs
# that copy. Check the Preferences.xml path, the upstream PMS address (default
# 127.0.0.1:32400), the listen port (32443), and the OpenRC dependency on plex.
#
# For initial installation and updates, run ./deploy-alpine.sh plex.
# On a fresh host, the script creates the account and /etc/plexproxy. Place
# fullchain.pem and privkey.pem there with owner root:plexproxy and mode 0640,
# then rerun the command with PMS running. The certificate must cover the
# advertised PMS hostname.
#
# Each completed deployment installs both files, enables the service at boot,
# restarts it and checks OpenRC status. Restarting interrupts active connections.
set -eu

usage() {
    echo "Usage: $0 HOST [amd64|arm64]" >&2
    exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
host=$1
case "$host" in ""|-*) usage ;; esac
case "${2:-${ARCH:-amd64}}" in
    amd64|x86_64|x86-64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) usage ;;
esac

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
    if ! id plexproxy >/dev/null 2>&1; then adduser -S -D -H -G plexproxy plexproxy; fi
    checkpath --directory --owner root:plexproxy --mode 0750 /etc/plexproxy

    for file in /etc/plexproxy/fullchain.pem /etc/plexproxy/privkey.pem; do
        if [ ! -s "$file" ]; then
            echo "Install $file (root:plexproxy, mode 0640) and rerun deployment." >&2
            exit 1
        fi
    done

    mv -f "$binary" /usr/local/bin/plexproxy
    mv -f "$initdir/plexproxy" /etc/init.d/plexproxy
    if [ ! -L /etc/runlevels/default/plexproxy ]; then
        rc-update add plexproxy default
    fi
    rc-service plexproxy restart
    rc-service plexproxy status
' < "$archive"
