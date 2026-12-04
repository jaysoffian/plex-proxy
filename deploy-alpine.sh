#!/bin/sh
# Deploy plexproxy to Alpine Linux with OpenRC. Replace "plex" in the examples
# with an SSH destination that logs in as root. The local build defaults to
# x86-64. For ARM64, set ARCH=arm64 or pass arm64 after the hostname.
# The command-line architecture overrides ARCH.
#
# Before setup, review plexproxy.initd in this checkout. Each deploy installs
# that copy. Check the Preferences.xml path, the upstream PMS address (default
# 127.0.0.1:32400), the listen port (32443), and the OpenRC dependency on plex.
#
# Initial install: ./deploy-alpine.sh setup plex
# Setup creates the service account and /etc/plexproxy, installs the binary and
# init script, and enables the service at boot. Before the first start, place
# fullchain.pem and privkey.pem in /etc/plexproxy, owned by root:plexproxy with
# mode 0640. The certificate must cover the advertised PMS hostname.
# With PMS running, run "rc-service plexproxy start" on the host and check
# /var/log/plexproxy/error.log for "msg=listening mode=enforcing".
#
# Update: ./deploy-alpine.sh deploy plex
# Deploy replaces the binary and init script, restarts the service so the
# supervisor and its children use the new binary, and checks OpenRC status.
# Restarting briefly interrupts active proxy connections.
set -eu

usage() {
    echo "Usage: $0 {setup|deploy} HOST [amd64|arm64]" >&2
    exit 2
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
mode=$1
host=$2
case "$mode" in setup|deploy) ;; *) usage ;; esac
case "$host" in ""|-*) usage ;; esac
case "${3:-${ARCH:-amd64}}" in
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
ssh "$host" "set -- $mode $arch;"'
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
    binary="$bindir/plexproxy-linux-$2"
    chown root:root "$binary" "$initdir/plexproxy"
    chmod 0755 "$binary" "$initdir/plexproxy"

    if [ "$1" = setup ]; then
        if ! grep -q "^plexproxy:" /etc/group; then addgroup -S plexproxy; fi
        if ! id plexproxy >/dev/null 2>&1; then adduser -S -D -H -G plexproxy plexproxy; fi
        checkpath --directory --owner root:plexproxy --mode 0750 /etc/plexproxy
    fi

    mv -f "$binary" /usr/local/bin/plexproxy
    mv -f "$initdir/plexproxy" /etc/init.d/plexproxy
    if [ "$1" = setup ]; then
        rc-update add plexproxy default
    else
        rc-service plexproxy restart
        rc-service plexproxy status
    fi
' < "$archive"
