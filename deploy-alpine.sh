#!/bin/sh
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
        checkpath --directory --owner root:root --mode 0750 /var/log/plexproxy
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
