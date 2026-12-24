#!/bin/sh
# Run the tests in private user, network and mount namespaces (no root needed).
# The "internet" is a pair of documentation addresses on that namespace's
# loopback interface, so a connection that bypasses the proxy really arrives
# somewhere, at a listener the tests can check. Nothing leaves the machine.
set -eu
here=$(dirname "$(readlink -f "$0")")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

unshare -Urnm true || {
    echo "tests need unprivileged user namespaces (unshare -Urnm)" >&2
    exit 1
}
LIB=$1 TMP=$tmp unshare -Urnm sh -euc '
    ip link set lo up
    ip addr add 203.0.113.7/32 dev lo
    ip addr add 2001:db8::7/128 dev lo nodad
    echo "nameserver 203.0.113.7" >"$TMP/resolv.conf"
    echo "hosts: files dns" >"$TMP/nsswitch.conf"
    mount --bind "$TMP/resolv.conf" "$(readlink -f /etc/resolv.conf)"
    mount --bind "$TMP/nsswitch.conf" "$(readlink -f /etc/nsswitch.conf)"
    exec python3 "$1" -v
' sh "$here/test_toralize.py"
