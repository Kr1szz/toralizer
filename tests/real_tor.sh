#!/bin/sh
# Check toralize against the real Tor network. Needs a running Tor daemon (port
# 9050, or TORALIZE_PORT) and internet access. `make test` needs neither.
# IP addresses are never printed.
set -u
cd "$(dirname "$0")/.."
export TORALIZE_TIMEOUT="${TORALIZE_TIMEOUT:-90}"
api=https://check.torproject.org/api/ip
onion=http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/index.html
fetch='import sys, urllib.request as u; print(u.urlopen(sys.argv[1], timeout=120).read().decode())'
failed=0

# check NAME PATTERN COMMAND...: pass if the output matches within three tries,
# because single Tor circuits do fail.
check() {
    name=$1 pattern=$2
    shift 2
    for try in 1 2 3; do
        if "$@" 2>&1 | grep -qE "$pattern"; then
            echo "ok    $name"
            return
        fi
        sleep 5
    done
    echo "FAIL  $name"
    failed=1
}

check "control: plain curl is not using Tor" '"IsTor":false' curl -sm 60 "$api"
check "curl leaves through Tor"      '"IsTor":true' scripts/toralize curl -sm 120 "$api"
check "python3 leaves through Tor"   '"IsTor":true' scripts/toralize python3 -c "$fetch" "$api"
check "git reads a repository"       'HEAD$' \
    scripts/toralize git ls-remote https://github.com/Kr1szz/toralizer HEAD
# Not curl: it refuses .onion names itself (RFC 7686).
check "python3 opens a .onion page"  'Tor Project' scripts/toralize python3 -c "$fetch" "$onion"

if TORALIZE_PORT=1 scripts/toralize curl -sm 60 -o /dev/null "$api"; then
    echo "FAIL  connected although the proxy was unreachable"
    failed=1
else
    echo "ok    no proxy, no connection"
fi
exit $failed
