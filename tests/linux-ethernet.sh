#!/usr/bin/env bash
# Run from the repository root. All interfaces and DHCP traffic live inside
# two temporary Linux network namespaces, including when the caller is root.
set -euo pipefail
# A root caller already has namespace privileges and may need its existing UID
# mapping to traverse the checkout (e.g. a runner's private home directory).
user_namespace=()
if (( EUID != 0 )); then
    user_namespace=(--user --map-root-user)
fi
unshare "${user_namespace[@]}" --net --pid --fork --mount-proc bash -euo pipefail <<'LAB'
work=$(mktemp -d)
cleanup() {
    local status=$?
    if (( status != 0 )) && [[ -f "$work/server.log" ]]; then
        cat "$work/server.log" >&2
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# The shell is PID 1 here. The kernel cleans up every child when it exits.
unshare --net sleep 120 &
client=$!
for attempt in {1..100}; do
    [[ $(readlink /proc/self/ns/net) != "$(readlink "/proc/$client/ns/net")" ]] && break
    sleep 0.05
done
[[ $(readlink /proc/self/ns/net) != "$(readlink "/proc/$client/ns/net")" ]]
in_client() { nsenter -t "$client" -n -- "$@"; }

ip link add service0 type veth peer name target0
ip link set target0 netns "$client"
ip address add 192.168.50.1/24 dev service0
ip link set service0 up
in_client ip link set target0 up

env --default-signal=INT python3 -u -m quickdhcp --server 192.168.50.1/24 \
    --address 192.168.50.10 --lease-seconds 300 >"$work/server.log" 2>&1 &
server=$!
for attempt in {1..100}; do
    grep -q 'Listening on UDP/67' "$work/server.log" && break
    kill -0 "$server"
    sleep 0.05
done
grep -q 'Listening on UDP/67' "$work/server.log"

# Only configure the test NIC using the values supplied by the stock client.
cat > "$work/lease-hook" <<'HOOK'
#!/bin/sh
set -eu
if [ "$1" = bound ]; then
    [ "$subnet" = 255.255.255.0 ]
    [ "$serverid" = 192.168.50.1 ]
    [ "$lease" = 300 ]
    ip addr add "$ip/$mask" dev "$interface"
fi
HOOK
chmod +x "$work/lease-hook"
in_client busybox udhcpc -f -n -q -t 5 -T 1 -i target0 -s "$work/lease-hook"
in_client ip -4 -o address show target0 | grep -F '192.168.50.10/24'
grep -F 'OFFER 192.168.50.10' "$work/server.log"
grep -F 'ACK 192.168.50.10' "$work/server.log"

# A TCP connection exercises routing and ARP in both directions.
mkdir "$work/www"
echo commissioned > "$work/www/status"
in_client python3 -m http.server 8080 --bind 192.168.50.10 --directory "$work/www" \
    >"$work/http.log" 2>&1 &
for attempt in {1..50}; do
    if curl --noproxy '*' --silent --fail --max-time 1 http://192.168.50.10:8080/status \
            > "$work/response"; then break; fi
    sleep 0.1
done
grep -Fx commissioned "$work/response"
kill -INT "$server"
wait "$server"
grep -Fx 'Stopped.' "$work/server.log"
LAB
