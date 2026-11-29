#!/usr/bin/env bash
# Run from the repository root. All interfaces and DHCP traffic live inside
# three temporary Linux network namespaces, including when the caller is root.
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
unshare --net sleep 120 &
other_client=$!
wait_for_netns() {
    local pid=$1 home_netns child_netns attempt
    home_netns=$(readlink /proc/self/ns/net)
    for attempt in {1..100}; do
        kill -0 "$pid" || return 1
        child_netns=$(readlink "/proc/$pid/ns/net")
        if [[ "$child_netns" != "$home_netns" ]]; then
            return 0
        fi
        sleep 0.05
    done
    return 1
}
wait_for_netns "$client"
wait_for_netns "$other_client"
in_client() { nsenter -t "$client" -n -- "$@"; }
in_other_client() { nsenter -t "$other_client" -n -- "$@"; }

ip link add service0 type veth peer name target0
ip link set target0 netns "$client"
ip address add 192.168.50.1/24 dev service0
ip link set service0 up
in_client ip link set target0 up

ip link add other0 type veth peer name foreign0
ip link set foreign0 netns "$other_client"
ip address add 192.168.60.1/24 dev other0
ip link set other0 up
in_other_client ip link set foreign0 up
# Ordinary default-route lookup leads away from the commissioning adapter.
ip route add default dev other0
ip route get 255.255.255.255 | grep -Fq ' dev other0 '

# Capture at the server's other adapter. A packet socket also sees replies
# addressed to a client or to a broadcast address other than 255.255.255.255.
python3 - "$work" <<'PY' &
import socket
import struct
import sys
from pathlib import Path

ETH_P_ALL = 0x0003
work = Path(sys.argv[1])
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)) as capture:
    capture.bind(("other0", 0))
    capture.settimeout(0.1)
    (work / "capture-ready").touch()
    while True:
        try:
            frame = capture.recv(65535)
        except TimeoutError:
            if (work / "capture-stop").exists():
                break
            continue
        if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != socket.IPPROTO_UDP:
            continue
        udp_offset = 14 + (frame[14] & 0x0F) * 4
        if len(frame) < udp_offset + 8:
            continue
        source, destination = struct.unpack_from("!HH", frame, udp_offset)
        if source == 67:
            raise SystemExit(f"DHCP server datagram on other0 (UDP {source} -> {destination})")
        if (source, destination) == (68, 67):
            (work / "foreign-dhcp-seen").touch()
PY
capture=$!
for attempt in {1..100}; do
    [[ -f "$work/capture-ready" ]] && break
    kill -0 "$capture"
    sleep 0.05
done
[[ -f "$work/capture-ready" ]]

env --default-signal=INT python3 -u -m quickdhcp --server 192.168.50.1/24 \
    --address 192.168.50.10 --lease-seconds 300 >"$work/server.log" 2>&1 &
server=$!
for attempt in {1..100}; do
    grep -q 'Listening on UDP/67' "$work/server.log" && break
    kill -0 "$server"
    sleep 0.05
done
grep -q 'Listening on UDP/67' "$work/server.log"

if in_other_client busybox udhcpc -f -n -q -B -t 2 -T 1 -i foreign0 \
        -p "$work/foreign.pid" -s /bin/true >"$work/foreign.log" 2>&1; then
    cat "$work/foreign.log" >&2
    echo 'Client on the other adapter unexpectedly obtained a lease' >&2
    exit 1
fi
cat "$work/foreign.log"
grep -Fq 'broadcasting discover' "$work/foreign.log"
grep -Fq 'no lease, failing' "$work/foreign.log"
[[ -f "$work/foreign-dhcp-seen" ]]
if grep -E '^(OFFER|ACK) ' "$work/server.log"; then
    echo 'Server responded to DHCP on the other adapter' >&2
    exit 1
fi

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
in_client busybox udhcpc -f -n -q -B -t 5 -T 1 -i target0 \
    -p "$work/target.pid" -s "$work/lease-hook"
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
touch "$work/capture-stop"
wait "$capture"
echo 'Observed DHCP DISCOVER and no DHCP server datagrams on other0'

assert_startup_rejected() {
    local server_address=$1 reason=$2 status=0
    timeout 5s python3 -m quickdhcp --server "$server_address/24" \
        --address 192.168.50.10 >"$work/server.log" 2>&1 || status=$?
    [[ "$status" -eq 1 ]]
    grep -F "$reason" "$work/server.log"
}
assert_startup_rejected 192.168.50.2 'is not assigned to a local IPv4 adapter'
ip address add 192.168.50.1/32 dev other0
assert_startup_rejected 192.168.50.1 'is assigned to multiple adapters'
LAB
