"""Run from the checkout on macOS: sudo -n "$(command -v python3)" -m tests.macos-ethernet."""

import ctypes as C
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from ipaddress import IPv4Address, IPv4Interface
from unittest.mock import patch

from quickdhcp import darwin_capture, posix_adapter
from tests.test_protocol import request_packet


SERVER = IPv4Interface("192.0.2.1/24")
LIMITED_BROADCAST = IPv4Address("255.255.255.255")
LAN_BROADCAST = SERVER.network.broadcast_address
ETHERNET_BROADCAST = b"\xff" * 6
IP_BOUND_IF = getattr(socket, "IP_BOUND_IF", 25)
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 26)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ifconfig(*args):
    result = subprocess.run(["/sbin/ifconfig", *args], capture_output=True, text=True, timeout=5)
    require(result.returncode == 0, f"ifconfig {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def feth_pair(cleanup):
    pair = []
    for _ in range(2):
        name = ifconfig("feth", "create").strip()
        require(re.fullmatch(r"feth[0-9]+", name), f"unexpected clone name: {name!r}")
        cleanup.callback(ifconfig, name, "destroy")
        pair.append(name)
    ifconfig(pair[0], "peer", pair[1])
    for name in pair:
        ifconfig(name, "up")
    return tuple(pair)


def guarded_library(allowed):
    lib = darwin_capture._library()
    open_live = lib.pcap_open_live

    def open_lab_device(name, *args):
        require(os.fsdecode(name) in allowed, f"capture outside the lab refused: {name!r}")
        return open_live(name, *args)

    lib.pcap_open_live = open_lab_device
    return lib


@contextmanager
def link(lib, name):
    """Inject Ethernet frames and observe peer traffic through a separate BPF handle."""
    error = C.create_string_buffer(256)
    handle = lib.pcap_open_live(os.fsencode(name), 2048, 0, 50, error)
    require(handle, f"cannot open {name}: {os.fsdecode(error.value)}")
    try:
        require(lib.pcap_datalink(handle) == 1, f"{name} does not provide Ethernet frames")
        require(lib.pcap_setnonblock(handle, 1, error) == 0, os.fsdecode(error.value))
        lib.pcap_inject.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
        lib.pcap_inject.restype = C.c_int

        def inject(frame):
            count = lib.pcap_inject(handle, frame, len(frame))
            require(count == len(frame), f"cannot inject on {name}: {lib.pcap_geterr(handle)!r}")

        def frames():
            header = C.POINTER(darwin_capture._PacketHeader)()
            packet = C.c_void_p()
            while True:
                status = lib.pcap_next_ex(handle, C.byref(header), C.byref(packet))
                if status == 0:
                    return
                require(status == 1, f"cannot read {name}: {lib.pcap_geterr(handle)!r}")
                yield C.string_at(packet, header.contents.caplen)

        yield inject, frames
    finally:
        lib.pcap_close(handle)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def request_frame(payload, destination=LIMITED_BROADCAST, sport=68, corrupt=False):
    source = b"\0" * 4
    destination = destination.packed
    udp = struct.pack("!HHHH", sport, 67, len(payload) + 8, 0) + payload
    udp_checksum = checksum(source + destination + b"\0\x11" + udp[4:6] + udp) or 0xFFFF
    if corrupt:
        udp_checksum = (udp_checksum ^ 1) or 2
    udp = udp[:6] + struct.pack("!H", udp_checksum) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 0, 0, 64, 17, 0,
                     source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ETHERNET_BROADCAST + payload[28:34] + b"\x08\x00" + ip + udp


def udp_frames(frames, ports):
    for frame in frames():
        if len(frame) >= 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17:
            offset = 14 + (frame[14] & 0x0F) * 4
            if len(frame) >= offset + 8 and struct.unpack_from("!HH", frame, offset) == ports:
                length = int.from_bytes(frame[offset + 4:offset + 6], "big")
                yield frame, frame[offset + 8:offset + length]


def verify_ingress(inject, foreign_inject, selected_frames, foreign_frames, read):
    accepted = {request_packet(xid=1), request_packet(xid=2)}
    probes = [
        request_frame(request_packet(xid=1)),
        request_frame(request_packet(xid=2), destination=LAN_BROADCAST),
        request_frame(request_packet(xid=3), destination=IPv4Address("198.51.100.1")),
        request_frame(request_packet(xid=4), sport=69),
        request_frame(request_packet(xid=5), corrupt=True),
    ]
    foreign_probe = request_frame(request_packet(xid=6))
    foreign_inject(foreign_probe)
    for probe in probes:
        inject(probe)

    # Compare the IP datagrams on the actual server-side links. BPF may replace
    # the Ethernet source address, and the Ethernet driver may add padding.
    selected_wire, foreign_wire, received = set(), set(), set()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        selected_wire.update(frame[14:] for frame in selected_frames())
        foreign_wire.update(frame[14:] for frame in foreign_frames())
        payload = read()
        if payload is not None:
            require(payload in accepted,
                    f"DHCP receiver accepted unexpected transaction {payload[4:8].hex()}")
            received.add(payload)
    for label, expected, wire in (("selected", probes, selected_wire),
                                  ("foreign", [foreign_probe], foreign_wire)):
        require(all(any(seen.startswith(probe[14:]) for seen in wire) for probe in expected),
                f"missing injected DHCP frames on the {label} server-side link")
    require(received == accepted, "DHCP receiver did not accept both selected-link broadcasts")


def verify_egress(selected, selected_peer_frames, foreign_peer_frames):
    index = socket.if_nametoindex(selected)
    require(posix_adapter.resolve(SERVER.ip) == (index, selected), "wrong adapter resolution")
    marker = b"QuickDHCP Darwin egress probe"

    class LabSocket(socket.socket):
        def sendmsg(self, buffers, ancillary, flags, address):
            require(self.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF) == index,
                    "unscoped DHCP send refused by the lab")
            for level, kind, data in ancillary:
                if (level, kind) == (socket.IPPROTO_IP, IP_PKTINFO):
                    require(struct.unpack_from("=I", data)[0] in (0, index),
                            "DHCP send with a foreign ancillary scope refused by the lab")
            return super().sendmsg(buffers, ancillary, flags, address)

    with LabSocket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        posix_adapter.scope(sock, index, selected)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((str(SERVER.ip), 67))
        posix_adapter.send(sock, marker, (str(LIMITED_BROADCAST), 68), SERVER.ip, index)

    seen = False
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        for frame, payload in udp_frames(selected_peer_frames, (67, 68)):
            if payload == marker:
                require(frame[:6] == ETHERNET_BROADCAST, "expected an Ethernet broadcast")
                require(frame[26:34] == SERVER.ip.packed + LIMITED_BROADCAST.packed,
                        "unexpected reply source or destination IPv4 address")
                seen = True
        require(not any(payload == marker for _, payload in udp_frames(foreign_peer_frames,
                                                                       (67, 68))),
                "saw the server datagram on the foreign feth link")
        time.sleep(0.02)
    require(seen, "no server datagram reached the selected feth peer")


def interrupt(signum, _frame):
    raise KeyboardInterrupt(f"interrupted by signal {signum}")


def main():
    require(sys.platform == "darwin" and os.geteuid() == 0, "run on macOS with sudo")
    signal.signal(signal.SIGTERM, interrupt)
    with ExitStack() as cleanup:
        selected, target = feth_pair(cleanup)
        foreign, other = feth_pair(cleanup)
        ifconfig(selected, "inet", str(SERVER.ip), "netmask", str(SERVER.netmask))
        ifconfig(foreign, "inet", "198.51.100.1", "netmask", "255.255.255.0")
        # Bare feth devices configured with ifconfig are outside configd. Mirror
        # the per-interface /32 broadcast route it installs for an Ethernet
        # network service, without touching the runner's unscoped routes.
        subprocess.run(["/sbin/route", "-n", "add", "-host", "255.255.255.255",
                        "-interface", selected, "-ifscope", selected], check=True, timeout=5)
        lib = guarded_library({selected, target, foreign, other})
        inject, target_frames = cleanup.enter_context(link(lib, target))
        foreign_inject, other_frames = cleanup.enter_context(link(lib, other))
        _, selected_frames = cleanup.enter_context(link(lib, selected))
        _, foreign_frames = cleanup.enter_context(link(lib, foreign))
        with patch.object(darwin_capture, "_library", return_value=lib):
            read = cleanup.enter_context(darwin_capture.receiver(selected, SERVER))
        verify_ingress(inject, foreign_inject, selected_frames, foreign_frames, read)
        verify_egress(selected, target_frames, other_frames)
    print("Darwin feth: scoped DHCP ingress and UDP egress verified")


if __name__ == "__main__":
    main()
