"""Receive DHCP on one macOS Ethernet device using the system libpcap."""

import ctypes as C
import os
import select
import struct
from contextlib import contextmanager
from ipaddress import IPv4Interface


class _BpfProgram(C.Structure):
    _fields_ = [("length", C.c_uint), ("instructions", C.c_void_p)]


class _PacketHeader(C.Structure):
    # Darwin's struct timeval occupies two native words (including padding).
    _fields_ = [("timeval", C.c_long * 2), ("caplen", C.c_uint32), ("length", C.c_uint32)]


def _library():
    lib = C.CDLL("/usr/lib/libpcap.A.dylib")
    handle = C.c_void_p
    string = C.c_char_p
    signatures = {
        "pcap_open_live": (handle, [string, C.c_int, C.c_int, C.c_int, string]),
        "pcap_close": (None, [handle]),
        "pcap_geterr": (string, [handle]),
        "pcap_setdirection": (C.c_int, [handle, C.c_int]),
        "pcap_datalink": (C.c_int, [handle]),
        "pcap_compile": (C.c_int, [handle, C.POINTER(_BpfProgram), string, C.c_int, C.c_uint32]),
        "pcap_setfilter": (C.c_int, [handle, C.POINTER(_BpfProgram)]),
        "pcap_freecode": (None, [C.POINTER(_BpfProgram)]),
        "pcap_setnonblock": (C.c_int, [handle, C.c_int, string]),
        "pcap_get_selectable_fd": (C.c_int, [handle]),
        "pcap_next_ex": (C.c_int, [handle, C.POINTER(C.POINTER(_PacketHeader)),
                                   C.POINTER(C.c_void_p)]),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(lib, name)
        function.restype, function.argtypes = result, arguments
    return lib


def _checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\0"
    total = sum(memoryview(data).cast("H"))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def _udp_payload(frame: bytes) -> bytes | None:
    # The device filter checks the IP destination and both UDP ports. Check the
    # captured lengths and checksums before handing the payload to the server.
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    header_len = (ip[0] & 15) * 4
    total_len = int.from_bytes(ip[2:4], "big")
    if (ip[0] >> 4 != 4 or ip[9] != 17 or not 20 <= header_len <= total_len - 8
            or total_len > len(ip) or int.from_bytes(ip[6:8], "big") & 0x3fff
            or not _checksum_valid(ip[:header_len])):
        return None
    udp = ip[header_len:total_len]
    source, destination, length, checksum = struct.unpack_from("!HHHH", udp)
    if (source, destination) != (68, 67) or length != len(udp):
        return None
    if checksum and not _checksum_valid(ip[12:20] + b"\0\x11" + udp[4:6] + udp):
        return None
    return udp[8:]


@contextmanager
def receiver(name: str, server: IPv4Interface):
    """Open a non-promiscuous, device-specific BPF reader for UDP/68 to UDP/67."""
    lib = _library()
    error = C.create_string_buffer(256)
    handle = lib.pcap_open_live(os.fsencode(name), 65535 + 14, 0, 50, error)
    if not handle:
        raise OSError(f"cannot open DHCP input on {name}: {os.fsdecode(error.value)}")
    try:
        if lib.pcap_datalink(handle) != 1:  # DLT_EN10MB
            raise OSError(f"{name} does not provide Ethernet frames")
        if lib.pcap_setdirection(handle, 1) < 0:  # PCAP_D_IN
            raise OSError(f"cannot restrict {name} to ingress: {os.fsdecode(lib.pcap_geterr(handle))}")
        expr = (f"ip and udp src port 68 and udp dst port 67 and "
                f"(dst host {server.ip} or dst host 255.255.255.255 "
                f"or dst host {server.network.broadcast_address})")
        program = _BpfProgram()
        if lib.pcap_compile(handle, C.byref(program), expr.encode(), 1, 0xffffffff) < 0:
            raise OSError(os.fsdecode(lib.pcap_geterr(handle)))
        try:
            if lib.pcap_setfilter(handle, C.byref(program)) < 0:
                raise OSError(os.fsdecode(lib.pcap_geterr(handle)))
        finally:
            lib.pcap_freecode(C.byref(program))
        if lib.pcap_setnonblock(handle, 1, error) < 0:
            raise OSError(os.fsdecode(error.value))
        fd = lib.pcap_get_selectable_fd(handle)
        if fd < 0:
            raise OSError(f"cannot wait for DHCP packets on {name}")

        def read() -> bytes | None:
            header = C.POINTER(_PacketHeader)()
            packet = C.c_void_p()
            status = lib.pcap_next_ex(handle, C.byref(header), C.byref(packet))
            if status == 0:
                select.select([fd], [], [], 0.2)
                return None
            if status != 1:
                raise OSError(f"capture on {name} stopped: {os.fsdecode(lib.pcap_geterr(handle))}")
            return _udp_payload(C.string_at(packet, header.contents.caplen))

        yield read
    finally:
        lib.pcap_close(handle)
