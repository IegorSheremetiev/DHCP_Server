"""Select and scope an IPv4 UDP socket on Linux or macOS."""

import ctypes
import errno
import os
import socket
import struct
import sys
from collections.abc import Iterator
from ipaddress import IPv4Address


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrsPointer = ctypes.POINTER(_IfAddrs)
_IfAddrs._fields_ = [
    ("next", _IfAddrsPointer),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("address", ctypes.c_void_p),
    ("netmask", ctypes.c_void_p),
    ("destination", ctypes.c_void_p),
    ("data", ctypes.c_void_p),
]

_LINUX_IP_PKTINFO = 8
_DARWIN_IP_BOUND_IF = 25
_DARWIN_IP_PKTINFO = 26
_PKTINFO = struct.Struct("=I4s4x")

_NL_HEADER = struct.Struct("=IHHII")
_NL_ATTRIBUTE = struct.Struct("=HH")
_IFADDR = struct.Struct("=BBBBI")
_NLMSG_ERROR, _NLMSG_DONE, _NLMSG_OVERRUN = 2, 3, 4
_NLM_F_REQUEST, _NLM_F_DUMP_INTR, _NLM_F_DUMP = 1, 16, 0x300
_RTM_NEWADDR, _RTM_GETADDR = 20, 22
_IFA_LOCAL = 2


def _linux_local_address(message: bytes) -> tuple[int, bytes] | None:
    if len(message) < _IFADDR.size:
        raise OSError("incomplete Linux interface address record")
    family, _, _, _, index = _IFADDR.unpack_from(message)
    if family != socket.AF_INET:
        return None

    local = None
    offset = _IFADDR.size
    while offset < len(message):
        if len(message) - offset < _NL_ATTRIBUTE.size:
            raise OSError("incomplete Linux interface address attribute")
        length, kind = _NL_ATTRIBUTE.unpack_from(message, offset)
        end = offset + length
        if length < _NL_ATTRIBUTE.size or end > len(message):
            raise OSError("invalid Linux interface address attribute length")
        if kind == _IFA_LOCAL:
            local = message[offset + _NL_ATTRIBUTE.size:end]
            if len(local) != 4 or index == 0:
                raise OSError("invalid Linux local IPv4 address record")
        offset = (end + 3) & ~3
    return (index, local) if local is not None else None


def _linux_addresses() -> Iterator[tuple[int, bytes]]:
    # Use the kernel index rather than IFA_LABEL, which can be set independently.
    query = _IFADDR.pack(socket.AF_INET, 0, 0, 0, 0)
    seq = 1
    request = _NL_HEADER.pack(_NL_HEADER.size + len(query), _RTM_GETADDR,
                              _NLM_F_REQUEST | _NLM_F_DUMP, seq, 0) + query
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as netlink:
        netlink.settimeout(2)
        netlink.bind((0, 0))
        netlink.sendto(request, (0, 0))
        while True:
            packet, _, flags, sender = netlink.recvmsg(65536)
            if sender != (0, 0):
                continue
            if flags & socket.MSG_TRUNC:
                raise OSError("truncated Linux interface address dump")

            offset = 0
            while offset < len(packet):
                if len(packet) - offset < _NL_HEADER.size:
                    raise OSError("incomplete Linux interface address dump")
                length, kind, msg_flags, msg_seq, _ = _NL_HEADER.unpack_from(packet, offset)
                end = offset + length
                if length < _NL_HEADER.size or end > len(packet):
                    raise OSError("invalid Linux interface address message length")
                message = packet[offset + _NL_HEADER.size:end]
                offset = (end + 3) & ~3
                if msg_seq != seq:
                    continue
                if msg_flags & _NLM_F_DUMP_INTR:
                    raise OSError("IPv4 adapters changed during enumeration; retry startup")
                if kind == _NLMSG_OVERRUN:
                    raise OSError("incomplete Linux interface address dump")
                if kind in (_NLMSG_ERROR, _NLMSG_DONE):
                    if len(message) < 4 and (message or kind == _NLMSG_ERROR):
                        raise OSError("incomplete Linux interface address dump status")
                    status = struct.unpack_from("=i", message)[0] if message else 0
                    if status:
                        error = -status
                        raise OSError(error, "cannot enumerate IPv4 adapters")
                    if kind == _NLMSG_DONE:
                        return
                elif kind == _RTM_NEWADDR:
                    record = _linux_local_address(message)
                    if record is not None:
                        yield record


def _darwin_addresses() -> Iterator[tuple[str, bytes]]:
    libc = ctypes.CDLL(None, use_errno=True)
    getifaddrs = libc.getifaddrs
    getifaddrs.argtypes = [ctypes.POINTER(_IfAddrsPointer)]
    getifaddrs.restype = ctypes.c_int
    freeifaddrs = libc.freeifaddrs
    freeifaddrs.argtypes = [_IfAddrsPointer]
    freeifaddrs.restype = None

    head = _IfAddrsPointer()
    if getifaddrs(ctypes.byref(head)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"cannot enumerate IPv4 adapters: {os.strerror(error)}")

    try:
        current = head
        while current:
            entry = current.contents
            current = entry.next
            if not entry.address or not entry.name:
                continue
            header = ctypes.string_at(entry.address, 2)
            # Darwin sockaddr_in starts with length, family and a two-byte port.
            if header[1] == socket.AF_INET and header[0] >= 8:
                yield os.fsdecode(entry.name), ctypes.string_at(entry.address + 4, 4)
    finally:
        freeifaddrs(head)


def resolve(ip: IPv4Address) -> tuple[int, str]:
    """Find the unique adapter carrying this exact local address."""
    if sys.platform == "linux":
        indices = {index for index, address in _linux_addresses() if address == ip.packed}
        try:
            matches = {index: socket.if_indextoname(index) for index in indices}
        except OSError as exc:
            raise OSError(f"cannot identify Linux adapter for --server {ip}: {exc}") from exc
    elif sys.platform == "darwin":
        names = {name for name, address in _darwin_addresses() if address == ip.packed}
        matches = {socket.if_nametoindex(name): name for name in names}
    else:
        raise OSError(f"adapter scoping is unavailable on {sys.platform}")

    if not matches:
        raise OSError(f"--server {ip} is not assigned to a local IPv4 adapter")
    if len(matches) != 1:
        adapters = ", ".join(sorted(matches.values()))
        raise OSError(f"--server {ip} is assigned to multiple adapters ({adapters})")
    return next(iter(matches.items()))


def _pktinfo_option() -> int:
    if sys.platform == "linux":
        return getattr(socket, "IP_PKTINFO", _LINUX_IP_PKTINFO)
    if sys.platform == "darwin":
        return getattr(socket, "IP_PKTINFO", _DARWIN_IP_PKTINFO)
    raise OSError(f"adapter scoping is unavailable on {sys.platform}")


def scope(sock: socket.socket, index: int, name: str) -> None:
    """Apply the adapter scope before binding the UDP port."""
    if index <= 0 or not name:
        raise OSError("cannot scope an unidentified IPv4 adapter")

    try:
        if sys.platform == "linux":
            option = getattr(socket, "SO_BINDTODEVICE", None)
            if option is None:
                raise OSError("this Python build does not expose SO_BINDTODEVICE")
            sock.setsockopt(socket.SOL_SOCKET, option, os.fsencode(name) + b"\0")
            if socket.if_nametoindex(name) != index:
                raise OSError("adapter index changed during startup")
        elif sys.platform == "darwin":
            option = getattr(socket, "IP_BOUND_IF", _DARWIN_IP_BOUND_IF)
            sock.setsockopt(socket.IPPROTO_IP, option, index)
        else:
            raise OSError(f"adapter scoping is unavailable on {sys.platform}")
    except OSError as exc:
        raise OSError(f"cannot scope DHCP socket to {name} (index {index}): {exc}") from exc


def send(sock: socket.socket, payload: bytes, destination: tuple[str, int],
         source: IPv4Address, index: int) -> None:
    if index <= 0:
        raise OSError("cannot send without an IPv4 adapter index")
    # XNU ignores ipi_spec_dst when ipi_ifindex is set. The socket already
    # carries IP_BOUND_IF, so use that scope with an explicit source address.
    info = _PKTINFO.pack(0 if sys.platform == "darwin" else index, source.packed)
    try:
        sent = sock.sendmsg([payload], [(socket.IPPROTO_IP, _pktinfo_option(), info)], 0, destination)
    except OSError as exc:
        if (sys.platform == "darwin" and destination[0] == "255.255.255.255"
                and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH)):
            raise OSError(f"no broadcast route on interface {index}; configure its IPv4 "
                          "address through the macOS Ethernet network service") from exc
        raise
    if sent != len(payload):
        raise OSError(errno.EIO, "incomplete UDP send")
