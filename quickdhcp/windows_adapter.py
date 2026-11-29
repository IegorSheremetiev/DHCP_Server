"""Scope an IPv4 UDP socket to one Windows interface through Winsock."""

import ctypes as ct
import socket
import struct
from collections.abc import Iterator
from ipaddress import IPv4Address
from uuid import UUID

# Windows SDK ws2ipdef.h and ws2def.h.
_IP_PKTINFO = 19
_IP_IFLIST = 28
_IP_ADD_IFLIST = 29
_IP_GET_IFLIST = 33
_SIO_GET_EXTENSION_FUNCTION_POINTER = 0xC8000006
_WSAID_WSASENDMSG = UUID("a441e712-754f-43ca-84a7-0dee44cf606d").bytes_le
_ERROR_BUFFER_OVERFLOW = 111
_ERROR_NO_DATA = 232
_IPv4Bytes = ct.c_ubyte * 4


class _SockaddrIn(ct.Structure):
    _fields_ = [("family", ct.c_uint16), ("port", ct.c_uint16),
                ("address", _IPv4Bytes), ("zero", ct.c_ubyte * 8)]


class _SocketAddress(ct.Structure):
    _fields_ = [("address", ct.POINTER(_SockaddrIn)), ("length", ct.c_int)]


# Only the prefixes of these IP Helper structures are used.
class _UnicastAddress(ct.Structure):
    pass


_UnicastAddress._fields_ = [
    ("length", ct.c_uint32), ("flags", ct.c_uint32),
    ("next", ct.POINTER(_UnicastAddress)), ("address", _SocketAddress),
]


class _AdapterAddresses(ct.Structure):
    pass


_AdapterAddresses._fields_ = [
    ("length", ct.c_uint32), ("index", ct.c_uint32),
    ("next", ct.POINTER(_AdapterAddresses)), ("adapter_name", ct.c_char_p),
    ("first_unicast", ct.POINTER(_UnicastAddress)), ("first_anycast", ct.c_void_p),
    ("first_multicast", ct.c_void_p), ("first_dns_server", ct.c_void_p),
    ("dns_suffix", ct.c_wchar_p), ("description", ct.c_wchar_p),
    ("friendly_name", ct.c_wchar_p),
]


class _WSABuf(ct.Structure):
    _fields_ = [("length", ct.c_uint32), ("buffer", ct.c_void_p)]


class _WSAMsg(ct.Structure):
    _fields_ = [("name", ct.POINTER(_SockaddrIn)), ("name_length", ct.c_int),
                ("buffers", ct.POINTER(_WSABuf)), ("buffer_count", ct.c_uint32),
                ("control", _WSABuf), ("flags", ct.c_uint32)]


class _PacketInfoControl(ct.Structure):
    # WSACMSGHDR followed by IN_PKTINFO. Its size matches WSA_CMSG_LEN(8) and
    # WSA_CMSG_SPACE(8) on both 32-bit and 64-bit Windows.
    _fields_ = [("length", ct.c_size_t), ("level", ct.c_int), ("type", ct.c_int),
                ("source", _IPv4Bytes), ("index", ct.c_uint32)]


def _local_ipv4_addresses() -> Iterator[tuple[bytes, int, str]]:
    get_addresses = ct.windll.iphlpapi.GetAdaptersAddresses
    get_addresses.argtypes = [ct.c_uint32, ct.c_uint32, ct.c_void_p, ct.c_void_p,
                              ct.POINTER(ct.c_uint32)]
    get_addresses.restype = ct.c_uint32

    size = ct.c_uint32(15 * 1024)  # IP Helper's recommended initial buffer size.
    for _ in range(3):
        buffer = ct.create_string_buffer(size.value)
        status = get_addresses(socket.AF_INET, 0, None, buffer, ct.byref(size))
        if status != _ERROR_BUFFER_OVERFLOW:
            break
    if status == _ERROR_NO_DATA:
        return
    if status:
        raise ct.WinError(status)

    adapter = ct.cast(buffer, ct.POINTER(_AdapterAddresses))
    while adapter:
        entry = adapter.contents
        unicast = entry.first_unicast
        while unicast:
            address = unicast.contents.address
            if address.address and address.length >= ct.sizeof(_SockaddrIn):
                sockaddr = address.address.contents
                if sockaddr.family == socket.AF_INET:
                    name = entry.friendly_name or f"interface {entry.index}"
                    yield bytes(sockaddr.address), entry.index, name
            unicast = unicast.contents.next
        adapter = entry.next


def resolve(ip: IPv4Address) -> tuple[int, str]:
    """Find the unique IPv4 interface owning the configured server IP."""
    try:
        matches = {index: name for packed, index, name in _local_ipv4_addresses()
                   if packed == ip.packed}
    except OSError as exc:
        raise OSError(f"cannot enumerate Windows IPv4 adapters: {exc}") from exc
    if len(matches) > 1:
        raise OSError(f"{ip} is assigned to multiple Windows IPv4 adapters")
    if not matches or 0 in matches:
        raise OSError(f"cannot find {ip} on a Windows IPv4 adapter; assign it to the "
                      "commissioning adapter first")
    return next(iter(matches.items()))


def _winsock_error(operation: str) -> OSError:
    code = ct.windll.ws2_32.WSAGetLastError()
    cause = ct.WinError(code)
    return OSError(f"{operation}: {cause}")


def _sendmsg_function(sock: socket.socket):
    ioctl = ct.windll.ws2_32.WSAIoctl
    ioctl.argtypes = [ct.c_size_t, ct.c_uint32, ct.c_void_p, ct.c_uint32,
                      ct.c_void_p, ct.c_uint32, ct.POINTER(ct.c_uint32),
                      ct.c_void_p, ct.c_void_p]
    ioctl.restype = ct.c_int
    guid = (ct.c_uint32 * 4).from_buffer_copy(_WSAID_WSASENDMSG)
    address = ct.c_void_p()
    size = ct.c_uint32()
    if ioctl(sock.fileno(), _SIO_GET_EXTENSION_FUNCTION_POINTER, guid, ct.sizeof(guid),
             ct.byref(address), ct.sizeof(address), ct.byref(size), None, None):
        raise _winsock_error("cannot get WSASendMsg")
    if not address.value or size.value != ct.sizeof(address):
        raise OSError("Winsock did not return a WSASendMsg function pointer")
    prototype = ct.WINFUNCTYPE(ct.c_int, ct.c_size_t, ct.POINTER(_WSAMsg), ct.c_uint32,
                               ct.POINTER(ct.c_uint32), ct.c_void_p, ct.c_void_p)
    return prototype(address.value)


def scope(sock: socket.socket, index: int, name: str) -> None:
    """Restrict reception to one interface and check scoped send support before bind."""
    try:
        if not 0 < index <= 0xFFFFFFFF:
            raise OSError(f"invalid IPv4 interface index {index}")
        # The IFLIST options use IF_INDEX (native DWORD) values.
        interface = struct.pack("=I", index)
        sock.setsockopt(socket.IPPROTO_IP, _IP_IFLIST, 1)
        sock.setsockopt(socket.IPPROTO_IP, _IP_ADD_IFLIST, interface)
        if sock.getsockopt(socket.IPPROTO_IP, _IP_GET_IFLIST, len(interface)) != interface:
            raise OSError("Winsock did not apply the requested receive interface list")
        _sendmsg_function(sock)
    except OSError as exc:
        raise OSError(f"cannot scope UDP socket to Windows adapter {name} ({index}): "
                      f"{exc}") from exc


def send(sock: socket.socket, payload: bytes, destination: tuple[str, int],
         source: IPv4Address, index: int) -> None:
    """Send from the listening socket with both source IPv4 and interface specified."""
    if not 0 < index <= 0xFFFFFFFF:
        raise OSError(f"invalid IPv4 interface index {index}")
    host, port = destination
    address = _SockaddrIn(socket.AF_INET, socket.htons(port), _IPv4Bytes(*IPv4Address(host).packed))
    data = ct.create_string_buffer(payload)
    buffer = _WSABuf(len(payload), ct.addressof(data))
    control = _PacketInfoControl(ct.sizeof(_PacketInfoControl), socket.IPPROTO_IP,
                                 _IP_PKTINFO, _IPv4Bytes(*source.packed), index)
    message = _WSAMsg(ct.pointer(address), ct.sizeof(address), ct.pointer(buffer), 1,
                      _WSABuf(ct.sizeof(control), ct.addressof(control)), 0)
    sent = ct.c_uint32()
    sendmsg = _sendmsg_function(sock)
    if sendmsg(sock.fileno(), ct.byref(message), 0, ct.byref(sent), None, None):
        raise _winsock_error(f"cannot send UDP reply on Windows interface {index}")
    if sent.value != len(payload):
        raise OSError(f"Winsock sent {sent.value} of {len(payload)} UDP bytes")
