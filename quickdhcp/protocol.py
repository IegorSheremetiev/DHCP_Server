"""DHCPv4 packet handling for one IPv4 lease on a direct Ethernet link."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from math import ceil
from struct import Struct
from typing import Literal


_BOOTREQUEST = 1
_BOOTREPLY = 2
_ETHERNET = 1
_MAC_LENGTH = 6
_HEADER = Struct("!BBBBIHH4s4s4s4s16s64x128x")
_COOKIE = b"\x63\x82\x53\x63"
_ZERO_IP = b"\0" * 4
_OFFER_SECONDS = 60
_MIN_REPLY_SIZE = 300

_DISCOVER = 1
_OFFER = 2
_REQUEST = 3
_DECLINE = 4
_ACK = 5
_RELEASE = 7

_PAD = 0
_SUBNET_MASK = 1
_REQUESTED_IP = 50
_LEASE_TIME = 51
_OPTION_OVERLOAD = 52
_MESSAGE_TYPE = 53
_SERVER_ID = 54
_MAX_MESSAGE_SIZE = 57
_CLIENT_ID = 61
_RELAY_AGENT_INFO = 82
_END = 255

_FIXED_OPTION_LENGTHS = {
    _SUBNET_MASK: 4,
    _REQUESTED_IP: 4,
    _LEASE_TIME: 4,
    _MESSAGE_TYPE: 1,
    _SERVER_ID: 4,
    _MAX_MESSAGE_SIZE: 2,
}


def _valid_mac(mac: bytes) -> bool:
    return len(mac) == _MAC_LENGTH and not mac[0] & 1 and any(mac)


@dataclass(frozen=True)
class Config:
    server: IPv4Interface
    address: IPv4Address
    lease_seconds: int = 600
    mac: bytes | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.server, IPv4Interface):
            raise ValueError("server must be an IPv4 interface with a prefix")
        if type(self.address) is not IPv4Address:
            raise ValueError("lease address must be an IPv4 address")

        network = self.server.network
        if not 1 <= network.prefixlen <= 30:
            raise ValueError("server prefix must be between /1 and /30")
        for label, address in (("server", self.server.ip), ("lease", self.address)):
            first_octet = address.packed[0]
            if first_octet in (0, 127) or first_octet >= 224:
                raise ValueError(f"{label} address must be a unicast IPv4 host address")
            if address not in network:
                raise ValueError(f"{label} address must be inside the server subnet")
            if address in (network.network_address, network.broadcast_address):
                raise ValueError(f"{label} address cannot be a network or broadcast address")

        if self.address == self.server.ip:
            raise ValueError("lease address must differ from the server address")
        if type(self.lease_seconds) is not int or not 1 <= self.lease_seconds < 0xFFFFFFFF:
            raise ValueError("lease time must be between 1 and 4294967294 seconds")
        if self.mac is not None and (not isinstance(self.mac, bytes) or not _valid_mac(self.mac)):
            raise ValueError("client MAC must be a nonzero six-byte unicast Ethernet address")


@dataclass(frozen=True)
class Reply:
    payload: bytes
    destination: str
    kind: Literal["OFFER", "ACK"]
    mac: bytes


@dataclass(frozen=True)
class _Request:
    message_type: int
    xid: int
    flags: int
    ciaddr: bytes
    chaddr: bytes
    requested_ip: bytes | None
    server_id: bytes | None
    client_id: bytes | None

    @property
    def mac(self) -> bytes:
        return self.chaddr[:_MAC_LENGTH]

    @property
    def owner(self) -> tuple[bytes, bytes | None]:
        return self.mac, self.client_id


def _parse_options(data: bytes, offset: int) -> dict[int, bytes] | None:
    options = {}
    while offset < len(data):
        code = data[offset]
        offset += 1
        if code == _PAD:
            continue
        if code == _END:
            return options
        if offset == len(data) or code in (_OPTION_OVERLOAD, _RELAY_AGENT_INFO):
            return None

        length = data[offset]
        offset += 1
        end = offset + length
        if end > len(data):
            return None

        if code in _FIXED_OPTION_LENGTHS:
            if code in options or length != _FIXED_OPTION_LENGTHS[code]:
                return None
            options[code] = data[offset:end]
        elif code == _CLIENT_ID:
            if code in options or length < 2:
                return None
            options[code] = data[offset:end]
        offset = end

    return None


def _parse_request(data: bytes) -> _Request | None:
    options_offset = _HEADER.size + len(_COOKIE)
    if len(data) <= options_offset or data[_HEADER.size:options_offset] != _COOKIE:
        return None

    op, htype, hlen, hops, xid, _, flags, ciaddr, yiaddr, siaddr, giaddr, chaddr = (
        _HEADER.unpack_from(data)
    )
    if op != _BOOTREQUEST or htype != _ETHERNET or hlen != _MAC_LENGTH or hops:
        return None
    if yiaddr != _ZERO_IP or siaddr != _ZERO_IP or giaddr != _ZERO_IP:
        return None
    if not _valid_mac(chaddr[:_MAC_LENGTH]):
        return None

    options = _parse_options(data, options_offset)
    if options is None or _MESSAGE_TYPE not in options:
        return None

    return _Request(
        message_type=options[_MESSAGE_TYPE][0],
        xid=xid,
        flags=flags,
        ciaddr=ciaddr,
        chaddr=chaddr,
        requested_ip=options.get(_REQUESTED_IP),
        server_id=options.get(_SERVER_ID),
        client_id=options.get(_CLIENT_ID),
    )


def _option(code: int, data: bytes) -> bytes:
    return bytes((code, len(data))) + data


@dataclass(frozen=True)
class _Reservation:
    owner: tuple[bytes, bytes | None]
    expires_at: float
    offer_xid: int | None = None

    @property
    def bound(self) -> bool:
        return self.offer_xid is None


class Server:
    """Maintain one in-memory address reservation using a monotonic clock."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.declined = False
        self._reservation: _Reservation | None = None
        self._server_id = config.server.ip.packed
        self._address = config.address.packed

    def handle(self, data: bytes, now: float) -> Reply | None:
        if self.declined:
            return None
        request = _parse_request(data)
        if request is None or (self.config.mac is not None and request.mac != self.config.mac):
            return None

        reservation = self._reservation
        if reservation is not None and now >= reservation.expires_at:
            self._reservation = reservation = None
        if reservation is not None and reservation.owner != request.owner:
            return None

        if request.message_type == _DISCOVER:
            if request.ciaddr != _ZERO_IP or request.server_id is not None:
                return None
            lease = self.config.lease_seconds
            if reservation is None:
                self._reservation = _Reservation(request.owner, now + _OFFER_SECONDS, request.xid)
            elif reservation.bound:
                lease = min(lease, ceil(reservation.expires_at - now))
            elif reservation.offer_xid != request.xid:
                self._reservation = _Reservation(request.owner, reservation.expires_at, request.xid)
            return self._reply(request, "OFFER", lease)

        if reservation is None:
            return None
        if request.message_type == _REQUEST and self._can_ack(request, reservation):
            lease = self.config.lease_seconds
            self._reservation = _Reservation(request.owner, now + lease)
            return self._reply(request, "ACK", lease)

        if request.server_id == self._server_id:
            if (
                request.message_type == _DECLINE
                and request.ciaddr == _ZERO_IP
                and request.requested_ip == self._address
            ):
                self._reservation = None
                self.declined = True
            elif (
                request.message_type == _RELEASE
                and reservation.bound
                and request.ciaddr == self._address
                and request.requested_ip is None
            ):
                self._reservation = None
        return None

    def _can_ack(self, request: _Request, reservation: _Reservation) -> bool:
        if request.ciaddr != _ZERO_IP:
            # RENEWING or REBINDING
            return (
                reservation.bound
                and request.ciaddr == self._address
                and request.requested_ip is None
                and request.server_id is None
            )
        if request.requested_ip != self._address:
            return False
        if request.server_id is None:
            # INIT-REBOOT
            return reservation.bound
        # SELECTING
        return request.server_id == self._server_id and (
            reservation.bound or request.xid == reservation.offer_xid
        )

    def _reply(self, request: _Request, kind: Literal["OFFER", "ACK"], lease: int) -> Reply:
        header = _HEADER.pack(
            _BOOTREPLY,
            _ETHERNET,
            _MAC_LENGTH,
            0,
            request.xid,
            0,
            request.flags,
            request.ciaddr,
            self._address,
            _ZERO_IP,
            _ZERO_IP,
            request.chaddr,
        )
        message_type = _OFFER if kind == "OFFER" else _ACK
        options = (
            _option(_MESSAGE_TYPE, bytes((message_type,)))
            + _option(_SERVER_ID, self._server_id)
            + _option(_SUBNET_MASK, self.config.server.netmask.packed)
            + _option(_LEASE_TIME, lease.to_bytes(4, "big"))
        )
        if request.client_id is not None:
            options += _option(_CLIENT_ID, request.client_id)
        payload = (header + _COOKIE + options + bytes((_END,))).ljust(_MIN_REPLY_SIZE, b"\0")
        destination = str(self.config.address) if request.ciaddr != _ZERO_IP else "255.255.255.255"
        return Reply(payload, destination, kind, request.mac)
