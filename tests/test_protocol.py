import struct
import unittest
from ipaddress import IPv4Address, IPv4Interface

from quickdhcp.protocol import Config, Server


SERVER_IP = "192.168.42.1"
LEASE_IP = "192.168.42.2"
OTHER_IP = "192.168.42.3"
ZERO_IP = "0.0.0.0"
BROADCAST_IP = "255.255.255.255"
CLIENT_MAC = bytes.fromhex("020000000001")
OTHER_MAC = bytes.fromhex("020000000002")
CLIENT_ID = b"\xffclient-1"
OTHER_ID = b"\xffclient-2"
COOKIE = bytes.fromhex("63825363")
HEADER = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
REQUESTED_IP = 50
LEASE_TIME = 51
MESSAGE_TYPE = 53
SERVER_ID = 54
CLIENT_IDENTIFIER = 61
SUBNET_MASK = 1
PARAMETER_REQUEST_LIST = 55


def ip(value):
    return IPv4Address(value).packed


def option(code, value):
    return bytes((code, len(value))) + value


def request_packet(
    message=DISCOVER,
    *,
    mac=CLIENT_MAC,
    xid=0xA1020304,
    ciaddr=ZERO_IP,
    giaddr=ZERO_IP,
    flags=0,
    client_id=None,
    requested_ip=None,
    server_id=None,
    extra=b"",
    op=1,
    htype=1,
    hlen=6,
    cookie=COOKIE,
    end=b"\xff",
):
    header = HEADER.pack(
        op, htype, hlen, 0, xid, 0, flags,
        ip(ciaddr), ip(ZERO_IP), ip(ZERO_IP), ip(giaddr),
        mac.ljust(16, b"\0"), b"", b"",
    )
    options = b""
    if message is not None:
        options += option(MESSAGE_TYPE, bytes((message,)))
    if requested_ip is not None:
        options += option(REQUESTED_IP, ip(requested_ip))
    if server_id is not None:
        options += option(SERVER_ID, ip(server_id))
    if client_id is not None:
        options += option(CLIENT_IDENTIFIER, client_id)
    return header + cookie + options + extra + end


def read_reply_options(payload):
    options = {}
    offset = HEADER.size + len(COOKIE)
    while offset < len(payload):
        code = payload[offset]
        offset += 1
        if code == 0:
            continue
        if code == 255:
            if any(payload[offset:]):
                raise AssertionError("Non-padding bytes follow the DHCP END option")
            return options
        if offset == len(payload):
            raise AssertionError(f"Missing length for DHCP option {code}")
        size = payload[offset]
        offset += 1
        if offset + size > len(payload):
            raise AssertionError(f"Truncated DHCP option {code}")
        if code in options:
            raise AssertionError(f"Repeated DHCP option {code}")
        options[code] = payload[offset:offset + size]
        offset += size
    raise AssertionError("DHCP reply has no END option")


class ConfigTests(unittest.TestCase):
    def test_accepts_two_usable_hosts_at_prefix_and_lease_boundaries(self):
        for server, address, lease in (
            ("192.168.42.1/30", "192.168.42.2", 1),
            ("192.168.42.2/30", "192.168.42.1", 4294967294),
            ("10.0.0.1/1", "10.0.0.2", 600),
        ):
            with self.subTest(server=server, address=address, lease=lease):
                Config(IPv4Interface(server), IPv4Address(address), lease)

    def test_rejects_address_and_subnet_errors(self):
        for server, address in (
            ("192.168.42.1/24", "192.168.42.1"),
            ("192.168.42.1/24", "192.168.43.2"),
            ("192.168.42.0/24", "192.168.42.2"),
            ("192.168.42.255/24", "192.168.42.2"),
            ("192.168.42.1/24", "192.168.42.0"),
            ("192.168.42.1/24", "192.168.42.255"),
            ("192.168.42.1/31", "192.168.42.0"),
            ("192.168.42.1/32", "192.168.42.2"),
            ("192.168.42.1/0", "192.168.42.2"),
            ("127.0.0.1/24", "127.0.0.2"),
            ("224.0.0.1/24", "224.0.0.2"),
            ("0.0.0.0/8", "0.0.0.2"),
        ):
            with self.subTest(server=server, address=address):
                with self.assertRaises(ValueError):
                    Config(IPv4Interface(server), IPv4Address(address))

    def test_rejects_unencodable_or_infinite_lease(self):
        for lease in (-1, 0, 4294967295, 4294967296):
            with self.subTest(lease=lease), self.assertRaises(ValueError):
                Config(IPv4Interface(SERVER_IP + "/24"), IPv4Address(LEASE_IP), lease)

    def test_rejects_invalid_pinned_macs(self):
        for mac in (b"", b"\0" * 6, b"\xff" * 6, b"\x01" + b"\0" * 5, CLIENT_MAC[:-1]):
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                Config(IPv4Interface(SERVER_IP + "/24"), IPv4Address(LEASE_IP), mac=mac)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.server = self.make_server()

    def make_server(self, mac=None):
        return Server(Config(IPv4Interface(SERVER_IP + "/24"), IPv4Address(LEASE_IP), 120, mac))

    def assert_reply(
        self, reply, message, xid=0xA1020304, *, mac=CLIENT_MAC, flags=0,
        client_id=None, destination=BROADCAST_IP, ciaddr=ZERO_IP, lease_seconds=120,
        netmask="255.255.255.0",
    ):
        self.assertIsNotNone(reply)
        self.assertEqual(reply.kind, {OFFER: "OFFER", ACK: "ACK"}[message])
        self.assertEqual(reply.mac, mac)
        self.assertEqual(reply.destination, destination)
        payload = reply.payload
        self.assertIsInstance(payload, bytes)
        (
            op, htype, hlen, hops, reply_xid, secs, reply_flags,
            reply_ciaddr, yiaddr, siaddr, giaddr, chaddr, server_name, boot_file,
        ) = HEADER.unpack_from(payload)
        self.assertEqual((op, htype, hlen, hops), (2, 1, 6, 0))
        self.assertEqual(reply_xid, xid)
        self.assertEqual(reply_flags, flags)
        self.assertEqual(secs, 0)
        self.assertEqual(reply_ciaddr, ip(ciaddr))
        self.assertEqual(yiaddr, ip(LEASE_IP))
        self.assertEqual(siaddr, ip(ZERO_IP))
        self.assertEqual(giaddr, ip(ZERO_IP))
        self.assertEqual(chaddr, mac.ljust(16, b"\0"))
        self.assertEqual((server_name, boot_file), (b"\0" * 64, b"\0" * 128))
        self.assertEqual(payload[HEADER.size:HEADER.size + 4], COOKIE)
        options = read_reply_options(payload)
        self.assertEqual(options[MESSAGE_TYPE], bytes((message,)))
        self.assertEqual(options[SERVER_ID], ip(SERVER_IP))
        self.assertEqual(options[LEASE_TIME], struct.pack("!I", lease_seconds))
        self.assertEqual(options[SUBNET_MASK], ip(netmask))
        self.assertEqual(options.get(CLIENT_IDENTIFIER), client_id)
        for code in (3, 6, 121, 249):
            self.assertNotIn(code, options)

    def select(self, now, *, mac=CLIENT_MAC, client_id=None, xid=0xA1020304):
        return self.server.handle(
            request_packet(
                REQUEST, mac=mac, client_id=client_id, xid=xid,
                requested_ip=LEASE_IP, server_id=SERVER_IP,
            ),
            now,
        )

    def bind(self, *, client_id=None, now=10):
        self.assert_reply(
            self.server.handle(request_packet(client_id=client_id), now), OFFER,
            client_id=client_id,
        )
        self.assert_reply(self.select(now + 1, client_id=client_id), ACK, client_id=client_id)

    def test_discover_select_and_retransmit_wire_format(self):
        extra = b"\0" + option(PARAMETER_REQUEST_LIST, bytes((1, 3, 6)))
        discover = request_packet(client_id=CLIENT_ID, flags=0x8000, extra=extra)
        for now in (10, 12):
            self.assert_reply(
                self.server.handle(discover, now), OFFER, flags=0x8000, client_id=CLIENT_ID,
            )
        for now in (13, 14):
            self.assert_reply(self.select(now, client_id=CLIENT_ID), ACK, client_id=CLIENT_ID)

    def test_wire_encodes_nondefault_network_and_option_size_boundaries(self):
        lease_seconds = 4294967294
        self.server = Server(
            Config(IPv4Interface(SERVER_IP + "/30"), IPv4Address(LEASE_IP), lease_seconds),
        )
        client_id = b"\xff" + bytes(range(254))
        discover = request_packet(client_id=client_id, end=b"\xff" + b"\0" * 8)
        self.assert_reply(
            self.server.handle(discover, 10), OFFER,
            client_id=client_id, lease_seconds=lease_seconds, netmask="255.255.255.252",
        )
        self.assert_reply(
            self.select(11, client_id=client_id), ACK,
            client_id=client_id, lease_seconds=lease_seconds, netmask="255.255.255.252",
        )

    def test_bound_client_can_reboot_and_renew(self):
        self.bind(client_id=CLIENT_ID)
        self.assert_reply(
            self.server.handle(
                request_packet(REQUEST, xid=3, requested_ip=LEASE_IP, client_id=CLIENT_ID),
                20,
            ),
            ACK, xid=3, client_id=CLIENT_ID,
        )
        for now, flags in ((21, 0), (22, 0x8000)):
            with self.subTest(flags=flags):
                renew = request_packet(
                    REQUEST, xid=4, ciaddr=LEASE_IP, flags=flags, client_id=CLIENT_ID,
                )
                self.assert_reply(
                    self.server.handle(renew, now), ACK, xid=4, flags=flags,
                    client_id=CLIENT_ID, destination=LEASE_IP, ciaddr=LEASE_IP,
                )

    def test_unknown_request_states_cannot_claim_address(self):
        for packet in (
            request_packet(REQUEST, requested_ip=LEASE_IP, server_id=SERVER_IP),
            request_packet(REQUEST, requested_ip=LEASE_IP),
            request_packet(REQUEST, ciaddr=LEASE_IP),
        ):
            self.assertIsNone(self.server.handle(packet, 10))
        self.assert_reply(self.server.handle(request_packet(mac=OTHER_MAC), 11), OFFER, mac=OTHER_MAC)

    def test_incorrect_address_or_foreign_server_is_silent(self):
        self.bind()
        for packet in (
            request_packet(REQUEST, requested_ip=LEASE_IP, server_id=OTHER_IP),
            request_packet(REQUEST, requested_ip=OTHER_IP, server_id=SERVER_IP),
            request_packet(REQUEST, requested_ip=OTHER_IP),
            request_packet(REQUEST, ciaddr=OTHER_IP),
            request_packet(REQUEST, ciaddr=LEASE_IP, requested_ip=LEASE_IP),
            request_packet(REQUEST, ciaddr=LEASE_IP, server_id=SERVER_IP),
        ):
            self.assertIsNone(self.server.handle(packet, 15))
        self.assert_reply(self.select(16), ACK)

    def test_pending_offer_excludes_second_client_and_expires(self):
        self.assert_reply(self.server.handle(request_packet(), 10), OFFER)
        self.assertIsNone(self.server.handle(request_packet(REQUEST, requested_ip=LEASE_IP), 11))
        self.assertIsNone(self.server.handle(request_packet(REQUEST, ciaddr=LEASE_IP), 11))
        self.assertIsNone(self.server.handle(request_packet(mac=OTHER_MAC), 69))
        self.assert_reply(self.server.handle(request_packet(), 69), OFFER)
        self.assertIsNone(self.select(70))
        self.assert_reply(self.server.handle(request_packet(mac=OTHER_MAC), 70), OFFER, mac=OTHER_MAC)
        self.assert_reply(self.select(71, mac=OTHER_MAC), ACK, mac=OTHER_MAC)

    def test_select_matches_pending_transaction(self):
        self.assert_reply(self.server.handle(request_packet(xid=10), 10), OFFER, xid=10)
        self.assertIsNone(self.select(11, xid=11))
        self.assert_reply(self.server.handle(request_packet(xid=11), 12), OFFER, xid=11)
        self.assertIsNone(self.select(13, xid=10))
        self.assert_reply(self.select(14, xid=11), ACK, xid=11)

    def test_foreign_identity_cannot_take_offer_or_binding(self):
        self.assert_reply(
            self.server.handle(request_packet(client_id=CLIENT_ID), 10), OFFER,
            client_id=CLIENT_ID,
        )
        self.assertIsNone(self.select(11, mac=OTHER_MAC, client_id=CLIENT_ID))
        self.assertIsNone(self.select(11, client_id=OTHER_ID))
        self.assert_reply(self.select(12, client_id=CLIENT_ID), ACK, client_id=CLIENT_ID)
        for mac, client_id in ((OTHER_MAC, CLIENT_ID), (CLIENT_MAC, OTHER_ID), (CLIENT_MAC, None)):
            with self.subTest(mac=mac, client_id=client_id):
                self.assertIsNone(self.server.handle(request_packet(mac=mac, client_id=client_id), 13))
                self.assertIsNone(self.server.handle(
                    request_packet(REQUEST, mac=mac, ciaddr=LEASE_IP, client_id=client_id), 13,
                ))

    def test_pinned_mac_filters_other_ethernet_clients(self):
        self.server = self.make_server(CLIENT_MAC)
        self.assertIsNone(self.server.handle(request_packet(mac=OTHER_MAC), 10))
        self.bind()
        self.assertIsNone(self.select(15, mac=OTHER_MAC))

    def test_lease_expiry_reopens_address_after_renewal(self):
        self.bind()
        self.assert_reply(
            self.server.handle(request_packet(REQUEST, ciaddr=LEASE_IP), 100),
            ACK, destination=LEASE_IP, ciaddr=LEASE_IP,
        )
        self.assertIsNone(self.server.handle(request_packet(mac=OTHER_MAC), 219))
        self.assert_reply(self.server.handle(request_packet(), 219), OFFER, lease_seconds=1)
        self.assertIsNone(self.server.handle(request_packet(REQUEST, ciaddr=LEASE_IP), 220))
        self.assert_reply(self.server.handle(request_packet(mac=OTHER_MAC), 220), OFFER, mac=OTHER_MAC)

    def test_only_matching_release_frees_address(self):
        self.bind(client_id=CLIENT_ID)
        for mac, client_id, address, server in (
            (OTHER_MAC, CLIENT_ID, LEASE_IP, SERVER_IP),
            (CLIENT_MAC, OTHER_ID, LEASE_IP, SERVER_IP),
            (CLIENT_MAC, CLIENT_ID, OTHER_IP, SERVER_IP),
            (CLIENT_MAC, CLIENT_ID, LEASE_IP, OTHER_IP),
        ):
            with self.subTest(mac=mac, client_id=client_id, address=address, server=server):
                self.assertIsNone(self.server.handle(
                    request_packet(RELEASE, mac=mac, ciaddr=address, server_id=server, client_id=client_id),
                    12,
                ))
                self.assertIsNone(self.server.handle(request_packet(mac=OTHER_MAC), 13))
        self.assertIsNone(self.server.handle(
            request_packet(RELEASE, ciaddr=LEASE_IP, server_id=SERVER_IP, client_id=CLIENT_ID), 14,
        ))
        self.assert_reply(self.server.handle(request_packet(mac=OTHER_MAC), 15), OFFER, mac=OTHER_MAC)

    def test_only_matching_decline_quarantines_address_for_process_lifetime(self):
        self.bind(client_id=CLIENT_ID)
        for fields in (
            {"mac": OTHER_MAC, "client_id": CLIENT_ID, "requested_ip": LEASE_IP, "server_id": SERVER_IP},
            {"client_id": OTHER_ID, "requested_ip": LEASE_IP, "server_id": SERVER_IP},
            {"client_id": CLIENT_ID, "requested_ip": OTHER_IP, "server_id": SERVER_IP},
            {"client_id": CLIENT_ID, "requested_ip": LEASE_IP, "server_id": OTHER_IP},
        ):
            with self.subTest(fields=fields):
                self.assertIsNone(self.server.handle(request_packet(DECLINE, **fields), 12))
                self.assertFalse(self.server.declined)
        self.assertIsNone(self.server.handle(
            request_packet(DECLINE, requested_ip=LEASE_IP, server_id=SERVER_IP, client_id=CLIENT_ID), 13,
        ))
        self.assertTrue(self.server.declined)
        self.assertIsNone(self.server.handle(request_packet(client_id=CLIENT_ID), 14))
        self.assertIsNone(self.server.handle(request_packet(mac=OTHER_MAC), 10000))
        self.assertIsNone(self.select(10001, client_id=CLIENT_ID))
        self.assertTrue(self.server.declined)

    def test_decline_can_quarantine_a_live_offer(self):
        decline = request_packet(DECLINE, requested_ip=LEASE_IP, server_id=SERVER_IP)
        self.assertIsNone(self.server.handle(decline, 10))
        self.assertFalse(self.server.declined)
        self.assert_reply(self.server.handle(request_packet(), 11), OFFER)
        self.assertIsNone(self.server.handle(decline, 12))
        self.assertTrue(self.server.declined)
        self.assertIsNone(self.select(13))

    def test_malformed_and_unsupported_packets_are_silent(self):
        valid = request_packet()
        for label, packet in (
            ("empty", b""),
            ("short header", valid[:200]),
            ("partial cookie", valid[:239]),
            ("bad cookie", request_packet(cookie=b"\0" * 4)),
            ("reply opcode", request_packet(op=2)),
            ("non-Ethernet", request_packet(htype=2)),
            ("wrong Ethernet address size", request_packet(hlen=5)),
            ("group Ethernet address", request_packet(mac=b"\xff" * 6)),
            ("zero Ethernet address", request_packet(mac=b"\0" * 6)),
            ("relayed", request_packet(giaddr=OTHER_IP)),
            ("relay-agent option", request_packet(extra=option(82, b"\x01\x01\x01"))),
            ("option overload", request_packet(extra=option(52, b"\x01"))),
            ("no message type", request_packet(message=None)),
            ("wrong message type length", request_packet(message=None, extra=b"\x35\x02\x01\x01")),
            ("truncated option length", request_packet(extra=b"\x32", end=b"")),
            ("truncated option value", request_packet(extra=b"\x32\x04\xc0", end=b"")),
            ("short requested address", request_packet(extra=option(REQUESTED_IP, b"\xc0"))),
            ("short server identifier", request_packet(extra=option(SERVER_ID, b"\xc0"))),
            ("short client identifier", request_packet(client_id=b"\x01")),
            ("conflicting message types", request_packet(extra=option(MESSAGE_TYPE, bytes((REQUEST,))))),
            ("missing end", request_packet(end=b"")),
            ("unknown message", request_packet(250)),
            ("DHCPINFORM", request_packet(INFORM, ciaddr=OTHER_IP)),
            ("DHCPOFFER", request_packet(OFFER)),
            ("DHCPACK", request_packet(ACK)),
            ("DHCPNAK", request_packet(NAK)),
        ):
            with self.subTest(case=label):
                self.assertIsNone(self.server.handle(packet, 10))
        self.assert_reply(self.server.handle(request_packet(mac=OTHER_MAC), 11), OFFER, mac=OTHER_MAC)


if __name__ == "__main__":
    unittest.main()
