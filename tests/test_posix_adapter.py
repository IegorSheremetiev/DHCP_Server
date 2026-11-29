import socket
import struct
import sys
import unittest
from ipaddress import IPv4Address
from unittest.mock import Mock, call, patch

from quickdhcp import posix_adapter as adapter

SERVER_IP = IPv4Address("192.168.50.1")


class PosixAdapterTests(unittest.TestCase):
    def resolve_linux(self, entries):
        with (patch.object(sys, "platform", "linux"),
              patch.object(adapter, "_linux_addresses", return_value=entries),
              patch.object(socket, "if_indextoname", create=True,
                           side_effect={2: "eth0", 3: "eth1"}.__getitem__)):
            return adapter.resolve(SERVER_IP)

    def test_resolve_linux_secondary_address_and_duplicate_records_on_one_adapter(self):
        entries = [(3, IPv4Address("192.168.50.2").packed),
                   (2, SERVER_IP.packed), (2, SERVER_IP.packed)]
        self.assertEqual(self.resolve_linux(entries), (2, "eth0"))

    def test_linux_address_uses_kernel_index_and_local_address_even_with_alias(self):
        record = (struct.pack("=BBBBI", socket.AF_INET, 24, 1, 0, 2) +
                  struct.pack("=HH4s", 8, 1, IPv4Address("192.168.50.2").packed) +
                  struct.pack("=HH4s", 8, 2, SERVER_IP.packed) +
                  struct.pack("=HH8s", 11, 3, b"eth1:1\0"))
        self.assertEqual(adapter._linux_local_address(record), (2, SERVER_IP.packed))
        with self.assertRaisesRegex(OSError, "invalid Linux interface address attribute length"):
            adapter._linux_local_address(record[:-2])

    def test_reject_missing_or_ambiguous_address(self):
        for entries, message in [
            ([], "not assigned"),
            ([(2, SERVER_IP.packed), (3, SERVER_IP.packed)],
             r"multiple adapters \(eth0, eth1\)"),
        ]:
            with self.subTest(entries=entries), self.assertRaisesRegex(OSError, message):
                self.resolve_linux(entries)

    def test_linux_scope_failure_never_uses_an_unscoped_socket(self):
        sock = Mock()
        sock.setsockopt.side_effect = OSError("binding denied")
        with (patch.object(sys, "platform", "linux"),
              patch.object(socket, "SO_BINDTODEVICE", 25, create=True),
              self.assertRaisesRegex(OSError, "cannot scope DHCP socket to eth0")):
            adapter.scope(sock, 2, "eth0")
        self.assertEqual(sock.mock_calls, [call.setsockopt(socket.SOL_SOCKET, 25, b"eth0\0")])

    def test_darwin_uses_bound_scope_and_explicit_source(self):
        sock = Mock()
        sock.sendmsg.return_value = 5
        destination = ("255.255.255.255", 68)
        with (patch.object(sys, "platform", "darwin"),
              patch.object(socket, "IP_PKTINFO", 26, create=True)):
            adapter.scope(sock, 2, "en0")
            adapter.send(sock, b"reply", destination, SERVER_IP, 2)
        pktinfo = (socket.IPPROTO_IP, 26, struct.pack("=I4s4x", 0, SERVER_IP.packed))
        self.assertEqual(sock.mock_calls, [
            call.setsockopt(socket.IPPROTO_IP, 25, 2),
            call.sendmsg([b"reply"], [pktinfo], 0, destination),
        ])


@unittest.skipUnless(sys.platform in ("linux", "darwin"), "requires Linux or macOS")
class NativePosixAdapterTests(unittest.TestCase):
    def test_loopback_reply_uses_configured_source_and_listener_port(self):
        loopback = IPv4Address("127.0.0.1")
        source = IPv4Address("127.0.0.2") if sys.platform == "linux" else loopback
        index, interface = adapter.resolve(loopback)
        self.assertEqual(index, socket.if_nametoindex(interface))
        with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
            adapter.scope(listener, index, interface)
            listener.bind(("" if sys.platform == "linux" else str(source), 0))
            listener_port = listener.getsockname()[1]
            receiver.bind((str(loopback), 0))
            receiver.settimeout(2)
            adapter.send(listener, b"reply", receiver.getsockname(), source, index)
            self.assertEqual(receiver.recvfrom(64), (b"reply", (str(source), listener_port)))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux bound UDP reception")
    def test_linux_limited_broadcast_stays_on_loopback(self):
        loopback = IPv4Address("127.0.0.1")
        index, interface = adapter.resolve(loopback)
        with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
            adapter.scope(listener, index, interface)
            listener.bind(("", 0))
            listener.settimeout(2)
            adapter.scope(sender, index, interface)
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sender.bind(("", 0))
            target = ("255.255.255.255", listener.getsockname()[1])
            adapter.send(sender, b"request", target, loopback, index)
            self.assertEqual(listener.recvfrom(64),
                             (b"request", (str(loopback), sender.getsockname()[1])))
