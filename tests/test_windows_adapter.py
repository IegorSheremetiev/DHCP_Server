import ctypes as ct
import socket
import struct
import sys
import unittest
from ipaddress import IPv4Address
from unittest.mock import MagicMock, call, patch

from quickdhcp import windows_adapter


class WindowsAdapterTests(unittest.TestCase):
    def test_resolve_requires_one_adapter_with_exact_address(self):
        address = IPv4Address("192.168.0.1")
        matching = (address.packed, 3, "Ethernet")
        unrelated = (IPv4Address("192.168.0.2").packed, 4, "Other")
        with patch.object(windows_adapter, "_local_ipv4_addresses") as local:
            local.return_value = [unrelated, matching, matching]
            self.assertEqual(windows_adapter.resolve(address), (3, "Ethernet"))
            local.return_value = [unrelated]
            with self.assertRaisesRegex(OSError, "commissioning adapter"):
                windows_adapter.resolve(address)
            local.return_value = [matching, (address.packed, 4, "Other")]
            with self.assertRaisesRegex(OSError, "multiple Windows IPv4 adapters"):
                windows_adapter.resolve(address)

    def test_scope_configures_and_checks_ip_iflist(self):
        sock = MagicMock()
        interface = struct.pack("=I", 23)
        sock.getsockopt.return_value = interface
        with patch.object(windows_adapter, "_sendmsg_function") as extension:
            windows_adapter.scope(sock, 23, "Ethernet")
            extension.assert_called_once_with(sock)
        self.assertEqual(sock.mock_calls, [
            call.setsockopt(socket.IPPROTO_IP, 28, 1),
            call.setsockopt(socket.IPPROTO_IP, 29, interface),
            call.getsockopt(socket.IPPROTO_IP, 33, 4),
        ])

    def test_scope_surfaces_filter_or_send_capability_failure(self):
        for operation in ("setsockopt", "getsockopt", "extension"):
            with self.subTest(operation=operation):
                sock = MagicMock()
                sock.getsockopt.return_value = struct.pack("=I", 23)
                with patch.object(windows_adapter, "_sendmsg_function") as extension:
                    function = extension if operation == "extension" else getattr(sock, operation)
                    function.side_effect = OSError("unsupported")
                    with self.assertRaisesRegex(OSError, r"Ethernet \(23\).*unsupported"):
                        windows_adapter.scope(sock, 23, "Ethernet")

    def test_send_preserves_limited_broadcast_and_scopes_source(self):
        sock = MagicMock()
        sock.fileno.return_value = 0x1234
        source = IPv4Address("192.168.0.1")
        payload = b"\x02\x00reply"

        def sendmsg(handle, message_ptr, flags, sent_ptr, overlapped, completion):
            self.assertEqual((handle, flags, overlapped, completion), (0x1234, 0, None, None))
            message = ct.cast(message_ptr, ct.POINTER(windows_adapter._WSAMsg)).contents
            target = message.name.contents
            self.assertEqual(message.name_length, 16)
            self.assertEqual(target.family, socket.AF_INET)
            self.assertEqual(socket.ntohs(target.port), 68)
            self.assertEqual(bytes(target.address), b"\xff" * 4)
            self.assertEqual(message.buffer_count, 1)
            data = message.buffers.contents
            self.assertEqual(ct.string_at(data.buffer, data.length), payload)
            info_type = windows_adapter._PacketInfoControl
            info = ct.cast(message.control.buffer, ct.POINTER(info_type)).contents
            self.assertEqual(message.control.length, ct.sizeof(info_type))
            self.assertEqual(info.length, ct.sizeof(info_type))
            self.assertEqual((info.level, info.type), (socket.IPPROTO_IP, 19))
            self.assertEqual((bytes(info.source), info.index), (source.packed, 23))
            ct.cast(sent_ptr, ct.POINTER(ct.c_uint32)).contents.value = data.length
            return 0

        with patch.object(windows_adapter, "_sendmsg_function", return_value=sendmsg):
            windows_adapter.send(sock, payload, ("255.255.255.255", 68), source, 23)
        sock.sendto.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "requires the Windows TCP/IP stack")
class WindowsNativeAdapterTests(unittest.TestCase):
    def test_loopback_ingress_and_reply_from_listener_port(self):
        loopback = IPv4Address("127.0.0.1")
        index, name = windows_adapter.resolve(loopback)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            windows_adapter.scope(listener, index, name)
            listener.bind(("", 0))
            listener.settimeout(2)
            port = listener.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((str(loopback), 0))
                client.settimeout(2)
                client.sendto(b"request", (str(loopback), port))
                self.assertEqual(listener.recvfrom(64), (b"request", client.getsockname()))
                windows_adapter.send(listener, b"reply", client.getsockname(), loopback, index)
                self.assertEqual(client.recvfrom(64), (b"reply", (str(loopback), port)))

    def test_other_adapter_listener_drops_loopback_traffic(self):
        loopback = IPv4Address("127.0.0.1")
        loop_index, _ = windows_adapter.resolve(loopback)
        others = [(index, name) for _, index, name in windows_adapter._local_ipv4_addresses()
                  if index and index != loop_index]
        if not others:
            self.skipTest("needs a second IPv4 adapter")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            windows_adapter.scope(listener, *others[0])
            listener.bind(("", 0))
            listener.settimeout(0.25)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.sendto(b"request", (str(loopback), listener.getsockname()[1]))
                with self.assertRaises(socket.timeout):
                    listener.recvfrom(64)
